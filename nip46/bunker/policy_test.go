package bunker

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip46"
)

// policyServer is a relay-less server with policy p.
func policyServer(t *testing.T, p Policy) *Server {
	t.Helper()
	k, _ := nip46.NewLocalKey(userPriv)
	srv, err := NewServer(ServerConfig{Key: k, Policy: p})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// handle sends one request from the peer app through Handle and returns the
// parsed response.
func handle(t *testing.T, ctx context.Context, srv *Server, method string, params ...string) *nip46.ResponseEvent {
	t.Helper()
	return handleFrom(t, ctx, srv, peerPriv, method, params...)
}

// handleFrom is handle from the app whose client key is appPriv.
func handleFrom(t *testing.T, ctx context.Context, srv *Server, appPriv, method string, params ...string) *nip46.ResponseEvent {
	t.Helper()
	app, _ := nip46.NewLocalKey(appPriv)
	ev, _, err := nip46.NewRequestEvent(app.PrivKeyHex(), srv.TransportPubKey(), method, params, nip46.EncryptionNIP44V2)
	if err != nil {
		t.Error(err)
		return &nip46.ResponseEvent{Response: nip46.Response{Error: err.Error()}}
	}
	_ = ev.Sign(app.PrivKeyHex())
	req, err := nip46.ParseRequestEvent(ev, userPriv)
	if err != nil {
		t.Error(err)
		return &nip46.ResponseEvent{Response: nip46.Response{Error: err.Error()}}
	}
	resp, err := srv.Handle(ctx, req, nip46.EncryptionNIP44V2)
	if err != nil {
		t.Error(err)
		return &nip46.ResponseEvent{Response: nip46.Response{Error: err.Error()}}
	}
	parsed, err := nip46.ParseResponseEvent(resp, app.PrivKeyHex())
	if err != nil {
		t.Error(err)
		return &nip46.ResponseEvent{Response: nip46.Response{Error: err.Error()}}
	}
	return parsed
}

// concurrentEncrypts sends n encrypts at once from the client appPriv and
// counts those allowed.
func concurrentEncrypts(t *testing.T, srv *Server, appPriv string, n int) int32 {
	t.Helper()
	peer, _ := nip46.NewLocalKey(peerPriv)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := handleFrom(t, context.Background(), srv, appPriv, nip46.MethodNIP44Encrypt, peer.PubKey(), "x"); r.Error == "" {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	return ok.Load()
}

// One client's requests reach the policy together: each of n waits in
// Authorize until all n are there.
func TestPolicyClientRequestsConcurrent(t *testing.T) {
	const n = 3
	var arrived sync.WaitGroup
	arrived.Add(n)
	all := make(chan struct{})
	go func() { arrived.Wait(); close(all) }()
	srv := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		arrived.Done()
		select {
		case <-all:
			return nil
		case <-time.After(2 * time.Second):
			return nip46.Deny("requests reached the policy one at a time")
		}
	}))
	if got := concurrentEncrypts(t, srv, peerPriv, n); got != n {
		t.Fatalf("encrypts allowed: %d of %d", got, n)
	}
}

// A client's session steps reach the policy one at a time, while its other
// requests run beside them.
func TestPolicySessionStepsSerialised(t *testing.T) {
	var in, most atomic.Int32
	release := make(chan struct{})
	srv := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		if c.Method != nip46.MethodLogout {
			return nil
		}
		if v := in.Add(1); v > most.Load() {
			most.Store(v)
		}
		<-release
		in.Add(-1)
		return nil
	}))
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); handle(t, context.Background(), srv, nip46.MethodLogout) }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for in.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r := handle(t, ctx2(t), srv, nip46.MethodPing); r.Result != "pong" {
		t.Errorf("a ping beside a held logout: %+v", r)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("logouts in the policy at once: %d", most.Load())
	}
	if n := len(srv.clientLocks); n != 0 {
		t.Errorf("%d client locks left after the requests", n)
	}
}

func ctx2(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// otherAppPriv is a second client key.
const otherAppPriv = "0000000000000000000000000000000000000000000000000000000000000009"

// While one client's policy blocks (a prompt), its own and another client's
// requests are answered, and the held one completes once approved.
func TestPolicyBlockedRequestHoldsOnlyItself(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{})
	app, _ := nip46.NewLocalKey(peerPriv)
	srv := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		if c.Client == app.PubKey() && c.Method == nip46.MethodSignEvent {
			close(entered)
			<-block
		}
		return nil
	}))
	done := make(chan *nip46.ResponseEvent, 1)
	go func() {
		done <- handle(t, context.Background(), srv, nip46.MethodSignEvent, `{"kind":1,"content":"x","tags":[],"created_at":1700000000}`)
	}()
	<-entered
	ctx := ctx2(t)
	if r := handleFrom(t, ctx, srv, otherAppPriv, nip46.MethodPing); r.Result != "pong" {
		t.Errorf("another client blocked by a prompt: %+v", r)
	}
	if r := handle(t, ctx, srv, nip46.MethodPing); r.Result != "pong" {
		t.Errorf("the prompting client's ping blocked by its prompt: %+v", r)
	}
	if r := handle(t, ctx, srv, nip46.MethodGetPublicKey); r.Error != "" {
		t.Errorf("the prompting client's next request: %+v", r)
	}
	select {
	case r := <-done:
		t.Fatalf("the held request answered before approval: %+v", r)
	default:
	}
	close(block)
	if r := <-done; r.Error != "" || r.Result == "" {
		t.Errorf("the held request after approval: %+v", r)
	}
}

// Two clients' quotas are separate: each spends its own once, checked and
// spent under the policy's own lock.
func TestPolicyQuotaPerClient(t *testing.T) {
	var mu sync.Mutex
	used := map[string]int{}
	srv := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		mu.Lock()
		defer mu.Unlock()
		if used[c.Client] >= 1 {
			return nip46.Deny("quota spent")
		}
		used[c.Client]++
		return nil
	}))
	var a, b int32
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a = concurrentEncrypts(t, srv, peerPriv, 2) }()
	go func() { defer wg.Done(); b = concurrentEncrypts(t, srv, otherAppPriv, 2) }()
	wg.Wait()
	if a != 1 || b != 1 {
		t.Fatalf("allowed per client: %d and %d, want 1 and 1", a, b)
	}
}

// nip44_message_keys is both an encrypt and a decrypt.
func TestMessageKeysGovernedAsEncryptAndDecrypt(t *testing.T) {
	ctx := context.Background()
	peer, _ := nip46.NewLocalKey(peerPriv)
	user, _ := nip46.NewLocalKey(userPriv)
	payload, err := peer.Encrypt(ctx, nip46.EncryptionNIP44V2, user.PubKey(), "one message")
	if err != nil {
		t.Fatal(err)
	}
	decryptOnly := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		if c.Encrypts() {
			return nip46.Deny("no encryption")
		}
		return nil
	}))
	if r := handle(t, ctx, decryptOnly, nip46.MethodNIP44MessageKeys, peer.PubKey(), payload); r.Error == "" {
		t.Error("message keys under a decrypt-only policy")
	}
	if r := handle(t, ctx, decryptOnly, nip46.MethodNIP44Decrypt, peer.PubKey(), payload); r.Result != "one message" {
		t.Errorf("decrypt under a decrypt-only policy: %+v", r)
	}
	encryptOnly := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		if c.Decrypts() {
			return nip46.Deny("no decryption")
		}
		return nil
	}))
	if r := handle(t, ctx, encryptOnly, nip46.MethodNIP44MessageKeys, peer.PubKey(), payload); r.Error == "" {
		t.Error("message keys under an encrypt-only policy")
	}
	both := policyServer(t, PolicyFunc(func(_ context.Context, c *Call) error {
		if c.Encrypts() && c.Decrypts() && c.Ciphertext == payload {
			return nil
		}
		return nip46.Deny("not both")
	}))
	if r := handle(t, ctx, both, nip46.MethodNIP44MessageKeys, peer.PubKey(), payload); r.Error != "" {
		t.Errorf("message keys allowed for both: %+v", r)
	}
}

func TestCallEncryptsDecrypts(t *testing.T) {
	for _, c := range []struct {
		method       string
		enc, decrypt bool
	}{
		{nip46.MethodNIP04Encrypt, true, false},
		{nip46.MethodNIP44Encrypt, true, false},
		{nip46.MethodNIP04Decrypt, false, true},
		{nip46.MethodNIP44Decrypt, false, true},
		{nip46.MethodNIP44MessageKeys, true, true},
		{nip46.MethodSignEvent, false, false},
		{nip46.MethodConnect, false, false},
	} {
		call := &Call{Method: c.method}
		if call.Encrypts() != c.enc || call.Decrypts() != c.decrypt {
			t.Errorf("%s: encrypts %v decrypts %v", c.method, call.Encrypts(), call.Decrypts())
		}
	}
}
