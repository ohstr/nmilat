package bunker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip46"
	relayclient "github.com/ohstr/nmilat/relay/client"
)

// front is a proxy before a relay: it can drop its connections, stay down,
// hold every EVENT it passes on, and swallow EOSE or OK.
type front struct {
	url string
	// dropPrefix swallows the relay's messages that begin with it.
	dropPrefix string
	// pass, when set, is waited for before each EVENT goes to the client.
	pass chan struct{}

	mu       sync.Mutex
	conns    []*websocket.Conn
	down     bool
	paths    []string
	accepted int
}

func newFront(t *testing.T, relay string, f *front) *front {
	t.Helper()
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		down := f.down
		f.paths = append(f.paths, r.URL.String())
		f.mu.Unlock()
		if down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		client, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = client.Close() }()
		server, _, err := websocket.DefaultDialer.Dial(relay, nil)
		if err != nil {
			return
		}
		defer func() { _ = server.Close() }()
		f.mu.Lock()
		f.conns = append(f.conns, client)
		f.accepted++
		f.mu.Unlock()
		go func() {
			for {
				_, m, err := server.ReadMessage()
				if err != nil {
					_ = client.Close()
					return
				}
				if f.dropPrefix != "" && strings.HasPrefix(string(m), f.dropPrefix) {
					continue
				}
				if f.pass != nil && strings.HasPrefix(string(m), `["EVENT"`) {
					<-f.pass
				}
				_ = client.WriteMessage(websocket.TextMessage, m)
			}
		}()
		for {
			_, m, err := client.ReadMessage()
			if err != nil {
				return
			}
			_ = server.WriteMessage(websocket.TextMessage, m)
		}
	}))
	t.Cleanup(srv.Close)
	f.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return f
}

// cut ends the live connections; stay keeps the relay down.
func (f *front) cut(stay bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = stay
	for _, c := range f.conns {
		_ = c.Close()
	}
	f.conns = nil
}

func (f *front) accepts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepted
}

func waitTrue(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func ctx20(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// dialOn pairs a client with h's server through relays of its own.
func dialOn(t *testing.T, h *harness, relays ...string) *Client {
	t.Helper()
	uri, err := h.srv.NewBunkerURI(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u, err := ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	u.Relays = relays
	c, err := Dial(ctx20(t), u.String(), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// A stranger's event dated in the future does not reach the client, nor
// does it move what the client asks for after a reconnection.
func TestClientHearsTheSignerAfterAStrangersFutureEvent(t *testing.T) {
	h := startServer(t, ServerConfig{})
	f := newFront(t, h.relay, &front{})
	c := dialOn(t, h, f.url)

	stranger, err := nip46.NewLocalKey(peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	ev := &nip01.Event{Kind: nip46.KindRequest, CreatedAt: uint64(time.Now().Add(10 * time.Minute).Unix()), Tags: [][]string{{"p", c.clientPub}}, Content: "x"}
	if err := stranger.Sign(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	pool := relayclient.NewSharedPool(relayclient.SharedPoolConfig{})
	defer pool.Close()
	if res := pool.Publish(ctx20(t), []string{h.relay}, ev); !res[0].Outcome.Stored() {
		t.Fatalf("the stranger's event: %+v", res[0])
	}
	if err := c.Ping(ctx20(t)); err != nil {
		t.Fatal(err)
	}
	n := f.accepts()
	f.cut(false)
	waitTrue(t, "the reconnection", func() bool { return f.accepts() > n })
	if err := c.Ping(ctx20(t)); err != nil {
		t.Fatalf("ping after the reconnection: %v; %d requests reached the signer", err, len(h.decisions()))
	}
}

// A request that came over two relays is answered on both: when the first
// goes down before the answer, the other one carries it.
func TestServerAnswersOnEveryRelayThatBroughtTheRequest(t *testing.T) {
	r1, r2 := startRelay(t), startRelay(t)
	f1 := newFront(t, r1, &front{})
	f2 := newFront(t, r2, &front{pass: make(chan struct{})}) // relay 1 always brings it first
	asked, hold := make(chan struct{}, 1), make(chan struct{})
	h := startServer(t, ServerConfig{Relays: []string{f1.url, f2.url}, Policy: PolicyFunc(func(ctx context.Context, c *Call) error {
		if c.Method == nip46.MethodSignEvent {
			asked <- struct{}{}
			<-hold
		}
		return nil
	})})
	c := dialOn(t, h, r1, r2)
	done := make(chan error, 1)
	go func() { done <- c.Sign(ctx20(t), note("held")) }()
	<-asked
	close(f2.pass)
	waitTrue(t, "the copy over relay 2", func() bool {
		h.srv.seen.mu.Lock()
		defer h.srv.seen.mu.Unlock()
		for _, r := range h.srv.seen.set {
			r.mu.Lock()
			n := len(r.conns)
			answered := r.last != nil
			r.mu.Unlock()
			if n == 2 && !answered {
				return true
			}
		}
		return false
	})
	f1.cut(true)
	close(hold)
	if err := <-done; err != nil {
		t.Fatalf("the approved signature never came: %v", err)
	}
	signs := 0
	for _, d := range h.decisions() {
		if d.Call.Method == nip46.MethodSignEvent {
			signs++
		}
	}
	if signs != 1 {
		t.Errorf("the policy was asked %d times", signs)
	}
}

// A copy of the request that a second relay brings after the answer is
// answered there too, without asking the policy again.
func TestServerAnswersALateCopy(t *testing.T) {
	r1, r2 := startRelay(t), startRelay(t)
	late := newFront(t, r2, &front{pass: make(chan struct{})})
	h := startServer(t, ServerConfig{Relays: []string{r1, late.url}})

	// The app hears the second relay only.
	app, err := nip46.NewLocalKey(peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	pool := relayclient.NewSharedPool(relayclient.SharedPoolConfig{})
	defer pool.Close()
	ctx := ctx20(t)
	sub, err := pool.Subscribe(ctx, relayclient.SubscribeRequest{Relays: []string{r2}, WaitReady: true, Filters: []nip01.SubscriptionFilter{{
		Kinds: []int{nip46.KindRequest}, Authors: []string{h.srv.TransportPubKey()},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	req, id, err := nip46.NewRequestEventWith(ctx, app, h.srv.TransportPubKey(), nip46.MethodPing, nil, nip46.EncryptionNIP44V2)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range pool.Publish(ctx, []string{r1, r2}, req) {
		if !res.Outcome.Stored() {
			t.Fatalf("publish: %+v", res)
		}
	}
	waitTrue(t, "the decision", func() bool { return len(h.decisions()) == 1 })
	select {
	case re := <-sub.Events():
		t.Fatalf("an answer on relay 2 before the request came over it: %s", re.Event.ID)
	default:
	}
	close(late.pass)
	select {
	case re := <-sub.Events():
		resp, err := nip46.ParseResponseEventWith(ctx, app, re.Event, nip46.EncryptionNIP44V2)
		if err != nil || resp.RequestID != id || resp.Result != "pong" {
			t.Fatalf("answer %+v, %v", resp, err)
		}
	case <-ctx.Done():
		t.Fatal("no answer on relay 2")
	}
	if n := len(h.decisions()); n != 1 {
		t.Errorf("%d decisions for one request", n)
	}
}

// Request ids cost the server a fixed size, and an absurd one is dropped.
func TestServerDropsAHugeRequestID(t *testing.T) {
	logs := make(chan string, 64)
	h := startServer(t, ServerConfig{Logf: func(f string, a ...any) {
		select {
		case logs <- fmt.Sprintf(f, a...):
		default:
		}
	}})
	app, err := nip46.NewLocalKey(peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctx20(t)
	content, err := app.Encrypt(ctx, nip46.EncryptionNIP04, h.srv.TransportPubKey(), `{"id":"`+strings.Repeat("a", maxRequestID+1)+`","method":"ping","params":[]}`)
	if err != nil {
		t.Fatal(err)
	}
	req := nip01.NewEvent(nip46.KindRequest, content, []string{"p", h.srv.TransportPubKey()})
	if err := app.Sign(ctx, req); err != nil {
		t.Fatal(err)
	}
	pool := relayclient.NewSharedPool(relayclient.SharedPoolConfig{})
	defer pool.Close()
	if res := pool.Publish(ctx, []string{h.relay}, req); !res[0].Outcome.Stored() {
		t.Fatalf("publish: %+v", res[0])
	}
	for {
		select {
		case l := <-logs:
			if !strings.Contains(l, "with an id of 1025 bytes") {
				continue
			}
			h.srv.seen.mu.Lock()
			defer h.srv.seen.mu.Unlock()
			if len(h.srv.seen.set) != 0 || len(h.decisions()) != 0 {
				t.Fatal("the request was served")
			}
			return
		case <-ctx.Done():
			t.Fatal("the request was not dropped")
		}
	}
}

// One call waiting for the signer to confirm the user does not hold
// another past its own deadline.
func TestVerifyHonoursEachCallsContext(t *testing.T) {
	asked := make(chan struct{}, 8)
	h := startServer(t, ServerConfig{Silent: func(c *Call) bool {
		if c.Method == nip46.MethodGetPublicKey {
			asked <- struct{}{}
			return true
		}
		return false
	}})
	user, err := nip46.NewLocalKey(userPriv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ResumeOffline(Session{SignerPubKey: h.srv.TransportPubKey(), UserPubKey: user.PubKey(), Relays: []string{h.relay}, ClientKey: peerPriv}, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	first, stop := context.WithCancel(ctx20(t))
	done := make(chan error, 1)
	go func() { done <- c.Sign(first, note("a")) }()
	<-asked // the first call holds the verification now
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = c.Sign(ctx, note("b"))
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, relayclient.ErrNotSent) || time.Since(start) > 5*time.Second {
		t.Fatalf("a call with a 50ms deadline: %v after %v", err, time.Since(start))
	}
	stop()
	if err := <-done; !errors.Is(err, context.Canceled) || !errors.Is(err, relayclient.ErrMaybeSent) {
		t.Fatalf("the first call: %v", err)
	}
}

// A relay that never sends EOSE does not stop a client that has another.
func TestDialWithARelayThatNeverSendsEOSE(t *testing.T) {
	h := startServer(t, ServerConfig{})
	mute := newFront(t, startRelay(t), &front{dropPrefix: `["EOSE"`})
	c := dialOn(t, h, h.relay, mute.url)
	if err := c.Ping(ctx20(t)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	p, err := NewPairing([]string{h.relay, mute.url}, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if d := time.Since(start); d >= pairingReadyWait {
		t.Errorf("NewPairing waited %v for a relay that never says it is ready", d)
	}
}

// A relay that passes requests on but never says OK: the call waits for
// the answer, and gets it.
func TestCallThroughARelayWithoutOK(t *testing.T) {
	hold := make(chan struct{})
	h := startServer(t, ServerConfig{Delay: func(*Call) time.Duration { <-hold; return 0 }})
	pool := relayclient.NewSharedPool(relayclient.SharedPoolConfig{PublishTimeout: 200 * time.Millisecond})
	defer pool.Close()
	f := newFront(t, h.relay, &front{dropPrefix: `["OK"`})
	uri, err := h.srv.NewBunkerURI(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := ParseURI(uri)
	u.Relays = []string{f.url}
	time.AfterFunc(500*time.Millisecond, func() { close(hold) }) // past PublishTimeout
	c, err := Dial(ctx20(t), u.String(), ClientOptions{Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// The query of a relay URL is dialed.
func TestClientDialsTheRelaysQuery(t *testing.T) {
	h := startServer(t, ServerConfig{})
	f := newFront(t, h.relay, &front{})
	dialOn(t, h, f.url+"/?token=abc")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(f.paths[0], "token=abc") {
		t.Fatalf("dialed as %q", f.paths[0])
	}
}
