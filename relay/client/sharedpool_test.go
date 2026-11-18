package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip42"
	"github.com/ohstr/nmilat/wire"
)

// scriptRelay is a small in-memory relay: it stores what it accepts,
// answers a REQ with the stored events oldest first then EOSE and keeps it
// live, and records each REQ's filters. With requireAuth it challenges on
// connect and answers EVENT and REQ with "auth-required:" until AUTH.
type scriptRelay struct {
	t           *testing.T
	requireAuth bool
	// refuse, when set, answers every EVENT with OK false and this message.
	refuse string
	// reqDelay registers each REQ (and sends its EOSE) that long after it
	// arrives, as a relay querying its store first does; ephemeral keeps
	// no event, so one sent before a REQ registered is gone.
	reqDelay  time.Duration
	ephemeral bool
	// noEOSE sends a REQ's stored events but never its EOSE; closeReq,
	// when set, answers every REQ (once authenticated, with requireAuth)
	// with CLOSED and this message; refuseAuth answers every AUTH with OK
	// false and this message.
	noEOSE     bool
	closeReq   string
	refuseAuth string
	// rawEvents are sent verbatim, in order, to every REQ before the
	// stored events, whatever its filters.
	rawEvents []json.RawMessage

	mu     sync.Mutex
	events []*nip01.Event
	reqs   []nip01.SubscriptionFilter
	conns  map[*scriptConn]bool
	authed []string
	url    *url.URL
	srv    *httptest.Server
}

type scriptConn struct {
	mu   sync.Mutex
	ws   *websocket.Conn
	subs map[string]*nip01.SubscriptionFilterGroup
}

func (c *scriptConn) send(m json.Marshaler) {
	b, err := m.MarshalJSON()
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.ws.WriteMessage(websocket.TextMessage, b)
}

const scriptChallenge = "script-challenge"

func newScriptRelay(t *testing.T, r *scriptRelay, tlsOn bool) *scriptRelay {
	t.Helper()
	r.t, r.conns = t, map[*scriptConn]bool{}
	up := websocket.Upgrader{}
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ws, err := up.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		c := &scriptConn{ws: ws, subs: map[string]*nip01.SubscriptionFilterGroup{}}
		r.mu.Lock()
		r.conns[c] = true
		r.mu.Unlock()
		defer func() {
			r.mu.Lock()
			delete(r.conns, c)
			r.mu.Unlock()
		}()
		if r.requireAuth {
			c.send(&wire.AuthChallengeResponse{Challenge: scriptChallenge})
		}
		authed := false
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var payload wire.RelayPayload
			if err := json.Unmarshal(data, &payload); err != nil {
				return
			}
			switch p := payload.Packet.(type) {
			case *wire.AuthPacket:
				if r.refuseAuth != "" {
					c.send(&wire.OkSubscriptionResponse{EventID: p.Event.ID, Message: r.refuseAuth})
					continue
				}
				pk, err := nip42.VerifyAuthEvent(p.Event, scriptChallenge, r.url.String(), time.Now())
				if err != nil {
					c.send(&wire.OkSubscriptionResponse{EventID: p.Event.ID, Message: "invalid: " + err.Error()})
					continue
				}
				authed = true
				r.mu.Lock()
				r.authed = append(r.authed, pk)
				r.mu.Unlock()
				c.send(&wire.OkSubscriptionResponse{EventID: p.Event.ID, Accepted: true})
			case *wire.EventPacket:
				ev := p.Event
				switch {
				case r.requireAuth && !authed:
					c.send(&wire.OkSubscriptionResponse{EventID: ev.ID, Message: "auth-required: sign in"})
				case r.refuse != "":
					c.send(&wire.OkSubscriptionResponse{EventID: ev.ID, Message: r.refuse})
				default:
					dup := r.store(ev)
					msg := ""
					if dup {
						msg = "duplicate: have it"
					}
					c.send(&wire.OkSubscriptionResponse{EventID: ev.ID, Accepted: true, Message: msg})
				}
			case *wire.RequestPacket:
				r.mu.Lock()
				for _, f := range p.Filters.GetAll() {
					r.reqs = append(r.reqs, *f)
				}
				r.mu.Unlock()
				if r.requireAuth && !authed {
					c.send(&wire.ClosedSubscriptionResponse{SubscriptionID: p.SubscriptionID, Message: "auth-required: sign in"})
					continue
				}
				if r.closeReq != "" {
					c.send(&wire.ClosedSubscriptionResponse{SubscriptionID: p.SubscriptionID, Message: r.closeReq})
					continue
				}
				register := func() {
					for _, raw := range r.rawEvents {
						c.send(&wire.EventSubscriptionResponse{SubscriptionID: p.SubscriptionID, EventBytes: raw})
					}
					for _, ev := range r.query(p.Filters) {
						c.send(&wire.EventSubscriptionResponse{SubscriptionID: p.SubscriptionID, Event: ev})
					}
					c.mu.Lock()
					c.subs[p.SubscriptionID] = p.Filters
					c.mu.Unlock()
					if !r.noEOSE {
						c.send(&wire.EOSESubscriptionResponse{SubscriptionID: p.SubscriptionID})
					}
				}
				if r.reqDelay > 0 {
					time.AfterFunc(r.reqDelay, register)
				} else {
					register()
				}
			case *wire.ClosePacket:
				c.mu.Lock()
				delete(c.subs, p.SubscriptionID)
				c.mu.Unlock()
			}
		}
	})
	if tlsOn {
		r.srv = httptest.NewTLSServer(h)
	} else {
		r.srv = httptest.NewServer(h)
	}
	t.Cleanup(r.srv.Close)
	u, _ := url.Parse(r.srv.URL)
	u.Scheme = strings.Replace(u.Scheme, "http", "ws", 1)
	u.Path = "/"
	r.url = u
	return r
}

// store keeps ev and sends it to every live subscription it matches; it
// reports whether ev was there already.
func (r *scriptRelay) store(ev *nip01.Event) bool {
	r.mu.Lock()
	if slices.ContainsFunc(r.events, func(e *nip01.Event) bool { return e.ID == ev.ID }) {
		r.mu.Unlock()
		return true
	}
	if !r.ephemeral {
		r.events = append(r.events, ev)
	}
	conns := make([]*scriptConn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		c.mu.Lock()
		var ids []string
		for id, g := range c.subs {
			if g.Match(ev) {
				ids = append(ids, id)
			}
		}
		c.mu.Unlock()
		for _, id := range ids {
			c.send(&wire.EventSubscriptionResponse{SubscriptionID: id, Event: ev})
		}
	}
	return false
}

func (r *scriptRelay) query(g *nip01.SubscriptionFilterGroup) []*nip01.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*nip01.Event
	for _, ev := range r.events {
		if g.Match(ev) {
			out = append(out, ev)
		}
	}
	return out
}

func (r *scriptRelay) lastReq() nip01.SubscriptionFilter {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		return nip01.SubscriptionFilter{}
	}
	return r.reqs[len(r.reqs)-1]
}

func (r *scriptRelay) reqCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

// dropAll closes every live connection, as a network blip would.
func (r *scriptRelay) dropAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		_ = c.ws.Close()
	}
}

func fastPool(cfg SharedPoolConfig) *SharedPool {
	cfg.ReconnectBase, cfg.ReconnectMax = 20*time.Millisecond, 100*time.Millisecond
	if cfg.PublishTimeout == 0 {
		cfg.PublishTimeout = 3 * time.Second
	}
	return NewSharedPool(cfg)
}

func note(t *testing.T, at uint64, content string) *nip01.Event {
	t.Helper()
	return signedNote(t, 1, at, content)
}

func receive(t *testing.T, s *Subscription, n int) []RelayEvent {
	t.Helper()
	var got []RelayEvent
	timeout := time.After(5 * time.Second)
	for len(got) < n {
		select {
		case ev, ok := <-s.Events():
			if !ok {
				t.Fatalf("subscription closed after %d of %d events", len(got), n)
			}
			got = append(got, ev)
		case <-timeout:
			t.Fatalf("got %d of %d events", len(got), n)
		}
	}
	return got
}

func noMore(t *testing.T, s *Subscription) {
	t.Helper()
	select {
	case ev := <-s.Events():
		t.Fatalf("unexpected event %s from %s", ev.Event.ID, ev.Relay)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestSharedPoolPublishClassifies(t *testing.T) {
	a := newScriptRelay(t, &scriptRelay{}, false)
	b := newScriptRelay(t, &scriptRelay{refuse: "blocked: not today"}, false)
	c := newScriptRelay(t, &scriptRelay{refuse: "rate-limited: slow down"}, false)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()

	ev := note(t, 1_700_000_000, "hello")
	// a twice (another spelling), b, c, and something that is not a relay.
	aAlt := strings.TrimSuffix(a.url.String(), "/")
	res := p.Publish(context.Background(), []string{a.url.String(), b.url.String(), aAlt, c.url.String(), "https://nope"}, ev)
	want := []struct {
		relay   string
		outcome PublishOutcome
	}{{a.url.String(), Published}, {b.url.String(), Refused}, {c.url.String(), Failed}, {"https://nope", Refused}}
	if len(res) != len(want) {
		t.Fatalf("results %+v", res)
	}
	for i, w := range want {
		if res[i].Relay != w.relay || res[i].Outcome != w.outcome {
			t.Errorf("result %d = %+v, want %s %s", i, res[i], w.relay, w.outcome)
		}
	}
	if res[0].RTT <= 0 || res[1].Reason != "blocked: not today" {
		t.Errorf("RTT/reason: %+v", res[:2])
	}
	again := p.Publish(context.Background(), []string{a.url.String()}, ev)
	if again[0].Outcome != Duplicate || !again[0].Outcome.Stored() {
		t.Errorf("republish = %+v", again[0])
	}
	h := healthOf(t, p, a.url.String())
	if h.Published != 2 || !h.Connected || h.RTT <= 0 {
		t.Errorf("health of a: %+v", h)
	}
	if hb := healthOf(t, p, b.url.String()); hb.Refused != 1 {
		t.Errorf("health of b: %+v", hb)
	}
	if hc := healthOf(t, p, c.url.String()); hc.Failed != 1 {
		t.Errorf("health of c: %+v", hc)
	}
}

func healthOf(t *testing.T, p *SharedPool, relay string) RelayHealth {
	t.Helper()
	for _, h := range p.Health() {
		if h.URL == relay {
			return h
		}
	}
	t.Fatalf("no health for %s in %+v", relay, p.Health())
	return RelayHealth{}
}

func TestSharedPoolSubscribeDedupesAndKeepsOrder(t *testing.T) {
	a := newScriptRelay(t, &scriptRelay{}, false)
	b := newScriptRelay(t, &scriptRelay{}, false)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()

	var stored []*nip01.Event
	for i := range 5 {
		ev := note(t, uint64(1_700_000_000+i), fmt.Sprint("stored ", i))
		stored = append(stored, ev)
		a.store(ev)
		b.store(ev)
	}
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{a.url.String(), b.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := receive(t, s, 5)
	noMore(t, s)
	for _, ev := range stored {
		if !slices.ContainsFunc(got, func(r RelayEvent) bool { return r.Event.ID == ev.ID }) {
			t.Fatalf("missing %s", ev.Content)
		}
	}

	// Live events from one relay arrive in the order it sent them.
	var live []*nip01.Event
	for i := range 100 {
		live = append(live, note(t, uint64(1_700_001_000+i), fmt.Sprint("live ", i)))
	}
	go func() {
		for _, ev := range live {
			a.store(ev)
		}
	}()
	got = receive(t, s, len(live))
	for i, r := range got {
		if r.Event.ID != live[i].ID || r.Relay != a.url.String() {
			t.Fatalf("event %d is %q from %s, want %q", i, r.Event.Content, r.Relay, live[i].Content)
		}
	}
	if h := healthOf(t, p, a.url.String()); h.Received == 0 {
		t.Errorf("health: %+v", h)
	}
}

func TestSharedPoolResumesFromNewestLessOverlap(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	var disconnects sync.WaitGroup
	disconnects.Add(1)
	var once sync.Once
	p := fastPool(SharedPoolConfig{OnDisconnect: func(string, error, int) { once.Do(disconnects.Done) }})
	defer p.Close()

	first := note(t, 1_700_000_500, "first")
	r.store(first)
	s, err := p.Subscribe(context.Background(), SubscribeRequest{
		Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}, Since: 1_700_000_000}},
		Overlap: 100 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	receive(t, s, 1)
	if got := s.Since(); got != 1_700_000_400 {
		t.Fatalf("Since = %d, want newest - overlap", got)
	}

	r.dropAll()
	disconnects.Wait()
	// Published while the pool was away, dated before the newest seen but
	// inside the overlap (a back-dated gift wrap, say).
	missed := note(t, 1_700_000_450, "missed")
	r.store(missed)

	got := receive(t, s, 1)
	if got[0].Event.ID != missed.ID {
		t.Fatalf("got %q after the reconnection", got[0].Event.Content)
	}
	noMore(t, s) // "first" comes back with the overlap but is dropped by id
	if since := r.lastReq().Since; since != 1_700_000_400 {
		t.Fatalf("resumed REQ since %d, want 1700000400", since)
	}
	if h := healthOf(t, p, r.url.String()); !h.Connected || h.Since.IsZero() {
		t.Errorf("health %+v", h)
	}
}

func TestSharedPoolAuthenticatesOnDemand(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{requireAuth: true}, false)
	signer, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	stored := note(t, 1_700_000_000, "gated")
	r.events = append(r.events, stored)

	p := fastPool(SharedPoolConfig{Auth: signer})
	defer p.Close()
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// CLOSED auth-required: the pool authenticates and sends the REQ again.
	if got := receive(t, s, 1); got[0].Event.ID != stored.ID {
		t.Fatalf("got %q", got[0].Event.Content)
	}

	ev := note(t, 1_700_000_001, "after auth")
	res := p.Publish(context.Background(), []string{r.url.String()}, ev)
	if res[0].Outcome != Published {
		t.Fatalf("publish = %+v", res[0])
	}
	h := healthOf(t, p, r.url.String())
	if !h.Challenged || !h.Authenticated {
		t.Errorf("health %+v", h)
	}
	r.mu.Lock()
	authed := slices.Clone(r.authed)
	r.mu.Unlock()
	if len(authed) != 1 || authed[0] != signer.PubKey() {
		t.Errorf("relay saw AUTH from %v, want once from %s", authed, signer.PubKey())
	}
}

func TestSharedPoolWithoutAuthFailsGatedPublish(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{requireAuth: true}, false)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	res := p.Publish(context.Background(), []string{r.url.String()}, note(t, 1, "x"))
	if res[0].Outcome != Failed || !strings.HasPrefix(res[0].Reason, "auth-required:") {
		t.Fatalf("publish = %+v", res[0])
	}
	if h := healthOf(t, p, r.url.String()); !h.Challenged || h.Authenticated {
		t.Errorf("health %+v", h)
	}
	if err := p.Authenticate(context.Background(), r.url.String()); err == nil {
		t.Error("Authenticate without a signer succeeded")
	}
}

func TestSharedPoolAuthOnChallenge(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{requireAuth: true}, false)
	signer, _ := keys.GenerateSecret()
	p := fastPool(SharedPoolConfig{Auth: signer, AuthOnChallenge: true})
	defer p.Close()
	if _, err := p.Fetch(context.Background(), []string{r.url.String()}, nip01.SubscriptionFilter{Kinds: []int{1}}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "eager AUTH", func() bool { return healthOf(t, p, r.url.String()).Authenticated })
}

func TestSharedPoolAcceptAndInvalid(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	good := note(t, 1_700_000_000, "signed")
	unsigned := &nip01.Event{Kind: 1, PubKey: good.PubKey, CreatedAt: 1_700_000_001, Content: "unsigned", Tags: [][]string{}}
	_ = unsigned.Rehash()
	other := note(t, 1_700_000_002, "kind 1")
	other.Kind = 7 // tampered: neither matches the filter nor verifies
	r.events = append(r.events, good, unsigned, other)

	p := fastPool(SharedPoolConfig{})
	got, err := p.Fetch(context.Background(), []string{r.url.String()}, nip01.SubscriptionFilter{Kinds: []int{1}})
	p.Close()
	if err != nil || len(got) != 1 || got[0].Event.ID != good.ID {
		t.Fatalf("default Accept: %v %v", got, err)
	}

	// An application admitting unsigned events of its own (SNP-01 notes).
	p = fastPool(SharedPoolConfig{Accept: func(ev *nip01.Event) error {
		if ev.Sig == "" {
			return nil
		}
		return ev.Verify(nip01.WithoutPowCheck())
	}})
	defer p.Close()
	got, err = p.Fetch(context.Background(), []string{r.url.String()}, nip01.SubscriptionFilter{Kinds: []int{1}})
	if err != nil || len(got) != 2 {
		t.Fatalf("custom Accept: %v %v", got, err)
	}
	if h := healthOf(t, p, r.url.String()); h.Invalid != 0 {
		// The kind-7 event does not match a kind-1 REQ: the relay would
		// not send it, so it never reaches the pool.
		t.Errorf("health %+v", h)
	}
}

func TestSharedPoolBackpressureLosesNothing(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	const n = 300
	for i := range n {
		r.events = append(r.events, note(t, uint64(1_700_000_000+i), fmt.Sprint(i)))
	}
	p := fastPool(SharedPoolConfig{SubscriptionBuffer: 1})
	defer p.Close()
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	time.Sleep(200 * time.Millisecond) // a slow reader: the relay waits for it
	got := receive(t, s, n)
	for i, ev := range got {
		if ev.Event.Content != fmt.Sprint(i) {
			t.Fatalf("event %d is %q", i, ev.Event.Content)
		}
	}
}

func TestSharedPoolFetchGivesUpOnUnreachableRelay(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	ev := note(t, 1_700_000_000, "x")
	r.store(ev)
	p := fastPool(SharedPoolConfig{PublishTimeout: 300 * time.Millisecond, DialTimeout: 200 * time.Millisecond})
	defer p.Close()
	start := time.Now()
	got, err := p.Fetch(context.Background(), []string{r.url.String(), "ws://127.0.0.1:1/"}, nip01.SubscriptionFilter{Kinds: []int{1}})
	if err != nil || len(got) != 1 {
		t.Fatalf("Fetch = %v, %v", got, err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("Fetch took %v", time.Since(start))
	}
	waitUntil(t, "a failed attempt recorded", func() bool {
		h := healthOf(t, p, "ws://127.0.0.1:1/")
		return !h.Connected && h.Failures > 0 && h.LastError != ""
	})
}

func TestSharedPoolUsesTheConnectionTLSConfig(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, true)
	roots := x509.NewCertPool()
	roots.AddCert(r.srv.Certificate())
	p := fastPool(SharedPoolConfig{Connection: &ConnectionConfig{TLSClientConfig: &tls.Config{RootCAs: roots}}})
	defer p.Close()
	res := p.Publish(context.Background(), []string{r.url.String()}, note(t, 1, "tls"))
	if res[0].Outcome != Published {
		t.Fatalf("publish over TLS = %+v", res[0])
	}

	plain := fastPool(SharedPoolConfig{PublishTimeout: 500 * time.Millisecond})
	defer plain.Close()
	if res := plain.Publish(context.Background(), []string{r.url.String()}, note(t, 2, "tls")); res[0].Outcome != Failed {
		t.Fatalf("a self-signed relay without its root = %+v", res[0])
	}
}

func TestSharedPoolCloseEndsSubscriptions(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	p := fastPool(SharedPoolConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	s, err := p.Subscribe(ctx, SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "REQ sent", func() bool { return r.reqCount() > 0 })
	cancel()
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("cancelling the context did not end the subscription")
	}
	if _, ok := <-s.Events(); ok {
		t.Fatal("Events still open")
	}
	p.Close()
	if _, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{{}}}); err == nil {
		t.Fatal("Subscribe after Close succeeded")
	}
	if _, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{"https://x"}, Filters: []nip01.SubscriptionFilter{{}}}); err == nil {
		t.Fatal("a non-relay URL was accepted")
	}
}
