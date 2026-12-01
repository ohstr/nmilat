package bunker

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/nip46"
)

// slowREQProxy fronts relay and holds every REQ for delay while letting
// other messages through: a relay that registers a subscription some time
// after it arrives, so an ephemeral event sent meanwhile is lost.
func slowREQProxy(t *testing.T, relay string, delay time.Duration) string {
	t.Helper()
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = down.Close() }()
		upstream, _, err := websocket.DefaultDialer.Dial(relay, nil)
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		var wmu sync.Mutex
		send := func(m []byte) {
			wmu.Lock()
			defer wmu.Unlock()
			_ = upstream.WriteMessage(websocket.TextMessage, m)
		}
		go func() {
			for {
				_, m, err := upstream.ReadMessage()
				if err != nil {
					_ = down.Close()
					return
				}
				_ = down.WriteMessage(websocket.TextMessage, m)
			}
		}()
		for {
			_, m, err := down.ReadMessage()
			if err != nil {
				return
			}
			if bytes.HasPrefix(bytes.TrimSpace(m), []byte(`["REQ"`)) {
				time.AfterFunc(delay, func() { send(m) })
				continue
			}
			send(m)
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// The client's answer subscription reaches the relay late: Dial still gets
// the connect answer, because nothing is sent before the subscription is
// Ready.
func TestDialWaitsForTheAnswerSubscription(t *testing.T) {
	h := startServer(t, ServerConfig{})
	slow := slowREQProxy(t, h.relay, 500*time.Millisecond)
	uri, err := h.srv.NewBunkerURI(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := ParseURI(uri)
	u.Relays = []string{slow}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := Dial(ctx, u.String(), ClientOptions{})
	if err != nil {
		t.Fatalf("Dial through a relay slow to register the subscription: %v", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Sign(ctx, note("late subscription")); err != nil {
		t.Fatal(err)
	}

	// A pairing's URI is shown once its subscription is Ready.
	p, err := NewPairing([]string{slow}, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	select {
	case <-p.Ready():
	default:
		t.Fatal("NewPairing returned before its subscription was Ready")
	}
}

// The server's request subscription reaches the relay late: WaitReady
// holds until it is registered, so the first request is not lost.
func TestServerWaitReadyBeforeTheFirstRequest(t *testing.T) {
	relay := startRelay(t)
	slow := slowREQProxy(t, relay, 500*time.Millisecond)
	k, _ := nip46.NewLocalKey(userPriv)
	srv, err := NewServer(ServerConfig{Key: k, Relays: []string{slow}, Policy: PolicyFunc(func(context.Context, *Call) error { return nil })})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	start := time.Now()
	if err := srv.WaitReady(ctx5(t)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 400*time.Millisecond {
		t.Fatalf("WaitReady returned after %s, before the relay registered the subscription", time.Since(start))
	}
	uri, _ := srv.NewBunkerURI(time.Minute)
	u, _ := ParseURI(uri)
	u.Relays = []string{relay}
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dcancel()
	c, err := Dial(dctx, u.String(), ClientOptions{})
	if err != nil {
		t.Fatalf("the first request after WaitReady: %v", err)
	}
	_ = c.Close()
}
