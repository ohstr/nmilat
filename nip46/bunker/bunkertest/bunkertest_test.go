package bunkertest_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip11"
	"github.com/ohstr/nmilat/nip46"
	"github.com/ohstr/nmilat/nip46/bunker"
	"github.com/ohstr/nmilat/nip46/bunker/bunkertest"
	"github.com/ohstr/nmilat/relay"
)

const userPriv = "0000000000000000000000000000000000000000000000000000000000000003"

func startRelay(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "bunkertest-relay-*.db")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	t.Cleanup(func() { _ = os.Remove(f.Name()) })
	rl, err := relay.New(f.Name(), &nip11.Metadata{Name: "test", Limitation: nip11.Limitation{MaxMessageLength: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rl)
	t.Cleanup(func() {
		srv.Close()
		_ = rl.Close()
	})
	return "ws://" + srv.Listener.Addr().String()
}

// A signer built on bunker.Server sends a javascript: auth challenge, which
// reaches the client as sent, for the client's own check to refuse.
func TestSendAuthURLUnchecked(t *testing.T) {
	const hostile = "javascript:alert(1)"
	key, _ := nip46.NewLocalKey(userPriv)
	sent := make(chan error, 1)
	seen := make(chan struct{})
	srv, err := bunker.NewServer(bunker.ServerConfig{Key: key, Relays: []string{startRelay(t)}, Policy: bunker.PolicyFunc(func(ctx context.Context, c *bunker.Call) error {
		if c.Method != nip46.MethodSignEvent {
			return nil
		}
		if err := c.SendAuthURL(ctx, hostile); !errors.Is(err, nip46.ErrBadAuthURL) {
			t.Errorf("Call.SendAuthURL(%q) = %v", hostile, err)
		}
		err := bunkertest.SendAuthURL(ctx, c, hostile)
		sent <- err
		if err != nil {
			return err
		}
		select { // the real answer waits until the client heard the challenge
		case <-seen:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { _ = srv.Run(ctx) }()
	if err := srv.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	uri, err := srv.NewBunkerURI(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	challenges := make(chan bunker.AuthChallenge, 1)
	c, err := bunker.Dial(ctx, uri, bunker.ClientOptions{OnAuthChallenge: func(a bunker.AuthChallenge) { challenges <- a }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ev := &nip01.Event{Kind: 1, Content: "x", Tags: [][]string{}, CreatedAt: 1700000000}
	done := make(chan error, 1)
	go func() { done <- c.Sign(ctx, ev) }()
	if err := <-sent; err != nil {
		t.Fatalf("bunkertest.SendAuthURL: %v", err)
	}
	select {
	case a := <-challenges:
		if a.URL != hostile || a.Method != nip46.MethodSignEvent {
			t.Errorf("challenge %+v", a)
		}
		if _, err := nip46.ParseAuthURL(a.URL); !errors.Is(err, nip46.ErrBadAuthURL) {
			t.Errorf("ParseAuthURL(%q) = %v", a.URL, err)
		}
	case <-ctx.Done():
		t.Error("no auth challenge")
	}
	close(seen)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Through Server.Handle there is no relay to send on.
func TestSendAuthURLWithoutRelay(t *testing.T) {
	key, _ := nip46.NewLocalKey(userPriv)
	var got error
	srv, _ := bunker.NewServer(bunker.ServerConfig{Key: key, Policy: bunker.PolicyFunc(func(ctx context.Context, c *bunker.Call) error {
		got = bunkertest.SendAuthURL(ctx, c, "javascript:alert(1)")
		return nil
	})})
	app, _ := nip46.NewLocalKey("0000000000000000000000000000000000000000000000000000000000000005")
	ev, _, err := nip46.NewRequestEvent(app.PrivKeyHex(), srv.TransportPubKey(), nip46.MethodPing, nil, nip46.EncryptionNIP44V2)
	if err != nil {
		t.Fatal(err)
	}
	_ = ev.Sign(app.PrivKeyHex())
	req, err := nip46.ParseRequestEvent(ev, userPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Handle(context.Background(), req, nip46.EncryptionNIP44V2); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(got, bunker.ErrNoRelay) {
		t.Fatalf("SendAuthURL through Handle: %v", got)
	}
}
