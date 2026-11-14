package bunker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip46"
)

// A policy sends an auth challenge for sign_event and holds it until the
// user approves; the client learns the URL with the request it is for.
func TestAuthChallengeNamesItsRequest(t *testing.T) {
	approve := make(chan struct{})
	sendErr := make(chan error, 1)
	h := startServer(t, ServerConfig{Policy: PolicyFunc(func(ctx context.Context, c *Call) error {
		if c.Method != nip46.MethodSignEvent {
			return nil
		}
		if err := c.SendAuthURL(ctx, "javascript:alert(1)"); !errors.Is(err, nip46.ErrBadAuthURL) {
			sendErr <- err
			return nip46.Deny("bad")
		}
		if err := c.SendAuthURL(ctx, "https://approve.example/"+c.ID); err != nil {
			sendErr <- err
			return nip46.Deny("no relay")
		}
		select {
		case <-approve:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})})

	var mu sync.Mutex
	var global []AuthChallenge
	var urls []string
	c := dial(t, h, ClientOptions{
		OnAuthURL:       func(u string) { mu.Lock(); urls = append(urls, u); mu.Unlock() },
		OnAuthChallenge: func(a AuthChallenge) { mu.Lock(); global = append(global, a); mu.Unlock() },
	})

	mine := make(chan AuthChallenge, 1)
	ctx := WithAuthHandler(ctx5(t), func(a AuthChallenge) { mine <- a })
	done := make(chan error, 1)
	ev := note("needs approval")
	go func() { done <- c.Sign(ctx, ev) }()

	var a AuthChallenge
	select {
	case a = <-mine:
	case err := <-sendErr:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("no auth challenge")
	}
	if a.Method != nip46.MethodSignEvent || a.RequestID == "" || a.URL != "https://approve.example/"+a.RequestID {
		t.Fatalf("challenge %+v", a)
	}
	select {
	case err := <-done:
		t.Fatalf("Sign returned before approval: %v", err)
	default:
	}
	close(approve)
	if err := <-done; err != nil || ev.Verify() != nil {
		t.Fatalf("Sign after approval: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(global) != 0 || len(urls) != 1 || urls[0] != a.URL {
		t.Fatalf("the per-call handler replaces OnAuthChallenge (got %+v); OnAuthURL still hears it (%q)", global, urls)
	}
}

func TestSendAuthURLWithoutRelay(t *testing.T) {
	var got error
	srv := policyServer(t, PolicyFunc(func(ctx context.Context, c *Call) error {
		got = c.SendAuthURL(ctx, "https://approve.example/")
		return nil
	}))
	handle(t, context.Background(), srv, nip46.MethodPing)
	if !errors.Is(got, ErrNoRelay) {
		t.Fatalf("SendAuthURL through Handle: %v", got)
	}
}

// A sign_event held for approval behind an auth challenge does not hold the
// app's other requests: a ping and another sign_event are answered
// meanwhile, then the held one completes once approved.
func TestHeldRequestDoesNotBlockTheClient(t *testing.T) {
	approve := make(chan struct{})
	h := startServer(t, ServerConfig{Policy: PolicyFunc(func(ctx context.Context, c *Call) error {
		if c.Method != nip46.MethodSignEvent || c.Event.Content != "held" {
			return nil
		}
		if err := c.SendAuthURL(ctx, "https://approve.example/"+c.ID); err != nil {
			return err
		}
		select {
		case <-approve:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})})
	c := dial(t, h, ClientOptions{})

	challenged := make(chan AuthChallenge, 1)
	held := note("held")
	done := make(chan error, 1)
	go func() {
		done <- c.Sign(WithAuthHandler(ctx5(t), func(a AuthChallenge) { challenged <- a }), held)
	}()
	select {
	case <-challenged:
	case <-time.After(5 * time.Second):
		t.Fatal("no auth challenge for the held request")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("ping while a sign_event is held: %v", err)
	}
	other := note("not held")
	if err := c.Sign(ctx, other); err != nil || other.Verify() != nil {
		t.Fatalf("sign_event while another is held: %v", err)
	}
	select {
	case err := <-done:
		t.Fatalf("the held request answered before approval: %v", err)
	default:
	}
	close(approve)
	if err := <-done; err != nil || held.Verify() != nil {
		t.Fatalf("the held request after approval: %v", err)
	}
}
