package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip47"
	"github.com/ohstr/nmilat/wire"
)

// newSecret is a fresh key.
func newSecret(t *testing.T) *keys.Secret {
	t.Helper()
	k, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// walletRelay is a relay with a wallet behind it: it registers every REQ,
// counts each payment request it gets as paid, and then does what then
// says with it.
func walletRelay(t *testing.T, paid *atomic.Int32, then func(c *handConn, sub string, req *nip01.Event) bool) string {
	t.Helper()
	subs := make(chan string, 16)
	return handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		switch m := pkt.(type) {
		case *wire.RequestPacket:
			subs <- m.SubscriptionID
			c.say(&wire.EOSESubscriptionResponse{SubscriptionID: m.SubscriptionID})
		case *wire.EventPacket:
			paid.Add(1)
			return then(c, <-subs, m.Event)
		}
		return true
	})
}

func payThrough(t *testing.T, p *SharedPool, wallet string, wait time.Duration, relays ...string) error {
	t.Helper()
	c, err := NewPoolNWCClient(p, newSecret(t), wallet, relays, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	_, err = c.Call(ctx, nip47.MethodPayInvoice, nip47.PayInvoiceParams{Invoice: "lnbc1"})
	return err
}

// wantSent checks err says exactly one of ErrMaybeSent (maybe) and
// ErrNotSent.
func wantSent(t *testing.T, err error, maybe bool) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	if errors.Is(err, ErrMaybeSent) != maybe || errors.Is(err, ErrNotSent) == maybe {
		t.Fatalf("%v: ErrMaybeSent %v, ErrNotSent %v; want maybe sent: %v", err, errors.Is(err, ErrMaybeSent), errors.Is(err, ErrNotSent), maybe)
	}
}

// A relay that passes the request on without an OK, or loses the
// connection first, does not make a call fail as unsent: the wallet may
// have paid.
func TestPoolNWCCallAfterARelayWithoutOK(t *testing.T) {
	wallet := newSecret(t)
	answer := func(c *handConn, sub string, req *nip01.Event) bool {
		resp, err := nip47.NewResponseEventWith(context.Background(), wallet, req.PubKey, nip47.MethodPayInvoice, nip47.PayInvoiceResult{Preimage: "00"}, req, nip47.EncryptionNIP44V2)
		if err != nil {
			t.Error(err)
			return false
		}
		c.say(&wire.EventSubscriptionResponse{SubscriptionID: sub, Event: resp})
		return true
	}

	t.Run("answered later", func(t *testing.T) {
		var paid atomic.Int32
		u := walletRelay(t, &paid, func(c *handConn, sub string, req *nip01.Event) bool {
			time.Sleep(300 * time.Millisecond) // past PublishTimeout
			return answer(c, sub, req)
		})
		p := fastPool(SharedPoolConfig{PublishTimeout: 100 * time.Millisecond})
		defer p.Close()
		if err := payThrough(t, p, wallet.PubKey(), 10*time.Second, u); err != nil || paid.Load() != 1 {
			t.Fatalf("Call = %v after %d payments", err, paid.Load())
		}
	})

	for name, then := range map[string]func(*handConn, string, *nip01.Event) bool{
		"never answered":  func(*handConn, string, *nip01.Event) bool { return true },
		"connection lost": func(*handConn, string, *nip01.Event) bool { return false },
		"error": func(c *handConn, _ string, req *nip01.Event) bool {
			c.say(&wire.OkSubscriptionResponse{EventID: req.ID, Message: "error: could not store it"})
			return true
		},
		"stored": func(c *handConn, _ string, req *nip01.Event) bool {
			c.say(&wire.OkSubscriptionResponse{EventID: req.ID, Accepted: true})
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			var paid atomic.Int32
			u := walletRelay(t, &paid, then)
			p := fastPool(SharedPoolConfig{PublishTimeout: 100 * time.Millisecond})
			defer p.Close()
			err := payThrough(t, p, wallet.PubKey(), 600*time.Millisecond, u)
			wantSent(t, err, true)
			if !errors.Is(err, context.DeadlineExceeded) || paid.Load() != 1 {
				t.Fatalf("Call = %v after %d payments", err, paid.Load())
			}
		})
	}
}

// A request no relay took is safe to send again, and says so without
// waiting for ctx.
func TestPoolNWCCallThatWasNotSent(t *testing.T) {
	wallet := newSecret(t).PubKey()
	for _, refusal := range []string{"blocked: no NWC here", "rate-limited: slow down", "auth-required: who are you"} {
		r := newScriptRelay(t, &scriptRelay{refuse: refusal}, false)
		p := fastPool(SharedPoolConfig{})
		start := time.Now()
		err := payThrough(t, p, wallet, 20*time.Second, r.url.String())
		wantSent(t, err, false)
		if errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v after %v", refusal, err, time.Since(start))
		}
		p.Close()
	}

	p := fastPool(SharedPoolConfig{PublishTimeout: 10 * time.Second})
	defer p.Close()
	err := payThrough(t, p, wallet, 200*time.Millisecond, "ws://127.0.0.1:1/")
	wantSent(t, err, false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no relay up before ctx ended: %v", err)
	}
}

// One relay that never ends its stored events does not stop a call: the
// others get the request at once.
func TestPoolNWCCallWithARelayThatNeverSendsEOSE(t *testing.T) {
	good := newScriptRelay(t, &scriptRelay{}, false)
	mute := newScriptRelay(t, &scriptRelay{noEOSE: true}, false)
	wallet := runWallet(t, good, nil)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	c, err := NewPoolNWCClient(p, newSecret(t), wallet.PubKey(), []string{good.url.String(), mute.url.String()}, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := c.Call(ctx, nip47.MethodGetBalance, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > lateRelayWait {
		t.Errorf("the call took %v", d)
	}
	if _, err := c.Notifications(ctx); err != nil {
		t.Errorf("Notifications: %v", err)
	}
}

// A subscription's Publish gives a relay the event once it registered the
// subscription, so an ephemeral answer finds it there.
func TestSubscriptionPublishWaitsPerRelay(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{reqDelay: 200 * time.Millisecond, ephemeral: true}, false)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := p.Subscribe(ctx, SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{20001}}}})
	if err != nil {
		t.Fatal(err)
	}
	if res := s.Publish(ctx, signedNote(t, 20001, uint64(time.Now().Unix()), "x")); res[0].Outcome != Published {
		t.Fatalf("results %+v", res)
	}
	receive(t, s, 1)

	s.Close()
	res := s.Publish(ctx, signedNote(t, 20001, uint64(time.Now().Unix()), "y"))
	if res[0].Outcome != Failed || res[0].MaybeSent || MaybeSent(res) {
		t.Errorf("after Close: %+v", res)
	}
}

// PublishResult.MaybeSent tells the failures after which the event may be
// out from those after which it is not.
func TestPublishResultMaybeSent(t *testing.T) {
	for reason, want := range map[string]bool{
		"error: database locked": true, "": true, "something else": true,
		"rate-limited: slow down": false, "auth-required: sign in": false, "blocked: no": false, "invalid: bad": false,
	} {
		u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
			if ep, ok := pkt.(*wire.EventPacket); ok {
				c.say(&wire.OkSubscriptionResponse{EventID: ep.Event.ID, Message: reason})
			}
			return true
		})
		p := fastPool(SharedPoolConfig{})
		if res := p.Publish(context.Background(), []string{u}, note(t, 1, "x")); res[0].MaybeSent != want {
			t.Errorf("OK false %q: %+v, want MaybeSent %v", reason, res[0], want)
		}
		p.Close()
	}
}

// NWCClient makes the same difference: an error before the request went out
// and one after.
func TestNWCClientErrorSaysWhetherItWasSent(t *testing.T) {
	pay := nip47.PayInvoiceParams{Invoice: "lnbc1"}
	for name, stay := range map[string]bool{"no answer": true, "connection lost": false} {
		var paid atomic.Int32
		u := walletRelay(t, &paid, func(*handConn, string, *nip01.Event) bool { return stay })
		pairing := &nip47.PairingInfo{WalletPubkey: newSecret(t).PubKey(), RelayURLs: []string{u}}
		c, err := NewNWCClient(context.Background(), pairing, "", WithNWCKey(newSecret(t)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		_, err = c.PayInvoice(ctx, pay)
		wantSent(t, err, true)
		if paid.Load() != 1 || errors.Is(err, context.DeadlineExceeded) != stay {
			t.Errorf("%s: %v after %d payments", name, err, paid.Load())
		}

		c.Close()
		_, err = c.PayInvoice(context.Background(), pay)
		wantSent(t, err, false)
		cancel()
		_, err = c.PayInvoice(ctx, pay)
		wantSent(t, err, false)
	}
}

// The answer read just before the relay closed settles the call.
func TestNWCClientKeepsTheAnswerBeforeTheClose(t *testing.T) {
	wallet := newSecret(t)
	for range 25 {
		var paid atomic.Int32
		u := walletRelay(t, &paid, func(c *handConn, sub string, req *nip01.Event) bool {
			resp, err := nip47.NewResponseEventWith(context.Background(), wallet, req.PubKey, nip47.MethodPayInvoice, nip47.PayInvoiceResult{Preimage: "00"}, req, nip47.EncryptionNIP44V2)
			if err != nil {
				t.Error(err)
				return false
			}
			c.say(&wire.EventSubscriptionResponse{SubscriptionID: sub, Event: resp})
			c.goingAway()
			return true
		})
		c, err := NewNWCClient(context.Background(), &nip47.PairingInfo{WalletPubkey: wallet.PubKey(), RelayURLs: []string{u}}, "", WithNWCKey(newSecret(t)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if _, err := c.PayInvoice(ctx, nip47.PayInvoiceParams{Invoice: "lnbc1"}); err != nil {
			t.Fatal(err)
		}
		cancel()
		c.Close()
	}
}

type countingSigner struct {
	*keys.Secret
	n atomic.Int32
}

func (c *countingSigner) Sign(ctx context.Context, ev *nip01.Event) error {
	c.n.Add(1)
	return c.Secret.Sign(ctx, ev)
}

// A relay that challenges over and over gets a bounded number of
// signatures, and the pool goes on.
func TestSharedPoolBoundsAuthSignatures(t *testing.T) {
	challenged := make(chan struct{})
	u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if pkt == nil && c.n == 1 {
			for i := range 300 {
				c.say(&wire.AuthChallengeResponse{Challenge: fmt.Sprint("c", i)})
				if i%50 == 0 {
					time.Sleep(20 * time.Millisecond) // let the signer keep up
				}
			}
			close(challenged)
		}
		if ap, ok := pkt.(*wire.AuthPacket); ok {
			c.say(&wire.OkSubscriptionResponse{EventID: ap.Event.ID, Accepted: true})
		}
		if ep, ok := pkt.(*wire.EventPacket); ok {
			c.say(&wire.OkSubscriptionResponse{EventID: ep.Event.ID, Accepted: true})
		}
		return true
	})
	signer := &countingSigner{Secret: newSecret(t)}
	p := fastPool(SharedPoolConfig{Auth: signer, AuthOnChallenge: true})
	defer p.Close()
	ev := note(t, 1, "x")
	if res := p.Publish(context.Background(), []string{u}, ev); res[0].Outcome != Published {
		t.Fatalf("publish: %+v", res[0])
	}
	<-challenged
	waitUntil(t, "every challenge read", func() bool {
		r := p.relays[u]
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.challenge == "c299" && !r.eager
	})
	if n := signer.n.Load(); n < 1 || n > authBurst+1 {
		t.Errorf("%d signatures for 300 challenges, want at most %d", n, authBurst+1)
	}
}

func TestErrorTextNamesWhatIsKnown(t *testing.T) {
	err := maybeSent(notSent(context.Canceled)) // the first mark stays
	if !errors.Is(err, ErrNotSent) || errors.Is(err, ErrMaybeSent) || !strings.HasPrefix(err.Error(), "context canceled (") {
		t.Error(err)
	}
}
