package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip47"
)

// runWallet answers get_balance with 21 and anything else with
// NOT_IMPLEMENTED, on relay, until the test ends. It sends a notification
// after each answer.
func runWallet(t *testing.T, relay *scriptRelay, cfg *ConnectionConfig) *keys.Secret {
	t.Helper()
	wallet, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	pool := fastPool(SharedPoolConfig{Connection: cfg})
	ctx, cancel := context.WithCancel(context.Background())
	sub, err := pool.Subscribe(ctx, SubscribeRequest{Relays: []string{relay.url.String()},
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{nip47.KindNWCRequest}, Tags: map[string][]string{"p": {wallet.PubKey()}}}}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for re := range sub.Events() {
			req, err := nip47.ParseRequestEventWith(ctx, wallet, re.Event)
			if err != nil {
				continue
			}
			enc := nip47.EncryptionNIP04
			for _, tag := range re.Event.Tags {
				if len(tag) > 1 && tag[0] == "encryption" {
					enc = tag[1]
				}
			}
			var resp *nip01.Event
			if req.Method == nip47.MethodGetBalance {
				resp, err = nip47.NewResponseEventWith(ctx, wallet, re.Event.PubKey, req.Method, nip47.GetBalanceResult{BalanceMloki: 21}, re.Event, enc)
			} else {
				resp, err = nip47.NewErrorResponseEventWith(ctx, wallet, re.Event.PubKey, req.Method, nip47.Error{Code: nip47.ErrNotImplemented, Message: "no"}, re.Event, enc)
			}
			if err != nil {
				t.Errorf("wallet: %v", err)
				continue
			}
			pool.Publish(ctx, []string{relay.url.String()}, resp)
			n, err := nip47.NewNotificationEventWith(ctx, wallet, re.Event.PubKey, nip47.Notification{NotificationType: "payment_received"}, true)
			if err == nil {
				pool.Publish(ctx, []string{relay.url.String()}, n)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		pool.Close()
	})
	return wallet
}

func TestPoolNWCClientCalls(t *testing.T) {
	relay := newScriptRelay(t, &scriptRelay{}, false)
	wallet := runWallet(t, relay, nil)
	app, _ := keys.GenerateSecret()
	pool := fastPool(SharedPoolConfig{})
	defer pool.Close()

	for _, enc := range []string{nip47.EncryptionNIP44V2, nip47.EncryptionNIP04} {
		c, err := NewPoolNWCClient(pool, app, wallet.PubKey(), []string{relay.url.String()}, enc)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var bal nip47.GetBalanceResult
		if err := c.CallInto(ctx, nip47.MethodGetBalance, nil, &bal); err != nil || bal.BalanceMloki != 21 {
			t.Fatalf("%s: get_balance = %+v, %v", enc, bal, err)
		}
		var we *WalletError
		if err := c.CallInto(ctx, nip47.MethodGetInfo, nil, nil); !errors.As(err, &we) || we.Code != nip47.ErrNotImplemented {
			t.Fatalf("%s: get_info = %v", enc, err)
		}
		cancel()
	}

	c, _ := NewPoolNWCClient(pool, app, wallet.PubKey(), []string{relay.url.String()}, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	notes, err := c.Notifications(ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the notification subscription starts at now
	if _, err := c.Call(ctx, nip47.MethodGetBalance, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-notes:
		if n.NotificationType != "payment_received" {
			t.Fatalf("notification %+v", n)
		}
	case <-ctx.Done():
		t.Fatal("no notification")
	}
}

func TestPoolNWCClientFailsWhenNoRelayTakesIt(t *testing.T) {
	relay := newScriptRelay(t, &scriptRelay{refuse: "blocked: no NWC here"}, false)
	app, _ := keys.GenerateSecret()
	wallet, _ := keys.GenerateSecret()
	pool := fastPool(SharedPoolConfig{})
	defer pool.Close()
	c, err := NewPoolNWCClient(pool, app, wallet.PubKey(), []string{relay.url.String()}, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Call(ctx, nip47.MethodGetBalance, nil); err == nil || ctx.Err() != nil {
		t.Fatalf("got %v (ctx %v)", err, ctx.Err())
	}
	if _, err := NewPoolNWCClient(pool, app, "nothex", []string{relay.url.String()}, ""); err == nil {
		t.Fatal("bad wallet pubkey accepted")
	}
}

func TestNWCClientWithKeyAndConnectionConfig(t *testing.T) {
	relay := newScriptRelay(t, &scriptRelay{}, true)
	roots := x509.NewCertPool()
	roots.AddCert(relay.srv.Certificate())
	cfg := &ConnectionConfig{TLSClientConfig: &tls.Config{RootCAs: roots}}
	wallet := runWallet(t, relay, cfg)
	app, _ := keys.GenerateSecret()

	pairing := &nip47.PairingInfo{WalletPubkey: wallet.PubKey(), RelayURLs: []string{relay.url.String()}} // no Secret: the key is the app's
	c, err := NewNWCClient(context.Background(), pairing, "", WithNWCKey(app), WithNWCConnectionConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bal, err := c.GetBalance(ctx)
	if err != nil || bal.BalanceMloki != 21 {
		t.Fatalf("get_balance = %+v, %v", bal, err)
	}

	// Without the relay's root the TLS handshake fails.
	if _, err := NewNWCClient(context.Background(), pairing, "", WithNWCKey(app)); err == nil {
		t.Fatal("dialled a self-signed relay without its root")
	}
	// Without a key, the pairing must carry a valid secret.
	if _, err := NewNWCClient(context.Background(), pairing, "", WithNWCConnectionConfig(cfg)); err == nil {
		t.Fatal("no key and no secret accepted")
	}
}
