package bunker

import (
	"strings"
	"testing"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip46"
	relayclient "github.com/ohstr/nmilat/relay/client"
)

func TestClientWithKeyObjectAndCallersPool(t *testing.T) {
	h := startServer(t, ServerConfig{})
	key, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	pool := relayclient.NewSharedPool(relayclient.SharedPoolConfig{})
	defer pool.Close()

	c := dial(t, h, ClientOptions{Key: key, Pool: pool})
	ev := note("through the caller's pool")
	if err := c.Sign(ctx5(t), ev); err != nil {
		t.Fatal(err)
	}
	user, _ := nip46.NewLocalKey(userPriv)
	if ev.PubKey != user.PubKey() || ev.Verify() != nil {
		t.Fatalf("signed %+v", ev)
	}
	sess := c.Session()
	if sess.ClientKey != "" {
		t.Fatalf("a Key-backed session must not carry a ClientKey: %q", sess.ClientKey)
	}
	// The signer saw the key object's pubkey as the client.
	var sawKey bool
	for _, d := range h.decisions() {
		if d.Call.Client == key.PubKey() {
			sawKey = true
		}
	}
	if !sawKey {
		t.Fatalf("no decision for client %s", key.PubKey())
	}
	// The pool is the caller's: it knows the relay, and Close leaves it open.
	if st := c.RelayStatuses(); len(st) != 1 || !st[0].Connected {
		t.Fatalf("statuses %+v", st)
	}
	_ = c.Close()
	if len(pool.Health()) != 1 {
		t.Fatalf("pool health %+v", pool.Health())
	}

	// Resume with the same Key, on the same pool.
	r, err := Resume(ctx5(t), sess, ClientOptions{Key: key, Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if err := r.Ping(ctx5(t)); err != nil {
		t.Fatal(err)
	}
}

func TestClientKeyOptionsConflict(t *testing.T) {
	key, _ := keys.GenerateSecret()
	_, err := NewPairing([]string{"wss://relay.example"}, ClientOptions{Key: key, ClientKey: strings.Repeat("1", 64)})
	if err == nil {
		t.Fatal("Key and ClientKey together were accepted")
	}
}
