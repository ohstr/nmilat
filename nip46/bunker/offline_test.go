package bunker

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip46"
)

// ResumeOffline returns at once even with the signer silent, and confirms
// the user on the first call that signs.
func TestResumeOfflineVerifiesLater(t *testing.T) {
	var silent atomic.Bool
	h := startServer(t, ServerConfig{Silent: func(*Call) bool { return silent.Load() }})
	c := dial(t, h, ClientOptions{})
	sess := c.Session()
	_ = c.Close()
	silent.Store(true) // the signer stops answering

	start := time.Now()
	r, err := ResumeOffline(sess, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if time.Since(start) > time.Second || r.PubKey() != sess.UserPubKey {
		t.Fatalf("ResumeOffline took %s, pubkey %s", time.Since(start), r.PubKey())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := r.Sign(ctx, note("while down")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Sign with the signer down: %v", err)
	}

	silent.Store(false) // back
	ev := note("back")
	if err := r.Sign(ctx5(t), ev); err != nil || ev.PubKey != sess.UserPubKey {
		t.Fatalf("Sign once back: %v", err)
	}
	var gets int
	for _, d := range h.decisions() {
		if d.Call.Method == nip46.MethodGetPublicKey && d.Call.Client == sess.clientPubKey() {
			gets++
		}
	}
	if gets != 2 { // Dial's, then the one verification
		t.Fatalf("%d get_public_key", gets)
	}
	if err := r.Sign(ctx5(t), note("again")); err != nil {
		t.Fatal(err)
	}
}

func TestResumeOfflineRefusesAnotherUser(t *testing.T) {
	h := startServer(t, ServerConfig{})
	c := dial(t, h, ClientOptions{})
	sess := c.Session()
	_ = c.Close()

	other, _ := nip46.NewLocalKey(peerPriv)
	sess.UserPubKey = other.PubKey()
	r, err := ResumeOffline(sess, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if err := r.Ping(ctx5(t)); err != nil {
		t.Fatalf("ping needs no user: %v", err)
	}
	if err := r.Sign(ctx5(t), note("x")); !errors.Is(err, ErrUserMismatch) {
		t.Fatalf("Sign as another user: %v", err)
	}
	if _, err := r.Encrypt(ctx5(t), nip46.EncryptionNIP44V2, other.PubKey(), "x"); !errors.Is(err, ErrUserMismatch) {
		t.Fatalf("Encrypt as another user: %v", err)
	}
	if err := r.Verify(ctx5(t)); !errors.Is(err, ErrUserMismatch) {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := Resume(ctx5(t), sess, ClientOptions{}); !errors.Is(err, ErrUserMismatch) {
		t.Fatalf("Resume: %v", err)
	}

	for name, bad := range map[string]Session{
		"no user":   {SignerPubKey: sess.SignerPubKey, Relays: sess.Relays, ClientKey: sess.ClientKey},
		"no signer": {UserPubKey: sess.UserPubKey, Relays: sess.Relays, ClientKey: sess.ClientKey},
		"no relay":  {SignerPubKey: sess.SignerPubKey, UserPubKey: sess.UserPubKey, ClientKey: sess.ClientKey},
		"bad user":  {SignerPubKey: sess.SignerPubKey, UserPubKey: strings.Repeat("g", 64), Relays: sess.Relays, ClientKey: sess.ClientKey},
	} {
		if r, err := ResumeOffline(bad, ClientOptions{}); err == nil {
			_ = r.Close()
			t.Errorf("%s: ResumeOffline accepted %+v", name, bad)
		}
	}
}
