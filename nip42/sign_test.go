package nip42

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
)

func TestSignAndVerifyAuthEvent(t *testing.T) {
	k, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_700_000_000, 0)
	ev, err := SignAuthEvent(context.Background(), k, "ch", "wss://Relay.Example:443", at)
	if err != nil {
		t.Fatal(err)
	}
	if ev.CreatedAt != uint64(at.Unix()) || ev.PubKey != k.PubKey() {
		t.Fatalf("event %+v", ev)
	}
	// The relay knows itself as wss://relay.example/: the same relay.
	pk, err := VerifyAuthEvent(ev, "ch", "wss://relay.example/", at.Add(time.Minute))
	if err != nil || pk != k.PubKey() {
		t.Fatalf("VerifyAuthEvent = %s, %v", pk, err)
	}
	if _, err := VerifyAuthEvent(ev, "ch", "wss://relay.example/other", at); !errors.Is(err, ErrRelayTagMismatch) {
		t.Fatalf("other path: %v", err)
	}
	if _, err := VerifyAuthEvent(ev, "other", "wss://relay.example/", at); !errors.Is(err, ErrChallengeMismatch) {
		t.Fatalf("challenge: %v", err)
	}
	if _, err := VerifyAuthEvent(ev, "ch", "wss://relay.example/", at.Add(AuthWindow+time.Second)); !errors.Is(err, ErrTimestampOutOfSync) {
		t.Fatalf("window: %v", err)
	}
	forged := ev.Copy()
	forged.Sig = forged.Sig[:len(forged.Sig)-2] + "00"
	if _, err := VerifyAuthEvent(forged, "ch", "wss://relay.example/", at); err == nil {
		t.Fatal("a bad signature verified")
	}
}

// liar reports one pubkey and signs with another key.
type liar struct{ real, claimed *keys.Secret }

func (l liar) PubKey() string                                  { return l.claimed.PubKey() }
func (l liar) Sign(ctx context.Context, ev *nip01.Event) error { return l.real.Sign(ctx, ev) }

func TestSignAuthEventRefusesAMismatchedSigner(t *testing.T) {
	a, _ := keys.GenerateSecret()
	b, _ := keys.GenerateSecret()
	if _, err := SignAuthEvent(context.Background(), liar{a, b}, "ch", "wss://r.example/", time.Now()); !errors.Is(err, ErrSignerMismatch) {
		t.Fatalf("got %v", err)
	}
	if _, err := SignAuthEvent(context.Background(), nil, "ch", "wss://r.example/", time.Now()); err == nil {
		t.Fatal("nil signer accepted")
	}
}
