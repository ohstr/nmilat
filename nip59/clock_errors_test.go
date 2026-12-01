package nip59_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/nip59"
)

func TestWithNowSetsTheClock(t *testing.T) {
	ctx := context.Background()
	alice, bob := key(t, alicePriv), key(t, bobPriv)
	pinned := time.Unix(1_600_000_000, 0)
	now := nip59.WithNow(func() time.Time { return pinned })
	inWindow := func(what string, at uint64) {
		t.Helper()
		lo := uint64(pinned.Add(-48 * time.Hour).Unix())
		if at < lo || at > uint64(pinned.Unix()) {
			t.Fatalf("%s created_at %d outside [%d, %d]", what, at, lo, pinned.Unix())
		}
	}

	seal, err := nip59.Seal(ctx, alice, nip01.NewEvent(14, "hi"), bob.PubKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	inWindow("seal", seal.CreatedAt)
	wrap, err := nip59.WrapSeal(seal, bob.PubKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	inWindow("WrapSeal", wrap.CreatedAt)

	w, err := nip59.Wrap(nip01.NewUnsignedEvent(14, alice.PubKey(), "hi"), alicePriv, bob.PubKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	inWindow("Wrap", w.CreatedAt)
	_, s, err := nip59.UnwrapWithKey(w, bobPriv)
	if err != nil || s != alice.PubKey() {
		t.Fatalf("UnwrapWithKey: %s %v", s, err)
	}
	for i := 0; i < 20; i++ {
		if at := nip59.RandomizedCreatedAtFrom(pinned); at > uint64(pinned.Unix()) || at < uint64(pinned.Add(-48*time.Hour).Unix()) {
			t.Fatalf("RandomizedCreatedAtFrom %d out of window", at)
		}
	}
}

func TestUnwrapErrorsNameTheLayer(t *testing.T) {
	ctx := context.Background()
	alice, bob, mal := key(t, alicePriv), key(t, bobPriv), key(t, malPriv)
	_, seal, wrap := sealAndWrap(t, alice, bob.PubKey(), "hi")

	check := func(name string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", name, err, want)
		}
		if want != nip59.ErrRumorAuthor && !errors.Is(err, nip59.ErrNotWrap) {
			t.Fatalf("%s: %v must also match ErrNotWrap", name, err)
		}
	}

	// Wrong recipient: the wrap does not open.
	_, err := nip59.Unwrap(ctx, mal, wrap, nip59.OpenOptions{})
	check("wrong recipient", err, nip59.ErrBadWrap)

	tampered := wrap.Copy()
	tampered.Content = "x" + tampered.Content[1:]
	_, err = nip59.Unwrap(ctx, bob, tampered, nip59.OpenOptions{})
	check("tampered wrap", err, nip59.ErrBadWrap)

	badSeal := seal.Copy()
	badSeal.Sig = badSeal.Sig[:len(badSeal.Sig)-2] + "00"
	_, err = nip59.Unwrap(ctx, bob, badSeal, nip59.OpenOptions{})
	check("bad seal signature", err, nip59.ErrBadSeal)

	// A seal whose plaintext is a rumor by someone else.
	forged := sealOf(t, alice, bob.PubKey(), nip01.Event{PubKey: mal.PubKey(), Kind: 14, Tags: [][]string{}, Content: "x"})
	_, err = nip59.Unwrap(ctx, bob, forged, nip59.OpenOptions{})
	check("rumor author", err, nip59.ErrRumorAuthor)

	// A rumor with a wrong id.
	wrongID := sealOf(t, alice, bob.PubKey(), nip01.Event{ID: "00" + seal.ID[2:], PubKey: alice.PubKey(), Kind: 14, Tags: [][]string{}, Content: "x"})
	_, err = nip59.Unwrap(ctx, bob, wrongID, nip59.OpenOptions{})
	check("rumor id", err, nip59.ErrBadRumor)

	_, err = nip59.Unwrap(ctx, bob, &nip01.Event{Kind: 1}, nip59.OpenOptions{})
	check("not a wrap", err, nip59.ErrNotWrap)

	// UnwrapWithKey classifies the same way.
	w, err := nip59.Wrap(nip01.NewUnsignedEvent(14, alice.PubKey(), "hi"), alicePriv, bob.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = nip59.UnwrapWithKey(w, malPriv)
	check("UnwrapWithKey wrong recipient", err, nip59.ErrBadWrap)
}

// sealOf seals rumor exactly as given (no PrepareRumor), to build bad seals.
func sealOf(t *testing.T, sender interface {
	PubKey() string
	PrivKeyHex() string
}, to string, rumor nip01.Event) *nip01.Event {
	t.Helper()
	raw, err := json.Marshal(rumor)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := nip44.EncryptHex(string(raw), sender.PrivKeyHex(), to)
	if err != nil {
		t.Fatal(err)
	}
	seal := nip01.NewEvent(nip59.KindSeal, ct)
	if err := seal.Sign(sender.PrivKeyHex()); err != nil {
		t.Fatal(err)
	}
	return seal
}
