package nip59_test

import (
	"context"
	"testing"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip59"
)

func TestWrapSealWithAKeptWrapKey(t *testing.T) {
	ctx := context.Background()
	alice, bob := key(t, alicePriv), key(t, bobPriv)
	wrapKey, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	seal, err := nip59.Seal(ctx, alice, nip01.NewEvent(14, "hi"), bob.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := nip59.WrapSealWith(ctx, wrapKey, seal, bob.PubKey(), nip59.WithWrapExpiration(1_900_000_000))
	if err != nil {
		t.Fatal(err)
	}
	if wrap.PubKey != wrapKey.PubKey() || wrap.Verify() != nil {
		t.Fatalf("wrap not signed by the kept key: %+v", wrap)
	}
	opened, err := nip59.Unwrap(ctx, bob, wrap, nip59.OpenOptions{})
	if err != nil || opened.Rumor.Content != "hi" || opened.Sender != alice.PubKey() {
		t.Fatalf("Unwrap = %+v, %v", opened, err)
	}
	if _, err := nip59.WrapSealWith(ctx, alice, seal, bob.PubKey()); err == nil {
		t.Fatal("wrapping under the sender's own key was accepted")
	}
}
