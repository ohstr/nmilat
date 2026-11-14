package keys_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip04"
	"github.com/ohstr/nmilat/nip44"
)

const (
	aliceHex = "0000000000000000000000000000000000000000000000000000000000000003"
	bobHex   = "0000000000000000000000000000000000000000000000000000000000000005"
)

func secret(t *testing.T, h string) *keys.Secret {
	t.Helper()
	sk, _ := hex.DecodeString(h)
	k, err := keys.NewSecret(sk)
	if err != nil {
		t.Fatal(err)
	}
	clear(sk) // the Secret keeps its own copy
	return k
}

func TestSecretSigns(t *testing.T) {
	k := secret(t, aliceHex)
	ev := &nip01.Event{Kind: 1, Content: "hi", CreatedAt: 1}
	if err := k.Sign(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if ev.PubKey != k.PubKey() || ev.Verify() != nil || ev.Tags == nil {
		t.Fatalf("bad signature: %+v", ev)
	}
	ref := &nip01.Event{Kind: 1, Content: "hi", CreatedAt: 1, Tags: [][]string{}}
	if err := ref.Sign(aliceHex); err != nil {
		t.Fatal(err)
	}
	if ref.Sig != ev.Sig {
		t.Fatal("Secret and Event.Sign disagree")
	}
}

func TestSecretEncryptsInteroperably(t *testing.T) {
	ctx := context.Background()
	alice, bob := secret(t, aliceHex), secret(t, bobHex)
	for _, scheme := range []string{keys.SchemeNIP44V2, keys.SchemeNIP04} {
		ct, err := alice.Encrypt(ctx, scheme, bob.PubKey(), "hello")
		if err != nil {
			t.Fatal(scheme, err)
		}
		pt, err := bob.Decrypt(ctx, scheme, alice.PubKey(), ct)
		if err != nil || pt != "hello" {
			t.Fatalf("%s: %q %v", scheme, pt, err)
		}
		// The hex helpers open it too.
		var ref string
		if scheme == keys.SchemeNIP44V2 {
			ref, err = nip44.DecryptHex(ct, bobHex, alice.PubKey())
		} else {
			ref, err = nip04.Decrypt(ct, alice.PubKey(), bobHex)
		}
		if err != nil || ref != "hello" {
			t.Fatalf("%s hex: %q %v", scheme, ref, err)
		}
	}
	if _, err := alice.Encrypt(ctx, "nip44", bob.PubKey(), "x"); !errors.Is(err, keys.ErrUnsupportedScheme) {
		t.Fatalf("unknown scheme: %v", err)
	}
	ct, _ := alice.Encrypt(ctx, keys.SchemeNIP44V2, bob.PubKey(), "x")
	mk, err := bob.MessageKeys(ctx, alice.PubKey(), ct)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := nip44.OpenWithKeys(mk, ct); err != nil || pt != "x" {
		t.Fatalf("message keys: %q %v", pt, err)
	}
}

func TestSecretZero(t *testing.T) {
	k, err := keys.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PubKey()
	k.Zero()
	k.Zero()
	if k.PubKey() != pub {
		t.Fatal("pubkey must survive Zero")
	}
	ctx := context.Background()
	if err := k.Sign(ctx, &nip01.Event{}); !errors.Is(err, keys.ErrZeroed) {
		t.Fatalf("Sign after Zero: %v", err)
	}
	if _, err := k.Encrypt(ctx, keys.SchemeNIP44V2, pub, "x"); !errors.Is(err, keys.ErrZeroed) {
		t.Fatalf("Encrypt after Zero: %v", err)
	}
	if _, err := k.ConversationKey(pub); !errors.Is(err, keys.ErrZeroed) {
		t.Fatalf("ConversationKey after Zero: %v", err)
	}
}

func TestNewSecretRefusesBadKeys(t *testing.T) {
	for _, sk := range [][]byte{nil, make([]byte, 32), make([]byte, 33)} {
		if _, err := keys.NewSecret(sk); err == nil {
			t.Errorf("%x accepted", sk)
		}
	}
}
