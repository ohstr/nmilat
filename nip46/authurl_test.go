package nip46

import (
	"context"
	"errors"
	"testing"

	"github.com/ohstr/nmilat/utils"
)

func TestAuthURLResponse(t *testing.T) {
	const signerPriv = "0000000000000000000000000000000000000000000000000000000000000003"
	const appPriv = "0000000000000000000000000000000000000000000000000000000000000005"
	appPub, _ := utils.GetPublicKey(appPriv)
	ev, err := NewAuthURLResponseEvent(signerPriv, appPub, "req-1", "https://approve.example/r/1", EncryptionNIP44V2)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.Sign(signerPriv); err != nil {
		t.Fatal(err)
	}
	resp, err := ParseResponseEvent(ev, appPriv)
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := resp.AuthURL(); !ok || u != "https://approve.example/r/1" || resp.RequestID != "req-1" {
		t.Fatalf("response %+v", resp.Response)
	}
	if _, ok := (Response{Result: "ack"}).AuthURL(); ok {
		t.Fatal("an ack is not an auth challenge")
	}

	key, _ := NewLocalKey(signerPriv)
	ev, err = NewAuthURLResponseEventWith(context.Background(), key, appPub, "req-2", "http://localhost:8080/ok", EncryptionNIP04)
	if err != nil || ev.Verify() != nil {
		t.Fatalf("With: %v", err)
	}
	for _, bad := range []string{"", "javascript:alert(1)", "/approve", "nostr:npub1x", "https://"} {
		if _, err := NewAuthURLResponseEvent(signerPriv, appPub, "r", bad, EncryptionNIP44V2); !errors.Is(err, ErrBadAuthURL) {
			t.Errorf("%q: %v", bad, err)
		}
		if _, err := ParseAuthURL(bad); !errors.Is(err, ErrBadAuthURL) {
			t.Errorf("ParseAuthURL(%q): %v", bad, err)
		}
	}
}
