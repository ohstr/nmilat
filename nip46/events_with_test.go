package nip46

import (
	"context"
	"testing"
)

func TestEventsWithKeyInteroperate(t *testing.T) {
	ctx := context.Background()
	client, _ := NewLocalKey("0000000000000000000000000000000000000000000000000000000000000003")
	signer, _ := NewLocalKey("0000000000000000000000000000000000000000000000000000000000000005")
	for _, enc := range []string{EncryptionNIP44V2, EncryptionNIP04} {
		ev, id, err := NewRequestEventWith(ctx, client.Secret, signer.PubKey(), MethodPing, nil, enc)
		if err != nil {
			t.Fatal(enc, err)
		}
		if err := ev.Verify(); err != nil || ev.PubKey != client.PubKey() {
			t.Fatalf("%s: request not signed by the key: %v", enc, err)
		}
		// The hex parser reads it.
		req, err := ParseRequestEvent(ev, signer.PrivKeyHex())
		if err != nil || req.RequestID != id || req.Method != MethodPing {
			t.Fatalf("%s: ParseRequestEvent: %+v %v", enc, req, err)
		}
		resp, err := NewResponseEventWith(ctx, signer, client.PubKey(), id, "pong", enc)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseResponseEventWith(ctx, client, resp, TaggedEncryption(resp))
		if err != nil || got.RequestID != id || got.Result != "pong" {
			t.Fatalf("%s: ParseResponseEventWith: %+v %v", enc, got, err)
		}
		errResp, _ := NewErrorResponseEventWith(ctx, signer, client.PubKey(), id, "denied: no", enc)
		if got, err := ParseResponseEvent(errResp, client.PrivKeyHex()); err != nil || got.Error != "denied: no" {
			t.Fatalf("%s: error response: %+v %v", enc, got, err)
		}
		if got, err := ParseRequestEventWith(ctx, signer, ev, TaggedEncryption(ev)); err != nil || got.RequestID != id {
			t.Fatalf("%s: ParseRequestEventWith: %v", enc, err)
		}
	}
	if _, _, err := NewRequestEventWith(ctx, client, signer.PubKey(), MethodPing, nil, "rot13"); err == nil {
		t.Fatal("unknown encryption accepted")
	}
}
