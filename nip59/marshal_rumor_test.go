package nip59_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip59"
)

// MarshalRumor writes the bytes a seal encrypts, so a caller can measure a
// rumor before sealing it.
func TestMarshalRumorIsTheSealPlaintext(t *testing.T) {
	alice, bob := key(t, alicePriv), key(t, bobPriv)
	rumor, seal, _ := sealAndWrap(t, alice, bob.PubKey(), "hello bob")
	plain, err := bob.Decrypt(context.Background(), nip59.EncryptionNIP44V2, alice.PubKey(), seal.Content)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := nip59.MarshalRumor(rumor)
	if err != nil || string(raw) != plain {
		t.Fatalf("MarshalRumor = %s, %v; the seal carries %s", raw, err, plain)
	}

	bare := &nip01.Event{Kind: 14, Content: "x"}
	raw, _ = nip59.MarshalRumor(bare)
	if !strings.Contains(string(raw), `"tags":[]`) || strings.Contains(string(raw), `"sig"`) {
		t.Fatalf("MarshalRumor(no tags) = %s", raw)
	}
}
