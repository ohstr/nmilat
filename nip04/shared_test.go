package nip04

import (
	"encoding/hex"
	"testing"

	"github.com/ohstr/nmilat/utils"
)

// A payload nostr-tools produced (also in go-nostr's nip04 tests): sk1 to the
// pubkey of sk2, "hello".
const (
	toolsSK1     = "92996316beebf94171065a714cbf164d1f56d7ad9b35b329d9fc97535bf25352"
	toolsSK2     = "591c0c249adfb9346f8d37dfeed65725e2eea1d7a6e99fa503342f367138de84"
	toolsPayload = "A+fRnU4aXS4kbTLfowqAww==?iv=QFYUrl5or/n/qamY79ze0A=="
)

func TestSharedSecretOpensNostrToolsPayload(t *testing.T) {
	pk2, err := utils.GetPublicKey(toolsSK2)
	if err != nil {
		t.Fatal(err)
	}
	priv1, err := utils.ParsePrivateKeyHex(toolsSK1)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := SharedSecret(priv1, pk2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptShared(toolsPayload, shared)
	if err != nil || got != "hello" {
		t.Fatalf("DecryptShared = %q, %v", got, err)
	}
	// The hex form opens it too, from the other side.
	pk1, _ := utils.GetPublicKey(toolsSK1)
	if got, err := Decrypt(toolsPayload, pk1, toolsSK2); err != nil || got != "hello" {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
}

func TestSharedSecretIsSymmetric(t *testing.T) {
	sk1, _ := hex.DecodeString(toolsSK1)
	sk2, _ := hex.DecodeString(toolsSK2)
	p1, _ := utils.ParsePrivateKey(sk1)
	p2, _ := utils.ParsePrivateKey(sk2)
	s12, err := SharedSecret(p1, utils.PublicKeyHex(p2))
	if err != nil {
		t.Fatal(err)
	}
	s21, err := SharedSecret(p2, utils.PublicKeyHex(p1))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(s12) != hex.EncodeToString(s21) {
		t.Fatal("shared secrets differ")
	}
	ct, err := EncryptShared("round trip", s12)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := DecryptShared(ct, s21); err != nil || pt != "round trip" {
		t.Fatalf("got %q, %v", pt, err)
	}
}

func TestSharedSecretRefusesBadInput(t *testing.T) {
	if _, err := EncryptShared("x", make([]byte, 31)); err == nil {
		t.Error("short secret accepted")
	}
	if _, err := DecryptShared(toolsPayload, nil); err == nil {
		t.Error("nil secret accepted")
	}
	if _, err := SharedSecret(nil, toolsSK1); err == nil {
		t.Error("nil key accepted")
	}
}
