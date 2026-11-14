package nip44

import (
	"bytes"
	"testing"

	"github.com/ohstr/nmilat/utils"
)

func TestKeysZero(t *testing.T) {
	ck, err := ConversationKeyHex(
		"0000000000000000000000000000000000000000000000000000000000000001",
		"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Encrypt("zero me", ck)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := MessageKeys(ck, payload)
	if err != nil {
		t.Fatal(err)
	}
	keys.Zero()
	for _, b := range [][]byte{keys.ChaChaKey, keys.ChaChaNonce, keys.HMACKey} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("not zeroed: %x", b)
		}
	}
	// Decrypt zeroes its own keys, never the caller's conversation key.
	if pt, err := Decrypt(payload, ck); err != nil || pt != "zero me" {
		t.Fatalf("got %q, %v", pt, err)
	}
	if pt, err := Decrypt(payload, ck); err != nil || pt != "zero me" {
		t.Fatalf("second decrypt with the same key: %q, %v", pt, err)
	}
}

func TestConversationKeyMatchesHex(t *testing.T) {
	const sk = "0000000000000000000000000000000000000000000000000000000000000001"
	const pk = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	priv, err := utils.ParsePrivateKeyHex(sk)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ConversationKey(priv, pk)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ConversationKeyHex(sk, pk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("ConversationKey and ConversationKeyHex disagree")
	}
	if _, err := ConversationKey(nil, pk); err == nil {
		t.Fatal("nil key accepted")
	}
	if _, err := GenerateConversationKey(nil, nil); err == nil {
		t.Fatal("nil keys accepted")
	}
}
