package nip01

import (
	"encoding/hex"
	"testing"

	"github.com/ohstr/nmilat/utils"
)

func TestSignWithKeyMatchesSign(t *testing.T) {
	const skHex = "0acd12cbf0fb87cd13b17bc9b57dffd11b3870b407984cec5a4ce2a69b90268c"
	sk, _ := hex.DecodeString(skHex)
	priv, err := utils.ParsePrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	clear(sk) // the key does not keep the caller's bytes

	a := Event{CreatedAt: 1760000000, Kind: 1, Content: "hi"}
	b := a
	if err := a.Sign(skHex); err != nil {
		t.Fatal(err)
	}
	if err := b.SignWithKey(priv); err != nil {
		t.Fatal(err)
	}
	if a.ID != b.ID || a.Sig != b.Sig || a.PubKey != b.PubKey {
		t.Fatalf("Sign and SignWithKey disagree:\n%+v\n%+v", a, b)
	}
	if err := b.Verify(); err != nil {
		t.Fatal(err)
	}
	if err := (&Event{}).SignWithKey(nil); err == nil {
		t.Fatal("nil key accepted")
	}
}
