package utils

import (
	"bytes"
	"strings"
	"testing"
)

func TestGenerateSecretKey(t *testing.T) {
	a, err := GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 32 || bytes.Equal(a, b) {
		t.Fatalf("want two distinct 32-byte keys, got %x and %x", a, b)
	}
	if _, err := ParsePrivateKey(a); err != nil {
		t.Fatalf("generated key out of range: %v", err)
	}
}

func TestGeneratePrivateKeyHex(t *testing.T) {
	sk, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(sk) != 64 || sk != strings.ToLower(sk) {
		t.Fatalf("want 64 lowercase hex chars, got %q", sk)
	}
	pk, err := GetPublicKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if !IsValidPublicKey(pk) {
		t.Fatalf("derived pubkey %s not valid", pk)
	}
}

func TestParsePrivateKeyRange(t *testing.T) {
	if _, err := ParsePrivateKey(make([]byte, 32)); err == nil {
		t.Error("zero key accepted")
	}
	if _, err := ParsePrivateKey(curveOrder[:]); err == nil {
		t.Error("key equal to n accepted")
	}
	if _, err := ParsePrivateKey(make([]byte, 31)); err == nil {
		t.Error("short key accepted")
	}
	one := make([]byte, 32)
	one[31] = 1
	priv, err := ParsePrivateKey(one)
	if err != nil {
		t.Fatal(err)
	}
	// BIP-340: the x-only pubkey of secret 1 is the generator's x.
	const g = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	if got := PublicKeyHex(priv); got != g {
		t.Fatalf("PublicKeyHex(1) = %s, want %s", got, g)
	}
}

func TestIsValidPublicKey(t *testing.T) {
	const g = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	cases := map[string]bool{
		g:                       true,
		strings.ToUpper(g):      false, // NIP-01 writes lowercase hex
		g[:62]:                  false,
		g + "00":                false,
		"npub1" + g[:59]:        false,
		strings.Repeat("0", 64): false, // x = 0 is not on the curve
		strings.Repeat("f", 64): false, // x >= p
		"zz" + g[2:]:            false,
		// BIP-340 test vector 5: x not on the curve.
		"eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34": false,
	}
	for pk, want := range cases {
		if got := IsValidPublicKey(pk); got != want {
			t.Errorf("IsValidPublicKey(%q) = %v, want %v", pk, got, want)
		}
	}
}
