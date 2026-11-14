package nip19

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// specSecret is the NIP-19 example secret key, specNsec's.
const specSecret = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa"

func TestSecretKeyRoundTrip(t *testing.T) {
	sk, err := DecodeSecretKey(specNsec)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sk) != specSecret {
		t.Fatalf("decoded %x", sk)
	}
	nsec, err := EncodeSecretKey(sk)
	if err != nil || nsec != specNsec {
		t.Fatalf("encoded %q, %v", nsec, err)
	}
	for _, in := range []string{specNsec, " " + strings.ToUpper(specNsec) + "\n", specSecret} {
		got, err := ParseSecretKey(in)
		if err != nil || !bytes.Equal(got, sk) {
			t.Fatalf("ParseSecretKey(%q) = %x, %v", in, got, err)
		}
	}
}

func TestSecretKeyRefusals(t *testing.T) {
	npub, _ := EncodePublicKey(strings.Repeat("ab", 32))
	zero, _ := EncodePrivateKey(strings.Repeat("00", 32))
	order, _ := EncodePrivateKey("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	short, _ := encodeBech32Bytes("nsec", make([]byte, 31))
	for _, in := range []string{"", npub, zero, order, short, specNsec[:len(specNsec)-1] + "x", strings.Repeat("zz", 32), specSecret[:62]} {
		if _, err := ParseSecretKey(in); !errors.Is(err, ErrSecretKey) {
			t.Fatalf("ParseSecretKey(%q): %v", in, err)
		} else if in != "" && strings.Contains(err.Error(), in) {
			t.Fatalf("error quotes the input: %v", err)
		}
	}
	for _, sk := range [][]byte{nil, make([]byte, 32), make([]byte, 33)} {
		if _, err := EncodeSecretKey(sk); !errors.Is(err, ErrSecretKey) {
			t.Fatalf("EncodeSecretKey(%x): %v", sk, err)
		}
	}
}
