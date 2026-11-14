package nip49

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/flokiorg/go-flokicoin/chainutil/bech32"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// specKey is the key in NIP-49's "Test Data".
const specKey = "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683"

func TestSpecDecryptionVector(t *testing.T) {
	const ncryptsec = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p"
	sk, ksb, err := DecryptKey(ncryptsec, []byte("nostr"))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sk) != specKey {
		t.Fatalf("got %x", sk)
	}
	if !ksb.Valid() {
		t.Fatalf("ksb %d", ksb)
	}
	got, err := Decrypt(ncryptsec, "nostr")
	if err != nil || got != specKey {
		t.Fatalf("Decrypt = %s, %v", got, err)
	}
	// The vector's log_n is 16: a lower cap refuses it before running scrypt.
	if _, _, err := DecryptKey(ncryptsec, []byte("nostr"), WithMaxLogN(15)); !errors.Is(err, ErrLogNTooHigh) {
		t.Fatalf("WithMaxLogN(15): %v", err)
	}
}

// Produced by go-nostr v0.52.3 nip49.Encrypt from specKey.
var goNostrVectors = []struct {
	password  string
	logN      uint8
	ksb       KeySecurity
	ncryptsec string
}{
	{"nostr", 4, KeyInsecure, "ncryptsec1qgzwuvggdjt8km5tuqhpzkwafdywl4mvmhhaz6l3fk78sgpr6mh0vfnq77kz96g5pm5qpcyrd3g4xn4xtrm3jtphtswz6093spgpe2gr7yqfyjulp5em7a6kl2rqff0zztzck0f7rcu42ykz4ghfkqtg"},
	{"nostr", 5, KeySecure, "ncryptsec1qgz5enuu7qzg2rwg6edxf96ela7f0rhk6lfgyn09jzy86vzucw0v525w8c340lavl8eszx39kwkyf32wm9qw89r2aqg67je6gqszt2nmnmd7j8xd39jj98fkc6nwa2kz5v7swkr9c5r9nwwyq5fz3nkl"},
	{"nostr", 6, KeyUntracked, "ncryptsec1qgr92uvxcat3vzewf6nfjxclpqgn3h54hdw08cxv7v4qg55t5zde25c7kdl2jds5mdssythv86eaerpve63c0val4w5k0e889sc46ayuae3z4uu9rfscf7llvatpaswvxwupywfuvp586tpn8vddwgc2"},
	// The spec's un-normalized password, U+212B U+2126 U+1E9B U+0323.
	{"ÅΩẛ̣", 4, KeyUntracked, "ncryptsec1qgz82vyz74c3n563mwd448rtr2nveakhsy02t6g3t3hz82r8uqye9g8667hedtklfynsydk7mkxl5yrweycfa6en845c5vgacu2ma07ankg77jpf4cqjkqmdlrnptu68esgznlkkf2w9vpdmfqa20rlu"},
}

func TestDecryptsGoNostrNcryptsec(t *testing.T) {
	for _, v := range goNostrVectors {
		sk, ksb, err := DecryptKey(v.ncryptsec, []byte(v.password))
		if err != nil {
			t.Fatalf("%q: %v", v.password, err)
		}
		if hex.EncodeToString(sk) != specKey || ksb != v.ksb {
			t.Fatalf("%q: got %x ksb %d", v.password, sk, ksb)
		}
	}
}

func TestPasswordIsNFKCNormalized(t *testing.T) {
	// The spec's normalization vector: these bytes are what scrypt sees.
	decomposed := "ÅΩẛ̣"
	composed := string([]byte{0xC3, 0x85, 0xCE, 0xA9, 0xE1, 0xB9, 0xA9})

	sk, _ := hex.DecodeString(specKey)
	enc, err := EncryptKey(sk, []byte(decomposed), 4, KeyUntracked)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecryptKey(enc, []byte(composed)); err != nil {
		t.Fatalf("the NFKC form must open it: %v", err)
	}
	// And a go-nostr ncryptsec made with the decomposed password opens with
	// the composed one.
	if _, _, err := DecryptKey(goNostrVectors[3].ncryptsec, []byte(composed)); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptKeyLayout(t *testing.T) {
	sk, _ := hex.DecodeString(specKey)
	for _, ksb := range []KeySecurity{KeyInsecure, KeySecure, KeyUntracked} {
		enc, err := EncryptKey(sk, []byte("pw"), 5, ksb)
		if err != nil {
			t.Fatal(err)
		}
		data := mustDecode(t, enc)
		if len(data) != 91 {
			t.Fatalf("NIP-49 output is 91 bytes, got %d", len(data))
		}
		if data[0] != 0x02 || data[1] != 5 || KeySecurity(data[42]) != ksb {
			t.Fatalf("header %x", data[:2])
		}
		got, gotKSB, err := DecryptKey(enc, []byte("pw"))
		if err != nil || hex.EncodeToString(got) != specKey || gotKSB != ksb {
			t.Fatalf("round trip: %x %d %v", got, gotKSB, err)
		}
	}
	// The caller's secret is not kept: zeroing it after does not matter.
	enc, _ := EncryptKey(sk, []byte("pw"), 4, KeySecure)
	clear(sk)
	if got, _, err := DecryptKey(enc, []byte("pw")); err != nil || hex.EncodeToString(got) != specKey {
		t.Fatalf("got %x, %v", got, err)
	}
}

func TestKeySecurityByteIsAuthenticated(t *testing.T) {
	sk, _ := hex.DecodeString(specKey)
	enc, _ := EncryptKey(sk, []byte("pw"), 4, KeySecure)
	data := mustDecode(t, enc)
	data[42] = byte(KeyInsecure)
	if _, _, err := DecryptKey(mustEncode(t, data), []byte("pw")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("a changed key security byte must fail the MAC, got %v", err)
	}
	data[42] = 0x03
	if _, _, err := DecryptKey(mustEncode(t, data), []byte("pw")); !errors.Is(err, ErrInvalidKeySecurity) {
		t.Fatalf("an undefined key security byte: %v", err)
	}
}

func TestRefusesAbsurdLogN(t *testing.T) {
	sk, _ := hex.DecodeString(specKey)
	enc, _ := EncryptKey(sk, []byte("pw"), 4, KeySecure)
	data := mustDecode(t, enc)
	for _, logN := range []byte{DefaultMaxLogN + 1, 40, 255} {
		data[1] = logN
		// Refused before scrypt runs: this would otherwise allocate 2^logN KiB.
		if _, _, err := DecryptKey(mustEncode(t, data), []byte("pw")); !errors.Is(err, ErrLogNTooHigh) {
			t.Fatalf("log_n %d: %v", logN, err)
		}
		if _, err := Decrypt(mustEncode(t, data), "pw"); !errors.Is(err, ErrLogNTooHigh) {
			t.Fatalf("Decrypt log_n %d: %v", logN, err)
		}
	}
	data[1] = 0
	if _, _, err := DecryptKey(mustEncode(t, data), []byte("pw")); !errors.Is(err, ErrInvalidLogN) {
		t.Fatalf("log_n 0: %v", err)
	}
	if _, err := EncryptKey(sk, []byte("pw"), 0, KeySecure); !errors.Is(err, ErrInvalidLogN) {
		t.Fatalf("encrypt log_n 0: %v", err)
	}
}

func TestEncryptKeyRefusesBadInput(t *testing.T) {
	if _, err := EncryptKey(make([]byte, 32), []byte("pw"), 4, KeySecure); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero key: %v", err)
	}
	if _, err := EncryptKey(make([]byte, 31), []byte("pw"), 4, KeySecure); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key: %v", err)
	}
	sk, _ := hex.DecodeString(specKey)
	if _, err := EncryptKey(sk, []byte("pw"), 4, 3); !errors.Is(err, ErrInvalidKeySecurity) {
		t.Fatalf("ksb 3: %v", err)
	}
	if _, _, err := DecryptKey("nsec1qqqq", []byte("pw")); !errors.Is(err, ErrFormat) {
		t.Fatalf("not an ncryptsec: %v", err)
	}
}

// legacyEncrypt is the layout nmilat's Encrypt wrote before it followed
// NIP-49: version, log_n, salt, nonce, ciphertext; no AD, no NFKC.
func legacyEncrypt(t *testing.T, sk []byte, password string, logN uint8) string {
	t.Helper()
	salt, nonce := make([]byte, 16), make([]byte, 24)
	rand.Read(salt)
	rand.Read(nonce)
	key, err := scrypt.Key([]byte(password), salt, 1<<logN, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	aead, _ := chacha20poly1305.NewX(key)
	data := append([]byte{0x02, logN}, salt...)
	data = append(data, nonce...)
	data = append(data, aead.Seal(nil, nonce, sk, nil)...)
	return mustEncode(t, data)
}

func TestDecryptOpensLegacyLayout(t *testing.T) {
	sk, _ := hex.DecodeString(specKey)
	old := legacyEncrypt(t, sk, "pw", 4)
	got, err := Decrypt(old, "pw")
	if err != nil || got != specKey {
		t.Fatalf("Decrypt legacy = %s, %v", got, err)
	}
	if _, _, err := DecryptKey(old, []byte("pw")); !errors.Is(err, ErrFormat) {
		t.Fatalf("DecryptKey must refuse the legacy layout, got %v", err)
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	_, d, err := bech32.DecodeNoLimit(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bech32.ConvertBits(d, 5, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustEncode(t *testing.T, data []byte) string {
	t.Helper()
	conv, err := bech32.ConvertBits(data, 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := bech32.Encode(HRP, conv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
