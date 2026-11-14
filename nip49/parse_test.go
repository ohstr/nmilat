package nip49

import (
	"errors"
	"testing"
)

func TestParseReadsStructure(t *testing.T) {
	for _, v := range goNostrVectors {
		p, err := Parse(v.ncryptsec)
		if err != nil {
			t.Fatalf("%q: %v", v.password, err)
		}
		if p != (Params{Version: Version, LogN: v.logN, KeySecurity: v.ksb}) {
			t.Fatalf("%q: %+v", v.password, p)
		}
	}
}

// Parse never derives a key: a log_n of 22 (4 GiB of scrypt) parses at once.
func TestParseDoesNotRunScrypt(t *testing.T) {
	data := mustDecode(t, goNostrVectors[0].ncryptsec)
	data[1] = 22
	p, err := Parse(mustEncode(t, data))
	if err != nil || p.LogN != 22 {
		t.Fatalf("Parse = %+v, %v", p, err)
	}
	if _, err := Parse(mustEncode(t, data), WithMaxLogN(16)); !errors.Is(err, ErrLogNTooHigh) {
		t.Fatalf("WithMaxLogN(16): %v", err)
	}
}

func TestParseRefusals(t *testing.T) {
	good := mustDecode(t, goNostrVectors[0].ncryptsec)
	with := func(i int, b byte) string {
		d := append([]byte(nil), good...)
		d[i] = b
		return mustEncode(t, d)
	}
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"version": {with(0, 3), ErrUnsupportedVersion},
		"log_n 0": {with(1, 0), ErrInvalidLogN},
		"ksb":     {with(2+saltSize+nonceSize, 3), ErrInvalidKeySecurity},
		"short":   {mustEncode(t, good[:len(good)-1]), ErrFormat},
		"prefix":  {"nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5", ErrFormat},
		"bech32":  {"ncryptsec1qq", ErrFormat},
	} {
		if _, err := Parse(c.in); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	// An unsupported version still reads as malformed, as it did, and
	// DecryptKey names it too.
	if _, _, err := DecryptKey(with(0, 3), []byte("nostr")); !errors.Is(err, ErrUnsupportedVersion) || !errors.Is(err, ErrFormat) {
		t.Fatalf("DecryptKey(version 3): %v", err)
	}
}
