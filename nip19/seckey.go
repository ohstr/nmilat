package nip19

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/flokiorg/go-flokicoin/chainutil/bech32"
)

// ErrSecretKey is returned by DecodeSecretKey, ParseSecretKey and
// EncodeSecretKey for input that is not a valid secret key. Its messages
// never quote the input.
var ErrSecretKey = errors.New("nip19: invalid secret key")

// EncodeSecretKey encodes a 32-byte secret key in [1, n-1] as an nsec. sk is
// not retained, and the intermediate buffers are zeroed before it returns.
func EncodeSecretKey(sk []byte) (string, error) {
	if !validSecretKey(sk) {
		return "", ErrSecretKey
	}
	words, err := bech32.ConvertBits(sk, 8, 5, true)
	if err != nil {
		return "", ErrSecretKey
	}
	defer clear(words)
	return bech32.Encode("nsec", words)
}

// DecodeSecretKey decodes an nsec into its 32-byte secret key, refusing a
// key that is 0 or at or above the curve order. The caller owns the result
// and should zero it with clear once done; the intermediate buffers are
// zeroed here.
func DecodeSecretKey(nsec string) ([]byte, error) {
	prefix, words, err := bech32.DecodeNoLimit(strings.TrimSpace(nsec))
	defer clear(words)
	if err != nil || prefix != "nsec" {
		return nil, ErrSecretKey
	}
	sk, err := bech32.ConvertBits(words, 5, 8, false)
	if err != nil {
		return nil, ErrSecretKey
	}
	return checkSecretKey(sk)
}

// ParseSecretKey reads a secret key typed or pasted by a user: an nsec, or
// 64 hex characters. Like DecodeSecretKey it returns bytes the caller
// should zero, and refuses anything that is not a valid secret key.
func ParseSecretKey(input string) ([]byte, error) {
	input = strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToLower(input), "nsec1") {
		return DecodeSecretKey(input)
	}
	if len(input) != 64 {
		return nil, ErrSecretKey
	}
	sk, err := hex.DecodeString(input)
	if err != nil {
		clear(sk)
		return nil, ErrSecretKey
	}
	return checkSecretKey(sk)
}

func checkSecretKey(sk []byte) ([]byte, error) {
	if !validSecretKey(sk) {
		clear(sk)
		return nil, ErrSecretKey
	}
	return sk, nil
}

// validSecretKey reports whether sk is 32 bytes in [1, n-1], without
// building a key object that would keep a copy of it.
func validSecretKey(sk []byte) bool {
	if len(sk) != 32 {
		return false
	}
	var s secp256k1.ModNScalar
	defer s.Zero()
	overflow := s.SetByteSlice(sk)
	return !overflow && !s.IsZero()
}
