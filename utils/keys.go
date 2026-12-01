package utils

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	btcec "github.com/flokiorg/go-flokicoin/crypto"
	"github.com/flokiorg/go-flokicoin/crypto/schnorr"
)

func Validate32Key(hexStr string) error {
	if len(hexStr) != 64 {
		return fmt.Errorf("invalid key, bad size: %d", len(hexStr))
	}

	for i := 0; i < len(hexStr); i++ {
		c := hexStr[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return errors.New("invalid hex format")
		}
	}

	return nil
}

func GetPublicKey(privKeyHex string) (string, error) {
	priv, err := ParsePrivateKeyHex(privKeyHex)
	if err != nil {
		return "", err
	}
	defer priv.Zero()
	return PublicKeyHex(priv), nil
}

// curveOrder is secp256k1's group order n, big-endian.
var curveOrder = [32]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
	0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
}

// ErrInvalidPrivateKey is a secret key outside [1, n-1]: PrivKeyFromBytes would
// silently reduce it mod n into a different, meaningless key.
var ErrInvalidPrivateKey = errors.New("invalid private key: must be in [1, n-1]")

// ParsePrivateKeyHex decodes a 32-byte hex secret key and refuses one that is
// 0 or at or above the curve order, which btcec leaves to the caller.
func ParsePrivateKeyHex(privKeyHex string) (*btcec.PrivateKey, error) {
	b, err := hex.DecodeString(privKeyHex)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return ParsePrivateKey(b)
}

// ParsePrivateKey builds a private key from 32 raw secret bytes, refusing a
// value that is 0 or at or above the curve order. secret is not retained, so
// the caller may zero it as soon as this returns.
func ParsePrivateKey(secret []byte) (*btcec.PrivateKey, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("invalid private key length")
	}
	if bytes.Compare(secret, curveOrder[:]) >= 0 || bytes.Equal(secret, make([]byte, 32)) {
		return nil, ErrInvalidPrivateKey
	}
	priv, _ := btcec.PrivKeyFromBytes(secret)
	return priv, nil
}

// GenerateSecretKey returns a fresh random secp256k1 secret key as 32 raw
// bytes, in [1, n-1]. Zero it with clear once it is no longer needed.
func GenerateSecretKey() ([]byte, error) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generate private key: %w", err)
	}
	defer priv.Zero()
	return priv.Serialize(), nil
}

// GeneratePrivateKey returns a fresh random secret key as 64 lowercase hex
// characters. Prefer GenerateSecretKey when the key must be zeroed after use:
// a Go string cannot be.
func GeneratePrivateKey() (string, error) {
	b, err := GenerateSecretKey()
	if err != nil {
		return "", err
	}
	defer clear(b)
	return hex.EncodeToString(b), nil
}

// PublicKeyHex is the x-only (BIP-340) pubkey of priv, lowercase hex.
func PublicKeyHex(priv *btcec.PrivateKey) string {
	return hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))
}

// IsValidPublicKey reports whether pubkey is exactly how NIP-01 writes one:
// 64 lowercase hex characters naming the x coordinate of a point on
// secp256k1. Validate32Key, which also accepts uppercase and any 32 bytes, is
// the looser format check.
func IsValidPublicKey(pubkey string) bool {
	if len(pubkey) != 64 {
		return false
	}
	for i := 0; i < len(pubkey); i++ {
		if c := pubkey[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	b, err := hex.DecodeString(pubkey)
	if err != nil {
		return false
	}
	_, err = schnorr.ParsePubKey(b)
	return err == nil
}
