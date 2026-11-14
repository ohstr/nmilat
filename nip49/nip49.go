// Package nip49 implements NIP-49: Private Key Encryption, the
// scrypt-derived, password-protected "ncryptsec" encoding for a private
// key.
//
// The byte API (EncryptKey, DecryptKey) takes and returns the secret key as
// raw bytes the caller can zero; Encrypt and Decrypt are hex-string wrappers.
package nip49

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/flokiorg/go-flokicoin/chainutil/bech32"
	"github.com/ohstr/nmilat/utils"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// HRP is the bech32 prefix of an encrypted private key.
const HRP = "ncryptsec"

// Version is the only NIP-49 version byte this package reads and writes.
const Version = 0x02

const (
	// LogNDefault is the scrypt cost Encrypt uses: N = 2^16, about 64 MiB
	// and 100 ms on a fast computer.
	LogNDefault = 16

	// DefaultMaxLogN is the highest scrypt cost DecryptKey accepts unless
	// WithMaxLogN says otherwise: 2^22, the largest NIP-49 lists (4 GiB).
	// LOG_N comes from the ncryptsec itself, so without a cap one string
	// could make a decoder allocate far more memory than it has.
	DefaultMaxLogN = 22
)

// KeySecurity is NIP-49's key security byte. It is the associated data of
// the encryption, so it cannot be changed without the password.
type KeySecurity byte

const (
	// KeyInsecure: the key is known to have been handled insecurely
	// (stored or pasted unencrypted).
	KeyInsecure KeySecurity = 0x00
	// KeySecure: the key is not known to have been handled insecurely.
	KeySecure KeySecurity = 0x01
	// KeyUntracked: the client does not track this.
	KeyUntracked KeySecurity = 0x02
)

// Valid reports whether k is one of the three bytes NIP-49 defines.
func (k KeySecurity) Valid() bool { return k <= KeyUntracked }

const (
	saltSize  = 16
	nonceSize = chacha20poly1305.NonceSizeX
	keySize   = 32
	// encodedSize is version, LOG_N, salt, nonce, key security byte and
	// the 48-byte ciphertext: the 91 bytes NIP-49 specifies.
	encodedSize = 1 + 1 + saltSize + nonceSize + 1 + keySize + chacha20poly1305.Overhead
	// legacySize is the layout nmilat wrote before it followed NIP-49: no
	// key security byte, no associated data, the password not normalized.
	legacySize = encodedSize - 1
)

var (
	// ErrInvalidKey is a secret key that is not 32 bytes in [1, n-1].
	ErrInvalidKey = errors.New("nip49: invalid private key")
	// ErrInvalidKeySecurity is a key security byte NIP-49 does not define.
	ErrInvalidKeySecurity = errors.New("nip49: invalid key security byte")
	// ErrInvalidLogN is a scrypt cost of 0 (N must exceed 1) or one that
	// does not fit an int on this platform.
	ErrInvalidLogN = errors.New("nip49: invalid log_n")
	// ErrLogNTooHigh is an ncryptsec whose scrypt cost exceeds the cap.
	ErrLogNTooHigh = errors.New("nip49: log_n above the accepted maximum")
	// ErrFormat is a string that is not a well-formed ncryptsec.
	ErrFormat = errors.New("nip49: malformed ncryptsec")
	// ErrDecrypt is a wrong password or a tampered ncryptsec.
	ErrDecrypt = errors.New("nip49: decryption failed (bad password?)")
	// ErrUnsupportedVersion is an ncryptsec whose version byte is not
	// Version; it also matches ErrFormat.
	ErrUnsupportedVersion = errors.New("nip49: unsupported ncryptsec version")
)

// versionError is an unsupported version: ErrUnsupportedVersion, and
// ErrFormat as before ErrUnsupportedVersion existed.
type versionError struct{ version byte }

func (e versionError) Error() string {
	return fmt.Sprintf("%v %d", ErrUnsupportedVersion, e.version)
}

func (e versionError) Is(target error) bool {
	return target == ErrUnsupportedVersion || target == ErrFormat
}

// Params are what an ncryptsec says about itself, readable without the
// password.
type Params struct {
	Version     byte
	LogN        uint8
	KeySecurity KeySecurity
}

// Parse checks an ncryptsec's structure without running scrypt: the bech32
// encoding and prefix, the version (ErrUnsupportedVersion), the 91-byte
// layout, the scrypt cost (ErrInvalidLogN, and ErrLogNTooHigh above
// WithMaxLogN's cap, DefaultMaxLogN unless set) and the key security byte.
// A string Parse accepts may still not open: only the password proves the
// ciphertext.
func Parse(ncryptsec string, opts ...DecryptOption) (Params, error) {
	cfg := decryptConfig{maxLogN: DefaultMaxLogN}
	for _, opt := range opts {
		opt(&cfg)
	}
	data, err := decode(ncryptsec)
	if err != nil {
		return Params{}, err
	}
	if len(data) != encodedSize {
		return Params{}, fmt.Errorf("%w: %d bytes, want %d", ErrFormat, len(data), encodedSize)
	}
	p := Params{Version: data[0], LogN: data[1], KeySecurity: KeySecurity(data[2+saltSize+nonceSize])}
	if p.LogN > cfg.maxLogN {
		return Params{}, fmt.Errorf("%w: %d > %d", ErrLogNTooHigh, p.LogN, cfg.maxLogN)
	}
	if err := checkLogN(p.LogN); err != nil {
		return Params{}, err
	}
	if !p.KeySecurity.Valid() {
		return Params{}, ErrInvalidKeySecurity
	}
	return p, nil
}

// EncryptKey encrypts a 32-byte secret key under password with scrypt cost
// 2^logN and key security byte ksb, returning an ncryptsec. The password is
// normalized to NFKC first. Neither secret nor password is retained; the
// derived symmetric key is zeroed before EncryptKey returns.
func EncryptKey(secret, password []byte, logN uint8, ksb KeySecurity) (string, error) {
	if _, err := utils.ParsePrivateKey(secret); err != nil {
		return "", ErrInvalidKey
	}
	if !ksb.Valid() {
		return "", ErrInvalidKeySecurity
	}
	if err := checkLogN(logN); err != nil {
		return "", err
	}

	data := make([]byte, encodedSize)
	data[0] = Version
	data[1] = logN
	salt := data[2 : 2+saltSize]
	nonce := data[2+saltSize : 2+saltSize+nonceSize]
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ad := data[2+saltSize+nonceSize : 3+saltSize+nonceSize]
	ad[0] = byte(ksb)

	aead, err := newAEAD(password, salt, logN, true)
	if err != nil {
		return "", err
	}
	copy(data[len(data)-keySize-chacha20poly1305.Overhead:], aead.Seal(nil, nonce, secret, ad))

	conv, err := bech32.ConvertBits(data, 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32.Encode(HRP, conv)
}

// DecryptOption configures DecryptKey.
type DecryptOption func(*decryptConfig)

type decryptConfig struct {
	maxLogN uint8
}

// WithMaxLogN sets the highest scrypt cost DecryptKey will run, refusing a
// costlier ncryptsec with ErrLogNTooHigh before deriving anything. The
// default is DefaultMaxLogN; a server decrypting strings it did not write
// should set it lower.
func WithMaxLogN(logN uint8) DecryptOption {
	return func(c *decryptConfig) { c.maxLogN = logN }
}

// DecryptKey decrypts an ncryptsec with password (normalized to NFKC) and
// returns the 32-byte secret key and its key security byte. The caller owns
// the returned slice and should zero it with clear once done. Only the 91-byte
// NIP-49 layout is accepted.
func DecryptKey(ncryptsec string, password []byte, opts ...DecryptOption) ([]byte, KeySecurity, error) {
	cfg := decryptConfig{maxLogN: DefaultMaxLogN}
	for _, opt := range opts {
		opt(&cfg)
	}
	data, err := decode(ncryptsec)
	if err != nil {
		return nil, 0, err
	}
	if len(data) != encodedSize {
		return nil, 0, fmt.Errorf("%w: %d bytes, want %d", ErrFormat, len(data), encodedSize)
	}
	return open(data, password, cfg.maxLogN, true)
}

// Encrypt encrypts a hex private key under password at LogNDefault with the
// key security byte KeyUntracked. EncryptKey takes the key as bytes and lets
// the caller choose both.
func Encrypt(privKeyHex, password string) (string, error) {
	secret, err := hex.DecodeString(privKeyHex)
	if err != nil {
		return "", ErrInvalidKey
	}
	defer clear(secret)
	return EncryptKey(secret, []byte(password), LogNDefault, KeyUntracked)
}

// Decrypt decrypts an ncryptsec to a hex private key, at most at
// DefaultMaxLogN.
//
// Deprecated: Decrypt returns the secret as a string, which cannot be
// zeroed; use DecryptKey. Decrypt also still opens the 90-byte layout
// nmilat's Encrypt wrote before it followed NIP-49 (no key security byte, the
// password used as given), so keys stored that way can be re-encrypted with
// EncryptKey.
func Decrypt(ncryptsec, password string) (string, error) {
	data, err := decode(ncryptsec)
	if err != nil {
		return "", err
	}
	var secret []byte
	switch len(data) {
	case encodedSize:
		secret, _, err = open(data, []byte(password), DefaultMaxLogN, true)
	case legacySize:
		secret, _, err = open(data, []byte(password), DefaultMaxLogN, false)
	default:
		return "", fmt.Errorf("%w: %d bytes, want %d", ErrFormat, len(data), encodedSize)
	}
	if err != nil {
		return "", err
	}
	defer clear(secret)
	return hex.EncodeToString(secret), nil
}

func decode(ncryptsec string) ([]byte, error) {
	hrp, decoded, err := bech32.DecodeNoLimit(ncryptsec)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if hrp != HRP {
		return nil, fmt.Errorf("%w: prefix %q, want %q", ErrFormat, hrp, HRP)
	}
	data, err := bech32.ConvertBits(decoded, 5, 8, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if len(data) < 2 {
		return nil, fmt.Errorf("%w: %d bytes", ErrFormat, len(data))
	}
	if data[0] != Version {
		return nil, versionError{data[0]}
	}
	return data, nil
}

// open decrypts a decoded ncryptsec: the NIP-49 layout when spec is true,
// otherwise the legacy one (no key security byte, no NFKC).
func open(data, password []byte, maxLogN uint8, spec bool) ([]byte, KeySecurity, error) {
	logN := data[1]
	if logN > maxLogN {
		return nil, 0, fmt.Errorf("%w: %d > %d", ErrLogNTooHigh, logN, maxLogN)
	}
	if err := checkLogN(logN); err != nil {
		return nil, 0, err
	}
	salt := data[2 : 2+saltSize]
	nonce := data[2+saltSize : 2+saltSize+nonceSize]
	rest := data[2+saltSize+nonceSize:]

	ksb, ad := KeyUntracked, []byte(nil)
	if spec {
		ksb, ad, rest = KeySecurity(rest[0]), rest[:1], rest[1:]
		if !ksb.Valid() {
			return nil, 0, ErrInvalidKeySecurity
		}
	}

	aead, err := newAEAD(password, salt, logN, spec)
	if err != nil {
		return nil, 0, err
	}
	secret, err := aead.Open(nil, nonce, rest, ad)
	if err != nil {
		return nil, 0, ErrDecrypt
	}
	if _, err := utils.ParsePrivateKey(secret); err != nil {
		clear(secret)
		return nil, 0, ErrInvalidKey
	}
	return secret, ksb, nil
}

// newAEAD derives the symmetric key and returns its XChaCha20-Poly1305
// AEAD. The derived key and the normalized password copy are zeroed here;
// the AEAD keeps its own copy of the key.
func newAEAD(password, salt []byte, logN uint8, nfkc bool) (cipher.AEAD, error) {
	pw := append([]byte(nil), password...)
	if nfkc {
		clear(pw)
		pw = norm.NFKC.Append(nil, password...)
	}
	defer clear(pw)

	key, err := scrypt.Key(pw, salt, 1<<logN, 8, 1, keySize)
	if err != nil {
		return nil, fmt.Errorf("nip49: scrypt: %w", err)
	}
	defer clear(key)
	return chacha20poly1305.NewX(key)
}

func checkLogN(logN uint8) error {
	if logN == 0 || int(logN) >= strconv.IntSize-1 {
		return fmt.Errorf("%w: %d", ErrInvalidLogN, logN)
	}
	return nil
}
