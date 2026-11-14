// Package keys is the key object every nmilat API that signs or encrypts
// accepts, so a secret key never has to be handed over as a string.
//
// Signer signs events as one pubkey; Sealer also encrypts to and decrypts
// from a peer with NIP-04 or NIP-44. Secret is an in-memory Sealer holding
// its key as bytes, zeroed by Zero. A remote signer (nip46/bunker.Client,
// nipLS.Client) or a caller's own keyring satisfies the same interfaces, so
// the relay client's NIP-42 AUTH, nip46/bunker, nip47 and nip59 work with a
// key that never leaves its keyring.
package keys

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	btcec "github.com/flokiorg/go-flokicoin/crypto"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip04"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/utils"
)

// Encryption schemes a Sealer is called with; the names are NIP-46's.
const (
	SchemeNIP04   = "nip04"
	SchemeNIP44V2 = "nip44_v2"
)

// ErrUnsupportedScheme is a scheme other than SchemeNIP04 or SchemeNIP44V2.
var ErrUnsupportedScheme = errors.New("keys: unsupported encryption scheme")

// ErrZeroed is a Secret used after Zero.
var ErrZeroed = errors.New("keys: secret key was zeroed")

// Signer signs events as one pubkey, wherever the key lives.
type Signer interface {
	// PubKey is the signing pubkey, lowercase hex.
	PubKey() string
	// Sign sets ev's PubKey, ID and Sig.
	Sign(ctx context.Context, ev *nip01.Event) error
}

// Sealer is a Signer that also encrypts to and decrypts from a peer's
// pubkey (lowercase hex), with scheme SchemeNIP04 or SchemeNIP44V2.
type Sealer interface {
	Signer
	Encrypt(ctx context.Context, scheme, peerPubKey, plaintext string) (string, error)
	Decrypt(ctx context.Context, scheme, peerPubKey, ciphertext string) (string, error)
}

// MessageKeyer returns one NIP-44 payload's message keys after checking
// its MAC (NIP-46's nip44_message_keys).
type MessageKeyer interface {
	MessageKeys(ctx context.Context, peerPubKey, payload string) (nip44.Keys, error)
}

var (
	_ Sealer       = (*Secret)(nil)
	_ MessageKeyer = (*Secret)(nil)
)

// Secret is a Sealer whose key is held in this process as bytes. It is safe
// for concurrent use. Zero overwrites the key; every later call fails with
// ErrZeroed.
type Secret struct {
	mu   sync.RWMutex
	priv *btcec.PrivateKey
	pub  string
}

// NewSecret wraps a 32-byte secret key, which must be in [1, n-1]. sk is
// copied: the caller may zero its own slice once this returns.
func NewSecret(sk []byte) (*Secret, error) {
	priv, err := utils.ParsePrivateKey(sk)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	return &Secret{priv: priv, pub: utils.PublicKeyHex(priv)}, nil
}

// GenerateSecret returns a Secret with a fresh random key.
func GenerateSecret() (*Secret, error) {
	sk, err := utils.GenerateSecretKey()
	if err != nil {
		return nil, err
	}
	defer clear(sk)
	return NewSecret(sk)
}

// PubKey is the key's x-only pubkey, lowercase hex. It stays readable after
// Zero.
func (k *Secret) PubKey() string { return k.pub }

// Zero overwrites the key in memory. It is idempotent.
func (k *Secret) Zero() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.priv != nil {
		k.priv.Zero()
		k.priv = nil
	}
}

// with runs f with the key under the read lock, or fails once zeroed.
func (k *Secret) with(f func(*btcec.PrivateKey) error) error {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.priv == nil {
		return ErrZeroed
	}
	return f(k.priv)
}

// Sign sets ev's PubKey, ID and Sig. Nil tags are set to [].
func (k *Secret) Sign(_ context.Context, ev *nip01.Event) error {
	if ev.Tags == nil {
		ev.Tags = [][]string{}
	}
	return k.with(func(p *btcec.PrivateKey) error { return ev.SignWithKey(p) })
}

// Encrypt encrypts plaintext to peerPubKey with scheme.
func (k *Secret) Encrypt(_ context.Context, scheme, peerPubKey, plaintext string) (string, error) {
	var out string
	err := k.with(func(p *btcec.PrivateKey) error {
		var err error
		switch scheme {
		case SchemeNIP44V2:
			var ck []byte
			if ck, err = nip44.ConversationKey(p, strings.ToLower(peerPubKey)); err != nil {
				return err
			}
			defer clear(ck)
			out, err = nip44.Encrypt(plaintext, ck)
		case SchemeNIP04:
			var shared []byte
			if shared, err = nip04.SharedSecret(p, strings.ToLower(peerPubKey)); err != nil {
				return err
			}
			defer clear(shared)
			out, err = nip04.EncryptShared(plaintext, shared)
		default:
			err = fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
		}
		return err
	})
	return out, err
}

// Decrypt decrypts ciphertext from peerPubKey with scheme.
func (k *Secret) Decrypt(_ context.Context, scheme, peerPubKey, ciphertext string) (string, error) {
	var out string
	err := k.with(func(p *btcec.PrivateKey) error {
		var err error
		switch scheme {
		case SchemeNIP44V2:
			var ck []byte
			if ck, err = nip44.ConversationKey(p, strings.ToLower(peerPubKey)); err != nil {
				return err
			}
			defer clear(ck)
			out, err = nip44.Decrypt(ciphertext, ck)
		case SchemeNIP04:
			var shared []byte
			if shared, err = nip04.SharedSecret(p, strings.ToLower(peerPubKey)); err != nil {
				return err
			}
			defer clear(shared)
			out, err = nip04.DecryptShared(ciphertext, shared)
		default:
			err = fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
		}
		return err
	})
	return out, err
}

// MessageKeys returns the keys that open payload, exchanged with peerPubKey.
func (k *Secret) MessageKeys(_ context.Context, peerPubKey, payload string) (nip44.Keys, error) {
	var keys nip44.Keys
	err := k.with(func(p *btcec.PrivateKey) error {
		ck, err := nip44.ConversationKey(p, strings.ToLower(peerPubKey))
		if err != nil {
			return err
		}
		defer clear(ck)
		keys, err = nip44.MessageKeys(ck, payload)
		return err
	})
	return keys, err
}

// ConversationKey is the NIP-44 conversation key with peerPubKey. Zero it
// with clear once done.
func (k *Secret) ConversationKey(peerPubKey string) ([]byte, error) {
	var ck []byte
	err := k.with(func(p *btcec.PrivateKey) error {
		var err error
		ck, err = nip44.ConversationKey(p, strings.ToLower(peerPubKey))
		return err
	})
	return ck, err
}
