// Package nip46 implements NIP-46: Nostr Connect (remote signing), letting
// a client ask a remote signer to sign events, encrypt/decrypt payloads,
// or hand over a public key — over an encrypted request/response event
// pair (kind 24133) — instead of the client holding the private key
// itself.
//
// This package is the protocol layer only: building/parsing request and
// response events, encryption negotiation (NIP-04 legacy vs NIP-44), the
// standard method set, and the nostrconnect:// connection URI. It has no
// opinion on how a signer persists permissions, prompts a user for
// approval, or manages multiple client connections — that belongs to the
// consumer (e.g. a signer application) built on top of this package.
package nip46

import (
	"errors"
	"net/url"

	"github.com/ohstr/nmilat/keys"
)

// KindRequest is the event kind for both NIP-46 requests and responses —
// which one a given event is is determined by its decrypted content (a
// "method" field for a request, a "result"/"error" field for a response),
// not by its kind.
const KindRequest = 24133

// Standard NIP-46 method names, used as the "method" field of a Request.
// Params for each, per spec:
//
//	connect:        [signer-pubkey, optional secret, optional permissions,
//	                 optional json-stringified client metadata]
//	sign_event:     [json-stringified unsigned event]
//	ping:           []
//	get_public_key: []
//	get_relays:     []
//	switch_relays:  []
//	logout:         []
//	nip04_encrypt:  [recipient-pubkey, plaintext]
//	nip04_decrypt:  [sender-pubkey, ciphertext]
//	nip44_encrypt:  [recipient-pubkey, plaintext]
//	nip44_decrypt:  [sender-pubkey, ciphertext]
//
// nip44_message_keys is an extension (NIP-LS): [counterpart-pubkey,
// payload] returns the payload's message keys as {"chacha_key",
// "chacha_nonce", "hmac_key"} hex, after checking its MAC. They open that
// one payload and no other.
const (
	MethodConnect      = "connect"
	MethodSignEvent    = "sign_event"
	MethodPing         = "ping"
	MethodGetPublicKey = "get_public_key"
	MethodGetRelays    = "get_relays"
	MethodSwitchRelays = "switch_relays"
	MethodLogout       = "logout"
	MethodNIP04Encrypt = "nip04_encrypt"
	MethodNIP04Decrypt = "nip04_decrypt"
	MethodNIP44Encrypt = "nip44_encrypt"
	MethodNIP44Decrypt = "nip44_decrypt"

	MethodNIP44MessageKeys = "nip44_message_keys"
)

// Encryption scheme identifiers used in the request/response event's
// "encryption" tag. Absence of the tag implies EncryptionNIP04, per spec.
const (
	EncryptionNIP04   = keys.SchemeNIP04
	EncryptionNIP44V2 = keys.SchemeNIP44V2
)

// Failure modes for the New*/Parse* functions in this package, for callers
// that need to distinguish them (e.g. via errors.Is) rather than match on
// message text.
var (
	ErrWrongKind             = errors.New("nip46: wrong kind")
	ErrUnsupportedEncryption = keys.ErrUnsupportedScheme
)

// Metadata describes the connecting client application — the
// nostrconnect:// URI's name/url/image params, or the connect method's own
// optional_client_metadata. Client-supplied and unauthenticated: a display
// hint, never an input to an authorization decision.
type Metadata struct {
	Name        string `json:"name"`
	Url         string `json:"url"`
	Image       string `json:"image,omitempty"`
	Description string `json:"description,omitempty"`
}

// NostrconnectSchema is a parsed nostrconnect:// connection URI.
type NostrconnectSchema struct {
	ClientPublickey string
	// Metadata is never nil — a URI carrying no app information yields a
	// zero-valued one.
	Metadata *Metadata
	// Relay is Relays[0].
	//
	// Deprecated: a client may list several relays and means all of them.
	// Use Relays.
	Relay *url.URL
	// Relays holds every relay param, in the order the URI listed them,
	// and always has at least one element.
	Relays []*url.URL
	Secret string
	// Perms is the raw comma-separated permission list the client is
	// requesting ("nip44_encrypt,sign_event:1"), empty when unset.
	Perms string
}

// Request is the JSON shape of a decrypted request event's content.
//
// RequestID is named to avoid colliding with nip01.Event's own ID field
// when RequestEvent embeds both — RequestEvent.ID (event hash) and
// RequestEvent.RequestID (JSON-RPC correlation id) stay unambiguous.
type Request struct {
	RequestID string   `json:"id"`
	Method    string   `json:"method"`
	Params    []string `json:"params"`
}

// Response is the JSON shape of a decrypted response event's content.
// Result and Error are mutually exclusive — exactly one is set.
//
// RequestID (the id of the request this answers) is named to avoid
// colliding with nip01.Event's own ID field when ResponseEvent embeds
// both.
type Response struct {
	RequestID string `json:"id"`
	Result    string `json:"result,omitempty"`
	Error     string `json:"error,omitempty"`
}
