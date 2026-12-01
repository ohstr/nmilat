// Package bunker runs NIP-46 remote signing over relays: a Client that
// signs through a remote signer, and a Server that is one.
//
// Client side, pairing from a bunker:// URI the signer showed:
//
//	c, err := bunker.Dial(ctx, "bunker://<signer-pubkey>?relay=wss://...&secret=...", bunker.ClientOptions{})
//	if err != nil { ... }
//	defer c.Close()
//	err = c.Sign(ctx, ev)
//	saved := c.Session() // keep it to reconnect later without a new secret
//
// or showing a nostrconnect:// URI for the signer to scan:
//
//	p, err := bunker.NewPairing([]string{"wss://relay.example"}, bunker.ClientOptions{Metadata: &nip46.Metadata{Name: "my app"}})
//	show(p.URI())
//	c, err := p.Wait(ctx)
//
// Server side:
//
//	key, _ := nip46.NewLocalKey(nsec)
//	srv, _ := bunker.NewServer(bunker.ServerConfig{Key: key, Relays: relays, Policy: myPolicy})
//	go srv.Run(ctx)
//	uri, _ := srv.NewBunkerURI(5 * time.Minute)   // or srv.AcceptNostrconnect(ctx, uri)
//
// *Client implements nip46.Signer and nip46.Key, like *nip46.LocalKey and
// nipLS.Client, so code that signs doesn't care where the key lives.
package bunker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip46"
	"github.com/ohstr/nmilat/nip46/internal/unchecked"
	relayclient "github.com/ohstr/nmilat/relay/client"
	"github.com/ohstr/nmilat/utils"
)

const (
	// URIScheme is the scheme of a signer-generated connection URI.
	URIScheme = "bunker"

	// secretByteLen matches the pairing-secret entropy other NIP-46
	// signers use.
	secretByteLen = 16
)

// URI is a parsed bunker://<signer-pubkey>?relay=...&secret=... string.
type URI struct {
	// SignerPubKey is the pubkey the signer talks on, lowercase hex. It
	// may differ from the user pubkey the signer signs as.
	SignerPubKey string
	// Relays lists every relay param, in order; at least one.
	Relays []string
	// Secret is the optional single-use pairing secret.
	Secret string
}

// ErrInvalidURI is wrapped by every ParseURI refusal. Its messages never
// quote the URI: its secret is a credential.
var ErrInvalidURI = errors.New("bunker: invalid bunker:// URI")

// ParseURI parses a bunker:// URI: the signer's public key and at least one
// relay, each a ws:// or wss:// URL with a host. A relay of another scheme,
// or with none, is refused rather than guessed at.
func ParseURI(s string) (*URI, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("%w: not a URI", ErrInvalidURI)
	}
	if !strings.EqualFold(u.Scheme, URIScheme) {
		return nil, fmt.Errorf("%w: not a %s:// URI", ErrInvalidURI, URIScheme)
	}
	signer := strings.ToLower(u.Host)
	if !utils.IsValidPublicKey(signer) {
		return nil, fmt.Errorf("%w: the signer key is not a public key", ErrInvalidURI)
	}
	q := u.Query()
	var relays []string
	for i, raw := range q["relay"] {
		r, err := parseRelay(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: relay %d: %v", ErrInvalidURI, i+1, err)
		}
		relays = append(relays, r)
	}
	if len(relays) == 0 {
		return nil, fmt.Errorf("%w: no relay", ErrInvalidURI)
	}
	return &URI{SignerPubKey: signer, Relays: relays, Secret: q.Get("secret")}, nil
}

// String formats u as a bunker:// URI.
func (u *URI) String() string {
	q := url.Values{}
	for _, r := range u.Relays {
		q.Add("relay", r)
	}
	if u.Secret != "" {
		q.Set("secret", u.Secret)
	}
	return (&url.URL{Scheme: URIScheme, Host: u.SignerPubKey, RawQuery: q.Encode()}).String()
}

// NewSecret returns a fresh random pairing secret, hex-encoded.
func NewSecret() (string, error) {
	b := make([]byte, secretByteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("bunker: generate secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// normalizeRelay reads a relay an app or a saved session gives, defaulting
// to wss:// and rejecting anything that isn't a websocket URL with a host.
func normalizeRelay(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "wss://" + raw
	}
	return parseRelay(raw)
}

// parseRelay reads a ws:// or wss:// relay URL with a host. Its errors do
// not quote raw.
func parseRelay(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty relay")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("not a URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
	default:
		return "", errors.New("not a ws:// or wss:// URL")
	}
	if u.Host == "" {
		return "", errors.New("relay has no host")
	}
	return u.String(), nil
}

// Call is one request as a Policy, a custom Handler or the decision hook
// sees it.
type Call struct {
	// ID is the client's request id.
	ID string
	// Method is the NIP-46 method name.
	Method string
	// Params are the decrypted request params.
	Params []string
	// Client is the requesting app's pubkey, lowercase hex.
	Client string
	// Encryption is the scheme the request arrived in, and the response
	// will use.
	Encryption string

	// Event is sign_event's event with PubKey and ID set to exactly what
	// the signature will cover. It is a copy: changing it has no effect.
	Event *nip01.Event

	// Counterpart is the nip04_*/nip44_* peer pubkey, lowercase hex.
	Counterpart string
	// Plaintext is set for nip04_encrypt and nip44_encrypt.
	Plaintext string
	// Ciphertext is set for nip04_decrypt, nip44_decrypt and
	// nip44_message_keys.
	Ciphertext string

	// Secret is the pairing secret a connect presented; the server only
	// lets a connect reach the policy once it matched an armed secret.
	Secret string
	// Perms is the permission list a connect asked for, raw
	// ("sign_event:1,nip44_encrypt"); a request, not a grant.
	Perms string
	// Metadata is the app's self-description from connect. Unauthenticated:
	// a display hint, never an input to an authorization decision.
	Metadata *nip46.Metadata

	// Rule optionally names what decided, for the decision hook. A Policy
	// may set it.
	Rule string

	sendAuth func(ctx context.Context, call *Call, authURL string, check bool) error
}

// SendAuthURL sends the app an auth challenge for this request (NIP-46
// auth_url): the URL where the user approves it. A Policy calls it, then
// blocks until the approval comes and returns its decision as usual; the
// app keeps waiting for that answer under the same id. authURL must be an
// http(s) URL (nip46.ErrBadAuthURL). It fails with ErrNoRelay when the
// request did not come from a relay (Server.Handle) or the relay is gone.
func (c *Call) SendAuthURL(ctx context.Context, authURL string) error {
	if _, err := nip46.ParseAuthURL(authURL); err != nil {
		return err
	}
	return c.sendAuthURL(ctx, authURL, true)
}

func (c *Call) sendAuthURL(ctx context.Context, authURL string, check bool) error {
	if c.sendAuth == nil {
		return fmt.Errorf("%w: the request did not come from a relay", ErrNoRelay)
	}
	return c.sendAuth(ctx, c, authURL, check)
}

func init() {
	// bunkertest's misbehaving signer sends what SendAuthURL refuses.
	unchecked.SendAuthURL = func(ctx context.Context, call any, authURL string) error {
		return call.(*Call).sendAuthURL(ctx, authURL, false)
	}
}

// Encrypts reports a call that lets the app produce ciphertext under the
// user's key: nip04_encrypt, nip44_encrypt and nip44_message_keys, whose keys
// seal any plaintext under the payload's nonce.
func (c *Call) Encrypts() bool {
	switch c.Method {
	case nip46.MethodNIP04Encrypt, nip46.MethodNIP44Encrypt, nip46.MethodNIP44MessageKeys:
		return true
	}
	return false
}

// Decrypts reports a call that lets the app read ciphertext under the user's
// key: nip04_decrypt, nip44_decrypt and nip44_message_keys.
func (c *Call) Decrypts() bool {
	switch c.Method {
	case nip46.MethodNIP04Decrypt, nip46.MethodNIP44Decrypt, nip46.MethodNIP44MessageKeys:
		return true
	}
	return false
}

// Policy decides every request a paired or pairing app makes. Return nil
// to allow, nip46.Deny(reason) to refuse, or nip46.Invalid(reason) for a
// malformed request; any other error refuses with its message.
//
// Authorize may block, e.g. while a human approves; each request runs on
// its own goroutine. A connect reaches it only after presenting an armed
// secret (NewBunkerURI); a nostrconnect:// pairing (AcceptNostrconnect) is
// the operator's own decision and does not.
//
// Requests reach Authorize concurrently, also those of one client
// (Call.Client): NIP-46 requests carry ids and are answered independently, so
// a sign_event held for approval never blocks the app's pings or other
// requests, nor another app's. A policy must therefore synchronise its own
// state, per client as well as shared; one that checks and spends (a quota, a
// one-time approval) does both under one lock, reserving before it blocks.
// The exception is a client's session steps, connect and logout: they reach
// Authorize one at a time per client, each held until its operation is done,
// though other requests run beside them. Arrival order is never guaranteed:
// requests over relays may come in any order.
//
// A policy that tells encryption from decryption asks Call.Encrypts and
// Call.Decrypts: nip44_message_keys reports both.
type Policy interface {
	Authorize(ctx context.Context, call *Call) error
}

// PolicyFunc adapts a function to Policy.
type PolicyFunc func(ctx context.Context, call *Call) error

// Authorize calls f.
func (f PolicyFunc) Authorize(ctx context.Context, call *Call) error { return f(ctx, call) }

// Handler answers a custom method. Custom methods are policy-gated like
// the built-in ones.
type Handler func(ctx context.Context, call *Call) (string, error)

// Decision reports one request's outcome to ServerConfig.OnDecision.
type Decision struct {
	Time time.Time
	Call *Call
	// Err is nil when the request was allowed and carried out.
	Err error
	// Result is the response result when allowed, e.g. the signed event
	// JSON. For a decrypt it is plaintext: handle it as such.
	Result string
}

// Allowed reports whether the request was carried out.
func (d Decision) Allowed() bool { return d.Err == nil }

// RelayStatus is whether one relay currently has a live connection.
type RelayStatus = relayclient.RelayStatus

// ErrNoRelay means none of the relays could be reached.
var ErrNoRelay = errors.New("bunker: no relay could be reached")
