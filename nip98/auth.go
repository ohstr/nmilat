// Package nip98 implements NIP-98: HTTP Auth, a signed kind-27235 event
// carried in an HTTP Authorization header to prove control of a pubkey to
// an HTTP server (e.g. a file upload endpoint).
//
// A client signs with Sign, through any event signer. A server that gates on
// it verifies strictly: Options with ExpectURL (its public URL for this
// request), ExpectMethod, Body and RequirePayload, a Window (60 s by
// default) and a shared SeenIDs, so that each login is accepted once.
package nip98

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ohstr/nmilat/internal/strictjson"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
)

var (
	ErrMissingAuthHeader = errors.New("missing or malformed Authorization header")
	ErrInvalidNIP98Event = errors.New("invalid NIP-98 event payload")
	ErrEventExpired      = errors.New("NIP-98 event is expired (created_at too old or in future)")
	ErrMethodMismatch    = errors.New("NIP-98 event method does not match HTTP request")
	ErrURLMismatch       = errors.New("NIP-98 event URL does not match HTTP request")
	ErrWrongPubkey       = errors.New("NIP-98 signature not from allowed pubkey")
	ErrMissingPayloadTag = errors.New("NIP-98 event is missing the required payload tag")
	ErrPayloadMismatch   = errors.New("NIP-98 payload tag does not match the request body")
	ErrNoAllowedPubkeys  = errors.New("no pubkey is authorized for this endpoint")
	ErrReplayed          = errors.New("NIP-98 event was already used")
	ErrReplayCacheFull   = errors.New("NIP-98 replay cache is full")
)

// DefaultWindow is how far an event's created_at may be from the server's
// clock, either way, when Options.Window is zero.
const DefaultWindow = 60 * time.Second

// Options tunes Verify for callers needing more than VerifyAuthHeader's
// defaults -- NIP-86 in particular, which requires the payload tag NIP-98
// itself only recommends.
type Options struct {
	// AllowedPubkeys may authenticate. Empty allows nobody: a caller with
	// nothing configured fails closed rather than open.
	AllowedPubkeys []string

	// Body is the request body already read by the caller. When non-nil, a
	// payload tag the event carries must be its SHA-256 -- but an event with no
	// such tag still passes unless RequirePayload is set. That is what lets an
	// existing endpoint gain body binding without turning away clients that
	// predate it.
	Body []byte

	// RequirePayload insists on a payload tag, and so rejects a client that
	// sends none. An empty body then has to commit to being empty.
	RequirePayload bool

	// NormalizeRootPath compares the u tag ignoring a trailing slash, so a
	// client that signs "https://relay.example" reaches a handler mounted at
	// "/". Without it the comparison is byte-exact and that client gets a 401
	// it cannot diagnose.
	NormalizeRootPath bool

	// Window is how far created_at may be from now, either way. Zero is
	// DefaultWindow (60 s).
	Window time.Duration

	// Seen, when set, refuses an event id it has already accepted within
	// the window (ErrReplayed): each login works once. It holds a quota of
	// ids per pubkey (ErrReplayKeyQuota). An id is recorded
	// only after every other check passed, so a forged or refused event
	// never takes a place in it. Share one Seen across the handlers that
	// accept the same logins.
	Seen *SeenIDs

	// ExpectURL, when set, is the exact URL the u tag must name, in place
	// of the URL rebuilt from the request (scheme, Host, RequestURI). A
	// server behind a tunnel or proxy sets it per request from its public
	// origin, which the request itself can't prove. NormalizeRootPath
	// still applies.
	ExpectURL string

	// ExpectMethod, when set, is the method the method tag must name, on
	// top of matching the request's own method.
	ExpectMethod string

	// Now overrides the clock, for tests.
	Now func() time.Time

	// Strict reads the Authorization header with ParseAuthHeaderStrict
	// (canonical base64; valid UTF-8 JSON with each key once, compared
	// exactly, only the NIP-01 keys, kind at most 65535) and requires
	// exactly one u tag, exactly one method tag and at most one payload
	// tag, whose value is 64 lowercase hex. A refused header is
	// ErrMissingAuthHeader for its base64 and ErrInvalidNIP98Event for the
	// rest. VerifyEvent applies the tag rules only: decode with
	// DecodeEventStrict for the others.
	Strict bool
}

// VerifyAuthHeader validates an incoming HTTP request against the NIP-98 spec,
// ensuring the auth event is 1) Signed correctly, 2) Signed by requiredPubkey,
// 3) Within 60 seconds age, 4) Matches HTTP Method, 5) Matches HTTP URL exactly.
//
// It does not verify a payload tag. Use Verify for that.
func VerifyAuthHeader(r *http.Request, requiredPubkey string) error {
	_, err := Verify(r, Options{AllowedPubkeys: []string{requiredPubkey}})
	return err
}

// Verify validates r's Authorization header per NIP-98 and opts, returning the
// pubkey that authenticated. Callers use that pubkey to scope what the request
// may do -- NIP-86's supportedmethods, for one, answers per caller.
func Verify(r *http.Request, opts Options) (string, error) {
	if len(opts.AllowedPubkeys) == 0 {
		return "", ErrNoAllowedPubkeys
	}
	return verify(r, opts, func(pubkey string) bool { return allowed(opts.AllowedPubkeys, pubkey) })
}

// VerifyAnyPubkey validates r's Authorization header the same way Verify
// does, but accepts any validly-signed pubkey instead of gating on
// opts.AllowedPubkeys (which is ignored). Use this where NIP-98 is binding
// the request to a known, fresh identity rather than authorizing it --
// e.g. a query endpoint serving the same events an unauthenticated REQ
// would, where the signature proves who's asking without restricting who
// may ask.
func VerifyAnyPubkey(r *http.Request, opts Options) (string, error) {
	return verify(r, opts, func(string) bool { return true })
}

func verify(r *http.Request, opts Options, pubkeyAllowed func(pubkey string) bool) (string, error) {
	authHeader := r.Header.Get("Authorization")
	if len(authHeader) < 7 || len(authHeader) > MaxHeader || authHeader[:6] != "Nostr " {
		return "", ErrMissingAuthHeader
	}
	reqURL := utils.GetFullHTTPURL(r)
	if opts.ExpectURL != "" {
		reqURL = opts.ExpectURL
	}

	if opts.Strict {
		b, err := decodeCanonical(authHeader[6:])
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrMissingAuthHeader, err)
		}
		event, err := strictjson.ReadEvent(b)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidNIP98Event, err)
		}
		return verifyEvent(event, reqURL, r.Method, opts, pubkeyAllowed)
	}

	payloadJSON, err := base64.StdEncoding.DecodeString(authHeader[6:])
	if err != nil {
		return "", ErrMissingAuthHeader
	}

	var event nip01.Event
	if err := json.Unmarshal(payloadJSON, &event); err != nil {
		return "", ErrInvalidNIP98Event
	}
	return verifyEvent(&event, reqURL, r.Method, opts, pubkeyAllowed)
}

// verifyEvent runs every NIP-98 check on event against the request URL and
// method it is meant to authorize.
func verifyEvent(event *nip01.Event, reqURL, reqMethod string, opts Options, pubkeyAllowed func(pubkey string) bool) (string, error) {
	// 1. Must be kind 27235, from a key in its one spelling (64 lower-case hex):
	// a key sent in upper case would otherwise verify and come back as sent, a
	// second name for one key in whatever a caller keys on it (limits, maps, logs)
	if event.Kind != KindHTTPAuth || !lowerHex64(event.PubKey) {
		return "", ErrInvalidNIP98Event
	}

	if opts.Strict && !strictTags(event.Tags) {
		return "", ErrInvalidNIP98Event
	}

	// 2. Must be from an authorized pubkey
	if !pubkeyAllowed(event.PubKey) {
		return "", ErrWrongPubkey
	}

	// 3. Verify Nostr Signature
	//
	// Skip NIP-13 PoW checking: Verify's generic PoW path triggers on any tag
	// literally named "nonce" (nip13.POWTagName), regardless of event kind or
	// tag shape. A NIP-98 HTTP-auth event has nothing to do with proof-of-work,
	// but a client-side anti-replay nonce tag (e.g. an agent bridge's 2-element
	// ["nonce", <uuid>], unrelated to NIP-13's 3-element ["nonce", <hex>,
	// <difficulty>]) collides on tag name alone and fails PoW validation,
	// rejecting an otherwise-valid auth event.
	if err := event.Verify(nip01.WithoutPowCheck()); err != nil {
		return "", ErrInvalidNIP98Event
	}

	// 4. Timestamp check: within the window of now, either way.
	window := opts.Window
	if window <= 0 {
		window = DefaultWindow
	}
	nowT := time.Now()
	if opts.Now != nil {
		nowT = opts.Now()
	}
	now, w := nowT.Unix(), int64(window/time.Second)
	if event.CreatedAt > uint64(maxUnix) || int64(event.CreatedAt) < now-w || int64(event.CreatedAt) > now+w {
		return "", ErrEventExpired
	}

	// 5. Verify tags
	var hasURL, hasMethod bool
	var payloadTags []string

	for _, tag := range event.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "u":
			hasURL = true
			if !urlMatches(tag[1], reqURL, opts.NormalizeRootPath) {
				return "", ErrURLMismatch
			}
		case "method":
			hasMethod = true
			if tag[1] != reqMethod || (opts.ExpectMethod != "" && tag[1] != opts.ExpectMethod) {
				return "", ErrMethodMismatch
			}
		case "payload":
			payloadTags = append(payloadTags, tag[1])
		}
	}

	if !hasURL || !hasMethod {
		return "", ErrInvalidNIP98Event
	}

	// 6. Bind the body to the signature, so a captured header cannot be
	// replayed with different contents inside the freshness window.
	//
	// A present tag is always checked, but only RequirePayload insists there be
	// one. That split lets an endpoint gain body binding from clients that send
	// the tag without turning away older ones that do not, while NIP-86 -- where
	// the spec makes it mandatory -- sets RequirePayload.
	if opts.RequirePayload && len(payloadTags) == 0 {
		return "", ErrMissingPayloadTag
	}
	if len(payloadTags) > 0 && (opts.Body != nil || opts.RequirePayload) {
		sum := hex.EncodeToString(func() []byte { s := sha256.Sum256(opts.Body); return s[:] }())
		for _, p := range payloadTags {
			if !strings.EqualFold(p, sum) {
				return "", ErrPayloadMismatch
			}
		}
	}

	// 7. Once only: the id is spent for as long as the event could still
	// pass the window.
	if opts.Seen != nil {
		if err := opts.Seen.UseKey(event.PubKey, event.ID, time.Unix(int64(event.CreatedAt), 0).Add(window+time.Second), nowT); err != nil {
			return "", err
		}
	}

	return event.PubKey, nil
}

// strictTags: exactly one u and one method tag, at most one payload tag,
// each with a value, the payload's 64 lowercase hex.
func strictTags(tags [][]string) bool {
	var u, method, payload int
	for _, tag := range tags {
		if len(tag) == 0 {
			continue
		}
		switch tag[0] {
		case "u":
			u++
		case "method":
			method++
		case "payload":
			payload++
			if len(tag) >= 2 && !lowerHex64(tag[1]) {
				return false
			}
		default:
			continue
		}
		if len(tag) < 2 {
			return false
		}
	}
	return u == 1 && method == 1 && payload <= 1
}

// maxUnix bounds created_at so the int64 comparisons above can't overflow.
const maxUnix = 1<<62 - 1

func allowed(pubkeys []string, pubkey string) bool {
	for _, p := range pubkeys {
		if p == pubkey {
			return true
		}
	}
	return false
}

// urlMatches compares the event's u tag against the request URL. normalizeRoot
// relaxes only a trailing slash; everything else stays byte-exact.
func urlMatches(tagURL, reqURL string, normalizeRoot bool) bool {
	if tagURL == reqURL {
		return true
	}
	if !normalizeRoot {
		return false
	}
	return strings.TrimSuffix(tagURL, "/") == strings.TrimSuffix(reqURL, "/")
}

// MaxHeader bounds the Authorization header a verifier reads: an auth event is a
// few hundred bytes, so anything near this is not one.
const MaxHeader = 16 << 10

// lowerHex64: 64 characters of lower-case hex, a key's one spelling.
func lowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
