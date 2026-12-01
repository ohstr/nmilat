package nip98

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohstr/nmilat/internal/strictjson"
	"github.com/ohstr/nmilat/nip01"
)

// Request is what an auth event authorizes, for building and checking the
// event itself rather than an *http.Request: a gRPC call, a proof carried
// in a message, or any other request named by an absolute URL and a method.
type Request struct {
	// URL is the absolute URL the u tag names, query included.
	URL string
	// Method is the method tag.
	Method string
	// Body, when non-nil, adds a payload tag with its SHA-256; []byte{}
	// binds an empty body.
	Body []byte
	// Tags are extra tags, added after u, method and payload in order.
	Tags [][]string
}

// AuthScheme is the Authorization scheme NIP-98 uses, with its space.
const AuthScheme = "Nostr "

// ErrSigner is a signer that returned another event than the one it was
// given, or one that does not verify.
var ErrSigner = errors.New("nip98: the signer returned another event or an invalid signature")

// NewEvent returns the unsigned kind 27235 event for req, created at
// createdAt: tags u, method, payload (when req.Body is non-nil) and then
// req.Tags. It is deterministic: the same request at the same second is the
// same event. Unlike Sign it adds no salt tag, which NIP-98 does not have; a
// caller that needs two ids in one second adds its own tag through req.Tags.
func NewEvent(req Request, createdAt time.Time) *nip01.Event {
	tags := make([][]string, 0, 3+len(req.Tags))
	tags = append(tags, []string{"u", req.URL}, []string{"method", req.Method})
	if req.Body != nil {
		tags = append(tags, []string{"payload", PayloadHash(req.Body)})
	}
	for _, t := range req.Tags {
		tags = append(tags, append([]string(nil), t...))
	}
	return &nip01.Event{
		Kind:      KindHTTPAuth,
		CreatedAt: uint64(createdAt.Unix()),
		Tags:      tags,
	}
}

// SignEvent has signer sign NewEvent(req, createdAt) and checks what comes
// back: the same event, now with a pubkey, its id and a valid signature
// (else ErrSigner). A signer's own error is returned wrapped.
func SignEvent(ctx context.Context, signer EventSigner, req Request, createdAt time.Time) (*nip01.Event, error) {
	if signer == nil {
		return nil, ErrNoSigner
	}
	ev := NewEvent(req, createdAt)
	want := ev.Copy()
	if err := signer.Sign(ctx, ev); err != nil {
		return nil, fmt.Errorf("nip98: sign: %w", err)
	}
	want.PubKey = ev.PubKey
	a, errA := want.Serialize()
	b, errB := ev.Serialize()
	if errA != nil || errB != nil || !bytes.Equal(a, b) {
		return nil, ErrSigner
	}
	if err := ev.Verify(nip01.WithoutPowCheck()); err != nil {
		return nil, ErrSigner
	}
	return ev, nil
}

// PayloadHash is a payload tag's value: the SHA-256 of body, lowercase hex.
func PayloadHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// EncodeEvent is the standard, padded base64 of ev's JSON, as an
// Authorization header carries it after AuthScheme.
func EncodeEvent(ev *nip01.Event) (string, error) {
	b, err := json.Marshal(ev)
	if err != nil {
		return "", fmt.Errorf("nip98: marshal: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// DecodeEvent reverses EncodeEvent. It does not verify the event.
func DecodeEvent(s string) (*nip01.Event, error) {
	if len(s) > MaxHeader {
		return nil, ErrInvalidNIP98Event
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrInvalidNIP98Event
	}
	var ev nip01.Event
	if err := json.Unmarshal(b, &ev); err != nil {
		return nil, ErrInvalidNIP98Event
	}
	return &ev, nil
}

// DecodeEventStrict is DecodeEvent reading only one spelling of an event,
// so that the bytes are never two events to two readers. s must be the
// canonical standard padded base64 of the event's JSON (no whitespace or
// line break, no URL-safe alphabet, padding written, pad bits zero), and
// the JSON must be valid UTF-8 with each key once, compared byte for byte,
// only the seven NIP-01 keys, integer literals for created_at and kind and
// kind at most 65535. Anything else is ErrInvalidNIP98Event. It does not
// verify the event; VerifyEvent with Options.Strict checks its tags.
func DecodeEventStrict(s string) (*nip01.Event, error) {
	b, err := decodeCanonical(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidNIP98Event, err)
	}
	ev, err := strictjson.ReadEvent(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidNIP98Event, err)
	}
	return ev, nil
}

var errNotCanonical = errors.New("not canonical padded standard base64")

// decodeCanonical decodes s only if encoding the result gives s back.
func decodeCanonical(s string) ([]byte, error) {
	if len(s) > MaxHeader {
		return nil, errNotCanonical
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodedLen(len(b)) != len(s) || base64.StdEncoding.EncodeToString(b) != s {
		return nil, errNotCanonical
	}
	return b, nil
}

// AuthHeader is the Authorization header value for ev: "Nostr <base64>".
func AuthHeader(ev *nip01.Event) (string, error) {
	enc, err := EncodeEvent(ev)
	if err != nil {
		return "", err
	}
	return AuthScheme + enc, nil
}

// ParseAuthHeader decodes an Authorization value of the form AuthHeader
// writes (ErrMissingAuthHeader otherwise). It does not verify the event.
func ParseAuthHeader(v string) (*nip01.Event, error) {
	enc, ok := strings.CutPrefix(v, AuthScheme)
	if !ok || enc == "" || len(v) > MaxHeader {
		return nil, ErrMissingAuthHeader
	}
	return DecodeEvent(enc)
}

// ParseAuthHeaderStrict is ParseAuthHeader reading the event with
// DecodeEventStrict.
func ParseAuthHeaderStrict(v string) (*nip01.Event, error) {
	enc, ok := strings.CutPrefix(v, AuthScheme)
	if !ok || enc == "" || len(v) > MaxHeader {
		return nil, ErrMissingAuthHeader
	}
	return DecodeEventStrict(enc)
}

// VerifyEvent runs Verify's checks on an auth event already decoded, against
// the URL and method of the request it must authorize, and returns its
// pubkey. opts work as for Verify: AllowedPubkeys must name the signer (empty
// allows nobody), Body and RequirePayload check the payload tag, Window, Now
// and Seen bound and spend the event, NormalizeRootPath and ExpectMethod apply
// to url and method. ExpectURL is ignored: url is the expected URL.
func VerifyEvent(ev *nip01.Event, url, method string, opts Options) (string, error) {
	if len(opts.AllowedPubkeys) == 0 {
		return "", ErrNoAllowedPubkeys
	}
	if ev == nil {
		return "", ErrInvalidNIP98Event
	}
	return verifyEvent(ev, url, method, opts, func(pubkey string) bool { return allowed(opts.AllowedPubkeys, pubkey) })
}

// VerifyEventAnyPubkey is VerifyEvent accepting any validly signed pubkey;
// opts.AllowedPubkeys is ignored.
func VerifyEventAnyPubkey(ev *nip01.Event, url, method string, opts Options) (string, error) {
	if ev == nil {
		return "", ErrInvalidNIP98Event
	}
	return verifyEvent(ev, url, method, opts, func(string) bool { return true })
}
