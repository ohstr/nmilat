package nip46

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip46/internal/unchecked"
)

func init() {
	unchecked.AuthURLResponseEvent = func(senderPrivKey, recipientPubkey, requestID, authURL, encryption string) (*nip01.Event, error) {
		return buildResponseEvent(senderPrivKey, recipientPubkey, Response{RequestID: requestID, Result: ResultAuthURL, Error: authURL}, encryption)
	}
}

// ResultAuthURL is the result of a response that is an auth challenge: its
// error field carries the URL the user must open before the signer
// answers the request for real, under the same id.
const ResultAuthURL = "auth_url"

// ErrBadAuthURL is an auth challenge URL that is not an absolute http(s)
// URL with a host.
var ErrBadAuthURL = errors.New("nip46: auth URL is not an http(s) URL")

// AuthURL returns the URL of an auth challenge, and whether r is one.
func (r Response) AuthURL() (string, bool) {
	if r.Result != ResultAuthURL || r.Error == "" {
		return "", false
	}
	return r.Error, true
}

// ParseAuthURL checks an auth challenge URL is one to show a user: an
// absolute http or https URL with a host. Anything else (javascript:,
// a custom scheme, a relative path) is ErrBadAuthURL.
func ParseAuthURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, ErrBadAuthURL
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u, nil
	}
	return nil, ErrBadAuthURL
}

// NewAuthURLResponseEvent builds the auth challenge answering requestID:
// result "auth_url" and authURL (checked by ParseAuthURL) in the error
// field. The signer sends its real answer under the same id once the user
// has approved. Caller must sign it with senderPrivKey.
func NewAuthURLResponseEvent(senderPrivKey, recipientPubkey, requestID, authURL, encryption string) (*nip01.Event, error) {
	if _, err := ParseAuthURL(authURL); err != nil {
		return nil, err
	}
	return buildResponseEvent(senderPrivKey, recipientPubkey, Response{RequestID: requestID, Result: ResultAuthURL, Error: authURL}, encryption)
}

// NewAuthURLResponseEventWith is NewAuthURLResponseEvent with the sender's
// key as a Key; the event comes back signed.
func NewAuthURLResponseEventWith(ctx context.Context, key Key, recipientPubkey, requestID, authURL, encryption string) (*nip01.Event, error) {
	if _, err := ParseAuthURL(authURL); err != nil {
		return nil, err
	}
	return responseEventWith(ctx, key, recipientPubkey, Response{RequestID: requestID, Result: ResultAuthURL, Error: authURL}, encryption)
}
