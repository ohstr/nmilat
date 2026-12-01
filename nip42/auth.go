// Package nip42 implements NIP-42: Relay Authentication, letting a relay
// challenge a client to prove control of a pubkey (via a signed kind:22242
// event) before granting access to restricted reads/writes.
package nip42

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
)

const KindClientAuth = 22242

// ValidateAuthEvent failure modes, for callers that need to distinguish
// them (e.g. via errors.Is) rather than match on message text.
var (
	ErrWrongKind          = errors.New("nip42: unexpected kind")
	ErrTimestampOutOfSync = errors.New("nip42: created_at is too far from now")
	ErrRelayTagMismatch   = errors.New("nip42: relay tag missing or incorrect")
	ErrChallengeMismatch  = errors.New("nip42: challenge tag missing or incorrect")
)

func NewChallenge() string {
	return uuid.NewString()
}

// NewAuthEvent builds an unsigned kind:22242 client authentication event
// answering relayURL's challenge. Caller must sign it.
func NewAuthEvent(challenge, relayURL string) *nip01.Event {
	return nip01.NewEvent(KindClientAuth, "",
		[]string{"relay", relayURL},
		[]string{"challenge", challenge},
	)
}

// AuthWindow is how far an AUTH event's created_at may be from now, either
// way, for ValidateAuthEvent and VerifyAuthEvent.
const AuthWindow = 10 * time.Minute

// ErrSignerMismatch is a signer that signed the AUTH event as another
// pubkey than it reports.
var ErrSignerMismatch = errors.New("nip42: signer signed as another pubkey")

// SignAuthEvent builds the kind:22242 answer to relayURL's challenge, created
// at createdAt (the caller's clock), and has signer sign it.
func SignAuthEvent(ctx context.Context, signer keys.Signer, challenge, relayURL string, createdAt time.Time) (*nip01.Event, error) {
	if signer == nil {
		return nil, errors.New("nip42: no signer")
	}
	ev := NewAuthEvent(challenge, relayURL)
	ev.CreatedAt = uint64(createdAt.Unix())
	ev.PubKey = signer.PubKey()
	if err := signer.Sign(ctx, ev); err != nil {
		return nil, fmt.Errorf("nip42: sign: %w", err)
	}
	if !strings.EqualFold(ev.PubKey, signer.PubKey()) {
		return nil, ErrSignerMismatch
	}
	return ev, nil
}

// ValidateAuthEvent validates an authentication event for a relay against
// the wall clock. See ValidateAuthEventAt.
func ValidateAuthEvent(kind int, tags [][]string, createdAt uint64, challenge, relayURL string) error {
	return ValidateAuthEventAt(kind, tags, createdAt, challenge, relayURL, time.Now())
}

// ValidateAuthEventAt checks an authentication event's kind, its created_at
// (within AuthWindow of now) and its "relay" and "challenge" tags. It does
// not check the signature; VerifyAuthEvent does.
//
// The relay tag must name relayURL under RelayURLsMatch, the URL normalization
// NIP-42 allows; an empty relayURL matches nothing, so every event fails with
// ErrRelayTagMismatch. The challenge must match exactly.
func ValidateAuthEventAt(kind int, tags [][]string, createdAt uint64, challenge, relayURL string, now time.Time) error {
	if kind != KindClientAuth {
		return fmt.Errorf("%w: got %d, want %d", ErrWrongKind, kind, KindClientAuth)
	}

	n, w := now.Unix(), int64(AuthWindow/time.Second)
	if createdAt > 1<<62 || int64(createdAt) > n+w || int64(createdAt) < n-w {
		return ErrTimestampOutOfSync
	}

	foundRelay := false
	foundChallenge := false
	for _, tag := range tags {
		if len(tag) < 2 {
			continue
		}
		if tag[0] == "relay" && RelayURLsMatch(tag[1], relayURL) {
			foundRelay = true
		}
		if tag[0] == "challenge" && tag[1] == challenge {
			foundChallenge = true
		}
	}

	if !foundRelay {
		return ErrRelayTagMismatch
	}
	if !foundChallenge {
		return ErrChallengeMismatch
	}
	return nil
}

// VerifyAuthEvent is ValidateAuthEventAt plus the event's id and signature:
// what a relay runs on an AUTH message. It returns the authenticated pubkey.
func VerifyAuthEvent(ev *nip01.Event, challenge, relayURL string, now time.Time) (string, error) {
	if ev == nil {
		return "", errors.New("nip42: no event")
	}
	if err := ValidateAuthEventAt(ev.Kind, ev.Tags, ev.CreatedAt, challenge, relayURL, now); err != nil {
		return "", err
	}
	if err := ev.Verify(nip01.WithoutPowCheck()); err != nil {
		return "", fmt.Errorf("nip42: %w", err)
	}
	return strings.ToLower(ev.PubKey), nil
}

// RelayURLsMatch reports whether an AUTH event's "relay" tag names the
// relay configured as relayURL. NIP-42 allows URL normalization here ("for
// most cases just checking if the domain name is correct should be
// enough"); this check stays narrower than a domain match:
//
//   - an exact match always passes;
//   - otherwise both must parse as ws:// or wss:// URLs, and they match when
//     their host (case-insensitive), port and path agree after dropping the
//     scheme's default port (:80 for ws, :443 for wss) and a trailing slash.
//     Userinfo, query and fragment are ignored.
//
// The scheme may only upgrade: a wss:// tag matches a ws:// configured URL
// (a relay behind a TLS-terminating proxy is often configured with its
// internal ws:// URL while clients dial wss://, and a client that dialled
// wss:// checked a TLS certificate for that host), but a ws:// tag never
// matches a wss:// configured URL. A challenge relayed live is no
// protection, so the relay tag is the only binding: a downgraded or typed
// ws:// link answered by an on-path relay must not yield an AUTH the real
// TLS relay accepts. A different host, port or path always fails, and an
// explicit non-default port must match, so wss://relay.example does not
// match ws://relay.example:7777.
//
// An empty relayURL or tag never matches.
func RelayURLsMatch(tag, relayURL string) bool {
	if tag == "" || relayURL == "" {
		return false
	}
	if tag == relayURL {
		return true
	}
	tagScheme, a, ok := relayIdentity(tag)
	if !ok {
		return false
	}
	cfgScheme, b, ok := relayIdentity(relayURL)
	if !ok {
		return false
	}
	if a != b {
		return false
	}
	// Same scheme, or the upgrade only (wss tag, ws config); never ws -> wss.
	return tagScheme == cfgScheme || (tagScheme == "wss" && cfgScheme == "ws")
}

// relayIdentity reduces a ws:// or wss:// URL to its scheme and
// host[:port]/path, with the host lowercased, a default port and a trailing
// slash dropped.
func relayIdentity(raw string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", false
	}
	port := u.Port()
	if (scheme == "wss" && port == "443") || (scheme == "ws" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		// IPv6 literal: keep it bracketed so it cannot be confused with
		// host:port.
		host = "[" + host + "]"
	}
	if port != "" {
		host = host + ":" + port
	}
	return scheme, host + strings.TrimRight(u.Path, "/"), true
}
