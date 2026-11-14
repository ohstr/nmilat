// Package nip42 implements NIP-42: Relay Authentication, letting a relay
// challenge a client to prove control of a pubkey (via a signed kind:22242
// event) before granting access to restricted reads/writes.
package nip42

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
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
// The relay tag matches relayURL exactly or once both are normalized
// (utils.NormalizeRelayURL: case, default port, trailing slash), the URL
// normalization NIP-42 allows; the challenge must match exactly.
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
		if tag[0] == "relay" && (tag[1] == relayURL || utils.SameRelayURL(tag[1], relayURL)) {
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
