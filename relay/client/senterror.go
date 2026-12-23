package client

import "errors"

// A failed request to a wallet or a signer carries one of these two, so a
// caller knows whether sending it again could do its work twice. Test with
// errors.Is; the other causes (ctx's error, ErrPoolClosed,
// ErrConnectionClosed, *SubscriptionClosedError) still match as well. An
// error with neither says nothing about it: treat it as ErrMaybeSent.
var (
	// ErrNotSent: the request reached nobody. No relay was handed it, or
	// each one that was refused it (blocked, rate-limited, authentication
	// required...). Asking again is safe.
	ErrNotSent = errors.New("the request was not sent")

	// ErrMaybeSent: a relay was handed the request and no answer to it
	// came, so the other side may have acted on it: a payment may have been
	// made. Look the outcome up before asking again.
	ErrMaybeSent = errors.New("the request may have been sent, its outcome is unknown")
)

// sentError is cause marked with ErrNotSent or ErrMaybeSent.
type sentError struct{ cause, mark error }

func (e *sentError) Error() string   { return e.cause.Error() + " (" + e.mark.Error() + ")" }
func (e *sentError) Unwrap() []error { return []error{e.cause, e.mark} }

func notSent(cause error) error { return markSent(cause, ErrNotSent) }

func maybeSent(cause error) error { return markSent(cause, ErrMaybeSent) }

func markSent(cause, mark error) error {
	if errors.Is(cause, ErrNotSent) || errors.Is(cause, ErrMaybeSent) {
		return cause
	}
	return &sentError{cause: cause, mark: mark}
}

// MaybeSent reports whether any relay may have passed the event on: one
// stored it, or failed in a way that does not rule it out.
func MaybeSent(results []PublishResult) bool {
	for _, r := range results {
		if r.Outcome.Stored() || r.MaybeSent {
			return true
		}
	}
	return false
}
