// Package bunkertest helps build misbehaving NIP-46 signers on a
// bunker.Server, to test that a client refuses what they send. Never use
// it in a signer: it skips the checks bunker enforces.
package bunkertest

import (
	"context"

	"github.com/ohstr/nmilat/nip46/bunker"
	"github.com/ohstr/nmilat/nip46/internal/unchecked"
)

// SendAuthURL is call.SendAuthURL without the check that authURL is an
// http(s) URL: from a Policy, it sends the app an auth challenge carrying
// any string, such as a javascript: URL. Like SendAuthURL it fails with
// bunker.ErrNoRelay when the request did not come from a relay.
func SendAuthURL(ctx context.Context, call *bunker.Call, authURL string) error {
	return unchecked.SendAuthURL(ctx, call, authURL)
}
