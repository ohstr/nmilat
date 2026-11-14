// Package unchecked carries the NIP-46 builders that skip the checks a real
// signer must pass, from nip46 and bunker to their test packages only.
package unchecked

import (
	"context"

	"github.com/ohstr/nmilat/nip01"
)

// AuthURLResponseEvent is nip46.NewAuthURLResponseEvent without the URL
// check. Set by nip46.
var AuthURLResponseEvent func(senderPrivKey, recipientPubkey, requestID, authURL, encryption string) (*nip01.Event, error)

// SendAuthURL is bunker.Call.SendAuthURL without the URL check; call is a
// *bunker.Call. Set by bunker.
var SendAuthURL func(ctx context.Context, call any, authURL string) error
