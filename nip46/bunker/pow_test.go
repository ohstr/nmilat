package bunker

import (
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// A nonce tag's target is the app's to mine for, not the signer's: an event
// signed through the bunker before its proof of work is done still signs.
func TestSignIgnoresAnUnmetNonceTarget(t *testing.T) {
	h := startServer(t, ServerConfig{})
	c := dial(t, h, ClientOptions{})
	ev := note("not mined yet", []string{"nonce", "0", "40"})
	if err := c.Sign(ctx5(t), ev); err != nil {
		t.Fatal(err)
	}
	if err := ev.Verify(nip01.WithoutPowCheck()); err != nil || ev.Verify() == nil {
		t.Fatalf("signed %+v: %v (and the full check must still see the unmet target)", ev, err)
	}
}
