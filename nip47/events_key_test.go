package nip47

import (
	"context"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/utils"
)

const (
	keyTestApp    = "0000000000000000000000000000000000000000000000000000000000000003"
	keyTestWallet = "0000000000000000000000000000000000000000000000000000000000000005"
)

func TestEventsWithKeyInteroperate(t *testing.T) {
	ctx := context.Background()
	appKey, err := (&PairingInfo{Secret: keyTestApp}).Key()
	if err != nil {
		t.Fatal(err)
	}
	walletKey, _ := (&PairingInfo{Secret: keyTestWallet}).Key()
	walletPub, _ := utils.GetPublicKey(keyTestWallet)
	if walletKey.PubKey() != walletPub {
		t.Fatal("pairing key pubkey")
	}

	for _, enc := range []string{EncryptionNIP44V2, EncryptionNIP04} {
		req, err := NewRequestEventWith(ctx, appKey, walletPub, MethodGetBalance, nil, enc, WithExpiration(1_900_000_000))
		if err != nil {
			t.Fatal(enc, err)
		}
		if req.Verify() != nil || req.PubKey != appKey.PubKey() {
			t.Fatalf("%s: request not signed by the app key", enc)
		}
		if exp, ok, _ := RequestExpiration(req); !ok || exp != 1_900_000_000 {
			t.Fatalf("%s: expiration %d %v", enc, exp, ok)
		}
		// The wallet reads it with its hex key, and with its key object.
		if r, err := ParseRequestEvent(req, keyTestWallet); err != nil || r.Method != MethodGetBalance {
			t.Fatalf("%s: ParseRequestEvent %+v %v", enc, r, err)
		}
		if r, err := ParseRequestEventWith(ctx, walletKey, req); err != nil || r.Method != MethodGetBalance {
			t.Fatalf("%s: ParseRequestEventWith %+v %v", enc, r, err)
		}

		resp, err := NewResponseEventWith(ctx, walletKey, appKey.PubKey(), MethodGetBalance, GetBalanceResult{BalanceMloki: 21}, req, enc)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseResponseEventWith(ctx, appKey, resp, enc)
		if err != nil || got.RequestEventID != req.ID || got.Error != nil {
			t.Fatalf("%s: ParseResponseEventWith %+v %v", enc, got, err)
		}
		if hexGot, err := ParseResponseEventWithFallback(resp, keyTestApp, enc); err != nil || string(hexGot.Result) != string(got.Result) {
			t.Fatalf("%s: hex parse %v", enc, err)
		}
		errResp, _ := NewErrorResponseEventWith(ctx, walletKey, appKey.PubKey(), MethodGetBalance, Error{Code: "RATE_LIMITED", Message: "slow"}, req, enc, []string{"d", "x"})
		if got, err := ParseResponseEventWith(ctx, appKey, errResp, enc); err != nil || got.Error == nil || got.Error.Code != "RATE_LIMITED" || got.SubPaymentID != "x" {
			t.Fatalf("%s: error response %+v %v", enc, got, err)
		}
	}

	for _, nip44 := range []bool{true, false} {
		n, err := NewNotificationEventWith(ctx, walletKey, appKey.PubKey(), Notification{NotificationType: "payment_received"}, nip44)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseNotificationEventWith(ctx, appKey, n); err != nil || got.NotificationType != "payment_received" {
			t.Fatalf("notification nip44=%v: %+v %v", nip44, got, err)
		}
		if got, err := ParseNotificationEvent(n, keyTestApp); err != nil || got.NotificationType != "payment_received" {
			t.Fatalf("hex notification nip44=%v: %v", nip44, err)
		}
	}

	if _, err := NewRequestEventWith(ctx, appKey, walletPub, MethodGetBalance, nil, "nip44"); err == nil {
		t.Fatal("unknown encryption accepted")
	}
	if _, err := NewRequestEventWith(ctx, nil, walletPub, MethodGetBalance, nil, EncryptionNIP44V2); err == nil {
		t.Fatal("nil key accepted")
	}
	var _ keys.Sealer = appKey
}

func TestPairingErrorsNeverQuoteTheSecret(t *testing.T) {
	const secret = "71a8c14c1407c113601079c4302dab36460f0ccd0ad506f1f2dc73b5100e4f3c"
	for _, uri := range []string{
		"nostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?relay=wss%3A%2F%2Fr&secret=" + secret + "%zz",
		"nostr+walletconnect://nothex?relay=wss%3A%2F%2Fr&secret=" + secret,
		"nostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?secret=" + secret,
	} {
		_, err := ParsePairingURI(uri)
		if err == nil {
			t.Fatalf("%q parsed", uri)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error quotes the secret: %v", err)
		}
	}
	if _, err := (&PairingInfo{Secret: "zz"}).Key(); err == nil || strings.Contains(err.Error(), "zz") {
		t.Fatalf("bad secret: %v", err)
	}
}
