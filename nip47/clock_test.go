package nip47

import (
	"context"
	"testing"
	"time"

	"github.com/ohstr/nmilat/utils"
)

func TestRequestCreatedAtFromTheCallersClock(t *testing.T) {
	at := time.Unix(1_700_000_123, 0)
	now := func() time.Time { return at }
	walletPub, _ := utils.GetPublicKey(keyTestWallet)

	ev, err := NewRequestEvent(keyTestApp, walletPub, MethodGetBalance, nil, EncryptionNIP44V2, WithNow(now))
	if err != nil || ev.CreatedAt != 1_700_000_123 {
		t.Fatalf("NewRequestEvent created_at %d, %v", ev.CreatedAt, err)
	}
	key, _ := (&PairingInfo{Secret: keyTestApp}).Key()
	ev, err = NewRequestEventWith(context.Background(), key, walletPub, MethodGetBalance, nil, EncryptionNIP44V2, WithNow(now))
	if err != nil || ev.CreatedAt != 1_700_000_123 || ev.Verify() != nil {
		t.Fatalf("NewRequestEventWith created_at %d, %v", ev.CreatedAt, err)
	}
	// Without it, the request is dated now.
	ev, _ = NewRequestEventWith(context.Background(), key, walletPub, MethodGetBalance, nil, EncryptionNIP44V2)
	if d := time.Since(time.Unix(int64(ev.CreatedAt), 0)); d < -time.Second || d > 5*time.Second {
		t.Fatalf("default created_at is %s from now", d)
	}
}
