package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip47"
	"github.com/ohstr/nmilat/utils"
)

// PoolNWCClient is a NIP-47 client over a caller's SharedPool: its requests
// and the wallet's answers travel on the pool's connections (its TLS,
// dialer, AUTH and health), and its connection key is a keys.Sealer. It is
// safe for concurrent use and holds nothing to close: each call opens and
// ends its own subscription.
//
// NWCClient is the self-contained client with its own connections and
// hint-by-hint failover; this one sends every call to all of Relays at once,
// as the pool publishes.
type PoolNWCClient struct {
	pool       *SharedPool
	key        keys.Sealer
	wallet     string
	relays     []string
	encryption string
	now        func() time.Time // nil: time.Now
}

// WithNow returns a copy of c that reads now for its requests' created_at
// and the start of its notification subscriptions.
func (c *PoolNWCClient) WithNow(now func() time.Time) *PoolNWCClient {
	cp := *c
	cp.now = now
	return &cp
}

func (c *PoolNWCClient) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// NewPoolNWCClient returns a client to walletPubkey on relays through pool,
// with key as the connection key. encryption is nip47.EncryptionNIP04 or
// nip47.EncryptionNIP44V2; "" is NIP-44 v2. Choosing it from the wallet's
// kind 13194 (nip47.ParseInfoEvent) is the caller's.
func NewPoolNWCClient(pool *SharedPool, key keys.Sealer, walletPubkey string, relays []string, encryption string) (*PoolNWCClient, error) {
	if pool == nil {
		return nil, errors.New("nwc: no pool")
	}
	if key == nil {
		return nil, nip47.ErrNoKey
	}
	if !utils.IsValidPublicKey(strings.ToLower(walletPubkey)) {
		return nil, errors.New("nwc: invalid wallet pubkey")
	}
	if encryption == "" {
		encryption = nip47.EncryptionNIP44V2
	}
	if encryption != nip47.EncryptionNIP04 && encryption != nip47.EncryptionNIP44V2 {
		return nil, fmt.Errorf("unsupported encryption %q, must be %q or %q", encryption, nip47.EncryptionNIP04, nip47.EncryptionNIP44V2)
	}
	good, bad := normalizeRelays(relays)
	if len(bad) > 0 {
		return nil, fmt.Errorf("nwc: not relay URLs: %q", bad)
	}
	if len(good) == 0 {
		return nil, errors.New("nwc: no relay")
	}
	return &PoolNWCClient{pool: pool, key: key, wallet: strings.ToLower(walletPubkey), relays: good, encryption: encryption}, nil
}

// Call sends method with params and returns the wallet's response as it is:
// a decline is in resp.Error, not an error. It returns when the first
// response signed by the wallet arrives, when no relay takes the request
// (the outcome of each is in the error), or when ctx ends.
func (c *PoolNWCClient) Call(ctx context.Context, method string, params any, opts ...nip47.RequestOption) (*nip47.ResponseEvent, error) {
	if c.now != nil {
		opts = append([]nip47.RequestOption{nip47.WithNow(c.now)}, opts...)
	}
	req, err := nip47.NewRequestEventWith(ctx, c.key, c.wallet, method, params, c.encryption, opts...)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	sub, err := c.pool.Subscribe(ctx, SubscribeRequest{
		Relays:    c.relays,
		WaitReady: true, // the wallet's answers are ephemeral
		Filters: []nip01.SubscriptionFilter{{
			Kinds:   []int{nip47.KindNWCResponse},
			Authors: []string{c.wallet},
			Tags:    map[string][]string{"e": {req.ID}},
		}},
	})
	if err != nil {
		return nil, err
	}
	defer sub.Close()

	// The subscription is Ready: every relay registered it, so the answer,
	// ephemeral, cannot come before it.
	unsent := make(chan error, 1)
	go func() {
		var why []string
		for _, r := range c.pool.Publish(ctx, c.relays, req) {
			if r.Outcome.Stored() {
				return
			}
			why = append(why, r.Relay+": "+r.Reason)
		}
		unsent <- fmt.Errorf("nwc: no relay took the request (%s)", strings.Join(why, "; "))
	}()

	for {
		select {
		case re, ok := <-sub.Events():
			if !ok {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return nil, ErrPoolClosed
			}
			if re.Event.PubKey != c.wallet {
				continue
			}
			resp, err := nip47.ParseResponseEventWith(ctx, c.key, re.Event, c.encryption)
			if err != nil || resp.RequestEventID != req.ID {
				continue // not an answer to this request, or not for this key
			}
			return resp, nil
		case err := <-unsent:
			return nil, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// CallInto is Call decoding the result into out (a pointer, or nil to
// discard it); a wallet decline is a *WalletError.
func (c *PoolNWCClient) CallInto(ctx context.Context, method string, params, out any, opts ...nip47.RequestOption) error {
	resp, err := c.Call(ctx, method, params, opts...)
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return &WalletError{Method: method, Code: resp.Error.Code, Message: resp.Error.Message}
	}
	if out == nil || len(resp.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(resp.Result, out); err != nil {
		return fmt.Errorf("unmarshal %s result: %w", method, err)
	}
	return nil
}

// Notifications subscribes to the wallet's notifications to this key (kind
// 23197, and legacy 23196) from now on, through the pool: like the pool's
// subscriptions, it resumes after a reconnection, delivers in order and
// waits for a slow reader. The channel closes when ctx ends.
func (c *PoolNWCClient) Notifications(ctx context.Context) (<-chan *nip47.Notification, error) {
	sub, err := c.pool.Subscribe(ctx, SubscribeRequest{
		Relays:    c.relays,
		WaitReady: true, // the wallet's answers are ephemeral
		Filters: []nip01.SubscriptionFilter{{
			Kinds:   []int{nip47.KindNWCNotification, nip47.KindNWCLegacyNotification},
			Authors: []string{c.wallet},
			Tags:    map[string][]string{"p": {c.key.PubKey()}},
			Since:   uint64(c.clock().Unix()),
		}},
	})
	if err != nil {
		return nil, err
	}
	out := make(chan *nip47.Notification)
	go func() {
		defer close(out)
		defer sub.Close()
		for re := range sub.Events() {
			n, err := nip47.ParseNotificationEventWith(ctx, c.key, re.Event)
			if err != nil {
				continue
			}
			select {
			case out <- n:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
