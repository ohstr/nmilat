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
	good, bad := relayAddrs(relays)
	if len(bad) > 0 {
		return nil, fmt.Errorf("nwc: not relay URLs: %q", bad)
	}
	if len(good) == 0 {
		return nil, errors.New("nwc: no relay")
	}
	keys := make([]string, len(good))
	for i, a := range good {
		keys[i] = a.key
	}
	return &PoolNWCClient{pool: pool, key: key, wallet: strings.ToLower(walletPubkey), relays: keys, encryption: encryption}, nil
}

// Call sends method with params and returns the wallet's response as it is:
// a decline is in resp.Error, not an error. The request goes to each relay
// once that relay has registered the subscription for the answer
// (Subscription.Publish), so a relay that is slow, or never says so, does
// not hold the others. Call returns when the first response signed by the
// wallet arrives, when no relay took the request (the outcome of each is in
// the error), or when ctx ends.
//
// An error matches ErrNotSent when the request reached nobody and
// ErrMaybeSent when the wallet may have received it: then a payment may have
// been made, and the caller looks it up (lookup_invoice, or the same
// payment hash) rather than sending it again.
func (c *PoolNWCClient) Call(ctx context.Context, method string, params any, opts ...nip47.RequestOption) (*nip47.ResponseEvent, error) {
	if c.now != nil {
		opts = append([]nip47.RequestOption{nip47.WithNow(c.now)}, opts...)
	}
	req, err := nip47.NewRequestEventWith(ctx, c.key, c.wallet, method, params, c.encryption, opts...)
	if err != nil {
		return nil, notSent(fmt.Errorf("build request: %w", err))
	}
	sub, err := c.pool.Subscribe(ctx, SubscribeRequest{
		Relays: c.relays,
		Filters: []nip01.SubscriptionFilter{{
			Kinds:   []int{nip47.KindNWCResponse},
			Authors: []string{c.wallet},
			Tags:    map[string][]string{"e": {req.ID}},
		}},
	})
	if err != nil {
		return nil, notSent(err)
	}
	defer sub.Close()

	published := make(chan []PublishResult, 1)
	go func() { published <- sub.Publish(ctx, req) }()
	settled := published // nil once the results are in
	var results []PublishResult
	// ended is cause marked with what is known of the publication by then.
	ended := func(cause error) error {
		if settled != nil {
			t := time.NewTimer(publishSettle)
			defer t.Stop()
			select {
			case results = <-settled:
			case <-t.C:
				return maybeSent(cause)
			}
		}
		if MaybeSent(results) {
			return maybeSent(cause)
		}
		return notSent(cause)
	}

	for {
		select {
		case re, ok := <-sub.Events():
			if !ok {
				if err := ctx.Err(); err != nil {
					return nil, ended(err)
				}
				return nil, ended(ErrPoolClosed)
			}
			if re.Event.PubKey != c.wallet {
				continue
			}
			resp, err := nip47.ParseResponseEventWith(ctx, c.key, re.Event, c.encryption)
			if err != nil || resp.RequestEventID != req.ID {
				continue // not an answer to this request, or not for this key
			}
			return resp, nil
		case results = <-settled:
			settled = nil
			if MaybeSent(results) {
				continue // a relay without an OK may have passed it on: wait for the answer
			}
			var why []string
			for _, r := range results {
				why = append(why, r.Relay+": "+r.Reason)
			}
			cause := fmt.Errorf("nwc: no relay took the request (%s)", strings.Join(why, "; "))
			if err := ctx.Err(); err != nil {
				cause = fmt.Errorf("%w: %w", err, cause)
			}
			return nil, notSent(cause)
		case <-ctx.Done():
			return nil, ended(ctx.Err())
		}
	}
}

// publishSettle is how long a call that ended waits to learn whether its
// request had gone out; the publication ends with the same ctx, so it is
// normally there at once.
const publishSettle = time.Second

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
// waits for a slow reader. It returns once the relays have registered the
// subscription, without waiting long for one that does not say so
// (Subscription.WaitAnyReady). The channel closes when ctx ends.
func (c *PoolNWCClient) Notifications(ctx context.Context) (<-chan *nip47.Notification, error) {
	sub, err := c.pool.Subscribe(ctx, SubscribeRequest{
		Relays: c.relays,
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
	// Notifications are ephemeral: those after this returns are caught.
	if err := sub.WaitAnyReady(ctx); err != nil {
		sub.Close()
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
