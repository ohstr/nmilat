package nip47

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
)

// The ...With functions build and read NIP-47 events through a keys.Sealer,
// so the client's connection secret or the wallet service's key stays in
// its keyring (or a remote signer) and never becomes a hex string here.
// Events they build come back signed by the key.

// ErrNoKey is a nil key passed to a ...With function.
var ErrNoKey = errors.New("nip47: no key")

func checkEncryption(encryption string) error {
	if encryption != EncryptionNIP04 && encryption != EncryptionNIP44V2 {
		return fmt.Errorf("unsupported encryption %q, must be %q or %q", encryption, EncryptionNIP04, EncryptionNIP44V2)
	}
	return nil
}

// sealed encrypts plaintext to peer through key and returns the event of
// kind with the given tags, signed by key.
func sealed(ctx context.Context, key keys.Sealer, kind int, peer, plaintext, encryption string, tags [][]string, createdAt time.Time) (*nip01.Event, error) {
	if key == nil {
		return nil, ErrNoKey
	}
	if err := checkEncryption(encryption); err != nil {
		return nil, err
	}
	content, err := key.Encrypt(ctx, encryption, peer, plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	ev := &nip01.Event{PubKey: key.PubKey(), CreatedAt: uint64(createdAt.Unix()), Kind: kind, Tags: tags, Content: content}
	if err := key.Sign(ctx, ev); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return ev, nil
}

// NewRequestEventWith is NewRequestEvent through the client's key, signed.
func NewRequestEventWith(ctx context.Context, key keys.Sealer, walletPubkey, method string, params any, encryption string, opts ...RequestOption) (*nip01.Event, error) {
	var o requestOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.expirationSet && o.expiration <= 0 {
		return nil, fmt.Errorf("expiration %d is not a unix time", o.expiration)
	}
	req := Request{Method: method}
	if params != nil {
		paramsJSON, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("marshal params: %w", err)
		}
		req.Params = paramsJSON
	}
	plaintext, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	tags := [][]string{{"p", walletPubkey}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}
	if o.expirationSet {
		tags = append(tags, []string{"expiration", strconv.FormatInt(o.expiration, 10)})
	}
	ev, err := sealed(ctx, key, KindNWCRequest, walletPubkey, string(plaintext), encryption, tags, o.createdAt())
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	return ev, nil
}

// ParseRequestEventWith is ParseRequestEvent through the wallet service's
// key.
func ParseRequestEventWith(ctx context.Context, key keys.Sealer, event *nip01.Event) (*Request, error) {
	if key == nil {
		return nil, ErrNoKey
	}
	if event.Kind != KindNWCRequest {
		return nil, fmt.Errorf("invalid kind %d, expected %d", event.Kind, KindNWCRequest)
	}
	plaintext, err := key.Decrypt(ctx, taggedEncryption(event, EncryptionNIP04), event.PubKey, event.Content)
	if err != nil {
		return nil, fmt.Errorf("decrypt request: %w", err)
	}
	var req Request
	if err := json.Unmarshal([]byte(plaintext), &req); err != nil {
		return nil, fmt.Errorf("unmarshal request: %w", err)
	}
	return &req, nil
}

// NewResponseEventWith is NewResponseEvent through the wallet service's key,
// signed.
func NewResponseEventWith(ctx context.Context, key keys.Sealer, appPubkey, resultType string, result any, requestEvent *nip01.Event, encryption string, extraTags ...[]string) (*nip01.Event, error) {
	resp := Response{ResultType: resultType}
	if result != nil {
		resultJSON, err := json.Marshal(result)
		if err != nil {
			return nil, fmt.Errorf("marshal result: %w", err)
		}
		resp.Result = resultJSON
	}
	return responseEventWith(ctx, key, appPubkey, resp, requestEvent, encryption, extraTags...)
}

// NewErrorResponseEventWith is NewErrorResponseEvent through the wallet
// service's key, signed.
func NewErrorResponseEventWith(ctx context.Context, key keys.Sealer, appPubkey, resultType string, respErr Error, requestEvent *nip01.Event, encryption string, extraTags ...[]string) (*nip01.Event, error) {
	return responseEventWith(ctx, key, appPubkey, Response{ResultType: resultType, Error: &respErr}, requestEvent, encryption, extraTags...)
}

func responseEventWith(ctx context.Context, key keys.Sealer, appPubkey string, resp Response, requestEvent *nip01.Event, encryption string, extraTags ...[]string) (*nip01.Event, error) {
	plaintext, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal response: %w", err)
	}
	tags := [][]string{{"p", appPubkey}, {"e", requestEvent.ID}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}
	tags = append(tags, extraTags...)
	ev, err := sealed(ctx, key, KindNWCResponse, appPubkey, string(plaintext), encryption, tags, time.Now())
	if err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	return ev, nil
}

// ParseResponseEventWith is ParseResponseEventWithFallback through the
// client's key: the response's encryption tag, or fallbackEncryption (the
// scheme the request used) when it has none.
func ParseResponseEventWith(ctx context.Context, key keys.Sealer, event *nip01.Event, fallbackEncryption string) (*ResponseEvent, error) {
	if key == nil {
		return nil, ErrNoKey
	}
	return parseResponse(event, fallbackEncryption, func(enc, peer, ct string) (string, error) {
		return key.Decrypt(ctx, enc, peer, ct)
	})
}

// NewNotificationEventWith is NewNotificationEvent through the wallet
// service's key, signed.
func NewNotificationEventWith(ctx context.Context, key keys.Sealer, appPubkey string, notif Notification, useNIP44 bool) (*nip01.Event, error) {
	plaintext, err := json.Marshal(notif)
	if err != nil {
		return nil, fmt.Errorf("marshal notification: %w", err)
	}
	encryption, kind := EncryptionNIP04, KindNWCLegacyNotification
	if useNIP44 {
		encryption, kind = EncryptionNIP44V2, KindNWCNotification
	}
	ev, err := sealed(ctx, key, kind, appPubkey, string(plaintext), encryption, [][]string{{"p", appPubkey}}, time.Now())
	if err != nil {
		return nil, fmt.Errorf("notification: %w", err)
	}
	return ev, nil
}

// ParseNotificationEventWith is ParseNotificationEvent through the client's
// key.
func ParseNotificationEventWith(ctx context.Context, key keys.Sealer, event *nip01.Event) (*Notification, error) {
	if key == nil {
		return nil, ErrNoKey
	}
	return parseNotification(event, func(enc, peer, ct string) (string, error) {
		return key.Decrypt(ctx, enc, peer, ct)
	})
}
