package nip47

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ohstr/nmilat/internal/eventjson"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip04"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/utils"
)

// encryptContent encrypts plaintext from the holder of privKeyHex to
// pubKeyHex using the named encryption scheme.
func encryptContent(plaintext, encryption, privKeyHex, pubKeyHex string) (string, error) {
	switch encryption {
	case EncryptionNIP44V2:
		return nip44.EncryptHex(plaintext, privKeyHex, pubKeyHex)
	case EncryptionNIP04:
		return nip04.Encrypt(plaintext, privKeyHex, pubKeyHex)
	default:
		return "", fmt.Errorf("unsupported encryption %q, must be %q or %q", encryption, EncryptionNIP04, EncryptionNIP44V2)
	}
}

// decryptContent decrypts ciphertext addressed to the holder of privKeyHex
// from pubKeyHex using the named encryption scheme.
func decryptContent(ciphertext, encryption, privKeyHex, pubKeyHex string) (string, error) {
	switch encryption {
	case EncryptionNIP44V2:
		return nip44.DecryptHex(ciphertext, privKeyHex, pubKeyHex)
	case EncryptionNIP04:
		return nip04.Decrypt(ciphertext, pubKeyHex, privKeyHex)
	default:
		return "", fmt.Errorf("unsupported encryption %q, must be %q or %q", encryption, EncryptionNIP04, EncryptionNIP44V2)
	}
}

// InfoEvent is the parsed kind:13194 wallet capability advertisement.
type InfoEvent struct {
	eventjson.Flatten `json:"-"`
	*nip01.Event
	Methods              []string
	NotificationTypes    []string
	SupportedEncryptions []string
}

// NewInfoEvent builds an unsigned kind:13194 info event advertising the
// wallet service's capabilities. Caller must sign it with the wallet
// service identity key matching walletPubkey.
func NewInfoEvent(walletPubkey string, methods, notificationTypes, supportedEncryptions []string) *nip01.Event {
	var tags [][]string
	if len(supportedEncryptions) > 0 {
		tags = append(tags, []string{"encryption", strings.Join(supportedEncryptions, " ")})
	}
	if len(notificationTypes) > 0 {
		tags = append(tags, []string{"notifications", strings.Join(notificationTypes, " ")})
	}

	return &nip01.Event{
		PubKey:    walletPubkey,
		CreatedAt: uint64(time.Now().Unix()),
		Kind:      KindNWCInfo,
		Tags:      tags,
		Content:   strings.Join(methods, " "),
	}
}

// ParseInfoEvent parses a kind:13194 info event. Absence of the encryption
// tag implies the wallet only supports legacy NIP-04, per spec.
func ParseInfoEvent(event *nip01.Event) (*InfoEvent, error) {
	if event.Kind != KindNWCInfo {
		return nil, fmt.Errorf("invalid kind %d, expected %d", event.Kind, KindNWCInfo)
	}

	info := &InfoEvent{
		Event:                event,
		SupportedEncryptions: []string{EncryptionNIP04},
	}
	if event.Content != "" {
		info.Methods = strings.Fields(event.Content)
	}
	if enc, err := utils.FindUniqueEventTagValue(event.Tags, "encryption"); err == nil && enc != "" {
		info.SupportedEncryptions = strings.Fields(enc)
	}
	if notif, err := utils.FindUniqueEventTagValue(event.Tags, "notifications"); err == nil && notif != "" {
		info.NotificationTypes = strings.Fields(notif)
	}

	return info, nil
}

// NewRequestEvent builds and encrypts a kind:23194 request event from the
// client's connection key to the wallet service. params is marshaled to
// JSON internally — pass a typed params struct (e.g. PayInvoiceParams), or
// nil for methods that take none (e.g. get_balance, get_info). encryption
// must be EncryptionNIP04 or EncryptionNIP44V2. Caller must sign it with
// appPrivKey.
func NewRequestEvent(appPrivKey, walletPubkey, method string, params any, encryption string, opts ...RequestOption) (*nip01.Event, error) {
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

	content, err := encryptContent(string(plaintext), encryption, appPrivKey, walletPubkey)
	if err != nil {
		return nil, fmt.Errorf("encrypt request: %w", err)
	}

	appPubkey, err := utils.GetPublicKey(appPrivKey)
	if err != nil {
		return nil, fmt.Errorf("derive app pubkey: %w", err)
	}

	tags := [][]string{{"p", walletPubkey}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}
	if o.expirationSet {
		tags = append(tags, []string{"expiration", strconv.FormatInt(o.expiration, 10)})
	}

	return &nip01.Event{
		PubKey:    appPubkey,
		CreatedAt: uint64(o.createdAt().Unix()),
		Kind:      KindNWCRequest,
		Tags:      tags,
		Content:   content,
	}, nil
}

// ParseRequestEvent decrypts and parses a kind:23194 request event received
// by the wallet service. The encryption scheme is determined by the
// presence/absence of the request's "encryption" tag, per spec.
func ParseRequestEvent(event *nip01.Event, walletPrivKey string) (*Request, error) {
	if event.Kind != KindNWCRequest {
		return nil, fmt.Errorf("invalid kind %d, expected %d", event.Kind, KindNWCRequest)
	}

	encryption := EncryptionNIP04
	if enc, err := utils.FindUniqueEventTagValue(event.Tags, "encryption"); err == nil && enc != "" {
		encryption = enc
	}

	plaintext, err := decryptContent(event.Content, encryption, walletPrivKey, event.PubKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt request: %w", err)
	}

	var req Request
	if err := json.Unmarshal([]byte(plaintext), &req); err != nil {
		return nil, fmt.Errorf("unmarshal request: %w", err)
	}
	return &req, nil
}

// NewResponseEvent builds and encrypts a successful kind:23195 response
// event answering requestEvent. result is marshaled to JSON internally —
// pass a typed result struct (e.g. PayInvoiceResult), or nil if the method
// has no result payload. For an error response, use NewErrorResponseEvent
// instead. encryption must be EncryptionNIP04 or EncryptionNIP44V2
// (typically the scheme requestEvent itself used). extraTags is appended
// after the standard p/e/(encryption) tags — used to attach a
// ["d", subPaymentID] tag when building one of the per-sub-payment fanout
// response events multi_pay_invoice/multi_pay_keysend require (one call per
// sub-payment, not a single batched response). Caller must sign it with
// walletPrivKey.
func NewResponseEvent(walletPrivKey, appPubkey, resultType string, result any, requestEvent *nip01.Event, encryption string, extraTags ...[]string) (*nip01.Event, error) {
	resp := Response{ResultType: resultType}
	if result != nil {
		resultJSON, err := json.Marshal(result)
		if err != nil {
			return nil, fmt.Errorf("marshal result: %w", err)
		}
		resp.Result = resultJSON
	}
	return buildResponseEvent(walletPrivKey, appPubkey, resp, requestEvent, encryption, extraTags...)
}

// NewErrorResponseEvent builds and encrypts an error kind:23195 response
// event answering requestEvent. Caller must sign it with walletPrivKey.
func NewErrorResponseEvent(walletPrivKey, appPubkey, resultType string, respErr Error, requestEvent *nip01.Event, encryption string, extraTags ...[]string) (*nip01.Event, error) {
	resp := Response{ResultType: resultType, Error: &respErr}
	return buildResponseEvent(walletPrivKey, appPubkey, resp, requestEvent, encryption, extraTags...)
}

func buildResponseEvent(walletPrivKey, appPubkey string, resp Response, requestEvent *nip01.Event, encryption string, extraTags ...[]string) (*nip01.Event, error) {
	plaintext, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal response: %w", err)
	}

	content, err := encryptContent(string(plaintext), encryption, walletPrivKey, appPubkey)
	if err != nil {
		return nil, fmt.Errorf("encrypt response: %w", err)
	}

	walletPubkey, err := utils.GetPublicKey(walletPrivKey)
	if err != nil {
		return nil, fmt.Errorf("derive wallet pubkey: %w", err)
	}

	tags := [][]string{{"p", appPubkey}, {"e", requestEvent.ID}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}
	tags = append(tags, extraTags...)

	return &nip01.Event{
		PubKey:    walletPubkey,
		CreatedAt: uint64(time.Now().Unix()),
		Kind:      KindNWCResponse,
		Tags:      tags,
		Content:   content,
	}, nil
}

// ResponseEvent is a parsed kind:23195 response event.
type ResponseEvent struct {
	eventjson.Flatten `json:"-"`
	*nip01.Event
	Response
	RequestEventID string // from the "e" tag
	SubPaymentID   string // from the "d" tag; empty for single-payment methods
}

// ParseResponseEvent decrypts and parses a kind:23195 response event
// received by the client. The encryption scheme is determined by the
// presence/absence of the response's "encryption" tag, defaulting to
// EncryptionNIP04 if absent — kept for backward compatibility with any
// existing caller of this exact signature. New code should prefer
// ParseResponseEventWithFallback: not every wallet re-tags its responses
// with the scheme it encrypted them under (a response is inherently a reply
// to a request the client itself just encrypted under a scheme of its own
// choosing, so re-declaring it is redundant, and plenty of real NIP-47
// wallet implementations don't), and silently assuming legacy NIP-04 for an
// untagged response that's actually NIP-44 v2 fails decryption outright —
// see ParseResponseEventWithFallback's own doc comment.
func ParseResponseEvent(event *nip01.Event, appPrivKey string) (*ResponseEvent, error) {
	return ParseResponseEventWithFallback(event, appPrivKey, EncryptionNIP04)
}

// ParseResponseEventWithFallback decrypts and parses a kind:23195 response
// event received by the client, using the response's own "encryption" tag
// when present, or fallbackEncryption when it's absent.
//
// A NIP-47 response is always a reply to a request the client itself just
// built and encrypted under a scheme of its own choosing — the client
// already knows that scheme unambiguously, without needing the wallet to
// redeclare it on the response. Callers that track the encryption they used
// for the original request (e.g. NWCClient, which replies with a response
// on the very same connection whose encryption it set at construction)
// should pass that as fallbackEncryption, rather than accepting
// ParseResponseEvent's hardcoded EncryptionNIP04 default: a wallet that
// (like most real implementations) doesn't bother re-tagging its NIP-44 v2
// responses would otherwise have every one of them misinterpreted as
// legacy NIP-04 ciphertext and fail to decrypt.
func ParseResponseEventWithFallback(event *nip01.Event, appPrivKey, fallbackEncryption string) (*ResponseEvent, error) {
	return parseResponse(event, fallbackEncryption, func(enc, peer, ct string) (string, error) {
		return decryptContent(ct, enc, appPrivKey, peer)
	})
}

// decryptFunc decrypts ct from peer with encryption.
type decryptFunc func(encryption, peer, ct string) (string, error)

// taggedEncryption is event's encryption tag, or fallback without one.
func taggedEncryption(event *nip01.Event, fallback string) string {
	if enc, err := utils.FindUniqueEventTagValue(event.Tags, "encryption"); err == nil && enc != "" {
		return enc
	}
	return fallback
}

func parseResponse(event *nip01.Event, fallbackEncryption string, decrypt decryptFunc) (*ResponseEvent, error) {
	if event.Kind != KindNWCResponse {
		return nil, fmt.Errorf("invalid kind %d, expected %d", event.Kind, KindNWCResponse)
	}

	requestEventID, err := utils.FindUniqueEventTagValue(event.Tags, "e")
	if err != nil {
		return nil, fmt.Errorf("response e tag: %w", err)
	}

	var subPaymentID string
	if d, err := utils.FindUniqueEventTagValue(event.Tags, "d"); err == nil {
		subPaymentID = d
	} else if !errors.Is(err, utils.ErrTagNotFound) {
		return nil, fmt.Errorf("response d tag: %w", err)
	}

	plaintext, err := decrypt(taggedEncryption(event, fallbackEncryption), event.PubKey, event.Content)
	if err != nil {
		return nil, fmt.Errorf("decrypt response: %w", err)
	}

	var resp Response
	if err := json.Unmarshal([]byte(plaintext), &resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return &ResponseEvent{
		Event:          event,
		Response:       resp,
		RequestEventID: requestEventID,
		SubPaymentID:   subPaymentID,
	}, nil
}

// NewNotificationEvent builds and encrypts a notification event from the
// wallet service to the client: kind:23197 (NIP-44) if useNIP44 is true,
// otherwise the legacy kind:23196 (NIP-04). Caller must sign it with
// walletPrivKey.
func NewNotificationEvent(walletPrivKey, appPubkey string, notif Notification, useNIP44 bool) (*nip01.Event, error) {
	plaintext, err := json.Marshal(notif)
	if err != nil {
		return nil, fmt.Errorf("marshal notification: %w", err)
	}

	encryption := EncryptionNIP04
	kind := KindNWCLegacyNotification
	if useNIP44 {
		encryption = EncryptionNIP44V2
		kind = KindNWCNotification
	}

	content, err := encryptContent(string(plaintext), encryption, walletPrivKey, appPubkey)
	if err != nil {
		return nil, fmt.Errorf("encrypt notification: %w", err)
	}

	walletPubkey, err := utils.GetPublicKey(walletPrivKey)
	if err != nil {
		return nil, fmt.Errorf("derive wallet pubkey: %w", err)
	}

	return &nip01.Event{
		PubKey:    walletPubkey,
		CreatedAt: uint64(time.Now().Unix()),
		Kind:      kind,
		Tags:      [][]string{{"p", appPubkey}},
		Content:   content,
	}, nil
}

// ParseNotificationEvent decrypts and parses a notification event (kind
// 23197 or legacy 23196) received by the client.
func ParseNotificationEvent(event *nip01.Event, appPrivKey string) (*Notification, error) {
	return parseNotification(event, func(enc, peer, ct string) (string, error) {
		return decryptContent(ct, enc, appPrivKey, peer)
	})
}

func parseNotification(event *nip01.Event, decrypt decryptFunc) (*Notification, error) {
	var encryption string
	switch event.Kind {
	case KindNWCNotification:
		encryption = EncryptionNIP44V2
	case KindNWCLegacyNotification:
		encryption = EncryptionNIP04
	default:
		return nil, fmt.Errorf("invalid kind %d, expected %d or %d", event.Kind, KindNWCNotification, KindNWCLegacyNotification)
	}

	plaintext, err := decrypt(encryption, event.PubKey, event.Content)
	if err != nil {
		return nil, fmt.Errorf("decrypt notification: %w", err)
	}

	var notif Notification
	if err := json.Unmarshal([]byte(plaintext), &notif); err != nil {
		return nil, fmt.Errorf("unmarshal notification: %w", err)
	}
	return &notif, nil
}

// RequestOption adjusts a request NewRequestEvent builds.
type RequestOption func(*requestOptions)

type requestOptions struct {
	expiration    int64
	expirationSet bool
	now           func() time.Time
}

func (o *requestOptions) createdAt() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

// WithNow sets the clock the request's created_at is read from, instead of
// time.Now: a caller's own clock, or a fixed one in tests.
func WithNow(now func() time.Time) RequestOption {
	return func(o *requestOptions) { o.now = now }
}

// WithExpiration adds ["expiration", "<decimal>"] to the request (the NIP-47
// expiration a mint_cash requires as its deadline). A value ≤ 0 is refused when
// the request is built.
func WithExpiration(unix int64) RequestOption {
	return func(o *requestOptions) { o.expiration, o.expirationSet = unix, true }
}

// RequestExpiration reads a request's expiration tag: exactly one, unsigned
// decimal with no leading zero. present is false when there is none.
func RequestExpiration(ev *nip01.Event) (unix int64, present bool, err error) {
	var values []string
	for _, tag := range ev.Tags {
		if len(tag) >= 2 && tag[0] == "expiration" {
			values = append(values, tag[1])
		}
	}
	switch len(values) {
	case 0:
		return 0, false, nil
	case 1:
	default:
		return 0, true, fmt.Errorf("%d expiration tags", len(values))
	}
	v, err := strconv.ParseUint(values[0], 10, 63)
	if err != nil || strconv.FormatUint(v, 10) != values[0] {
		return 0, true, fmt.Errorf("expiration %q is not unsigned decimal", values[0])
	}
	return int64(v), true, nil //nolint:gosec // bounded to 63 bits
}
