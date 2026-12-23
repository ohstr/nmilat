package nip46

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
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
		return "", fmt.Errorf("%w: %q", ErrUnsupportedEncryption, encryption)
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
		return "", fmt.Errorf("%w: %q", ErrUnsupportedEncryption, encryption)
	}
}

// RequestEvent is a parsed kind:24133 request event.
type RequestEvent struct {
	eventjson.Flatten `json:"-"`
	*nip01.Event
	Request
}

// NewRequestEvent builds and encrypts a kind:24133 request event from the
// holder of senderPrivKey to recipientPubkey — the client sending a
// command to a remote signer, or a signer sending "connect" to a client
// during the nostrconnect:// flow. A random request ID is generated and
// returned alongside the event; the caller matches it against the
// eventual response's ID. params may be empty (e.g. for ping,
// get_public_key) but not nil. encryption must be EncryptionNIP04 or
// EncryptionNIP44V2. Caller must sign the returned event with
// senderPrivKey.
func NewRequestEvent(senderPrivKey, recipientPubkey, method string, params []string, encryption string) (event *nip01.Event, requestID string, err error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", fmt.Errorf("generate request id: %w", err)
	}
	requestID = id.String()

	if params == nil {
		params = []string{}
	}
	req := Request{RequestID: requestID, Method: method, Params: params}

	plaintext, err := json.Marshal(req)
	if err != nil {
		return nil, "", fmt.Errorf("marshal request: %w", err)
	}

	content, err := encryptContent(string(plaintext), encryption, senderPrivKey, recipientPubkey)
	if err != nil {
		return nil, "", fmt.Errorf("encrypt request: %w", err)
	}

	senderPubkey, err := utils.GetPublicKey(senderPrivKey)
	if err != nil {
		return nil, "", fmt.Errorf("derive sender pubkey: %w", err)
	}

	tags := [][]string{{"p", recipientPubkey}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}

	return nip01.NewUnsignedEvent(KindRequest, senderPubkey, content, tags...), requestID, nil
}

// ParseRequestEvent decrypts and parses a kind:24133 request event. The
// encryption scheme is determined by the presence/absence of the
// request's "encryption" tag, per spec.
func ParseRequestEvent(event *nip01.Event, recipientPrivKey string) (*RequestEvent, error) {
	return ParseRequestEventAs(event, recipientPrivKey, TaggedEncryption(event))
}

// TaggedEncryption is the scheme event's "encryption" tag names, or
// EncryptionNIP04 when it has none, per spec.
func TaggedEncryption(event *nip01.Event) string {
	if enc, err := utils.FindUniqueEventTagValue(event.Tags, "encryption"); err == nil && enc != "" {
		return enc
	}
	return EncryptionNIP04
}

// OtherEncryption is the scheme to retry with after encryption failed:
// some clients send NIP-44 content untagged, or tag it "nip44".
func OtherEncryption(encryption string) string {
	if encryption == EncryptionNIP44V2 {
		return EncryptionNIP04
	}
	return EncryptionNIP44V2
}

// ParseRequestEventAs is ParseRequestEvent with the scheme given instead
// of read from the tag.
func ParseRequestEventAs(event *nip01.Event, recipientPrivKey, encryption string) (*RequestEvent, error) {
	if event.Kind != KindRequest {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrWrongKind, event.Kind, KindRequest)
	}

	plaintext, err := decryptContent(event.Content, encryption, recipientPrivKey, event.PubKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt request: %w", err)
	}

	var req Request
	if err := json.Unmarshal([]byte(plaintext), &req); err != nil {
		return nil, fmt.Errorf("unmarshal request: %w", err)
	}

	return &RequestEvent{Event: event, Request: req}, nil
}

// ResponseEvent is a parsed kind:24133 response event.
type ResponseEvent struct {
	eventjson.Flatten `json:"-"`
	*nip01.Event
	Response
}

// buildResponseEvent is the shared implementation behind
// NewResponseEvent/NewErrorResponseEvent.
func buildResponseEvent(senderPrivKey, recipientPubkey string, resp Response, encryption string) (*nip01.Event, error) {
	plaintext, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal response: %w", err)
	}

	content, err := encryptContent(string(plaintext), encryption, senderPrivKey, recipientPubkey)
	if err != nil {
		return nil, fmt.Errorf("encrypt response: %w", err)
	}

	senderPubkey, err := utils.GetPublicKey(senderPrivKey)
	if err != nil {
		return nil, fmt.Errorf("derive sender pubkey: %w", err)
	}

	tags := [][]string{{"p", recipientPubkey}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}

	return nip01.NewUnsignedEvent(KindRequest, senderPubkey, content, tags...), nil
}

// NewResponseEvent builds and encrypts a successful kind:24133 response
// event answering the request identified by requestID. For an error
// response, use NewErrorResponseEvent instead. encryption must be
// EncryptionNIP04 or EncryptionNIP44V2 (typically the scheme the request
// itself used). Caller must sign it with senderPrivKey.
func NewResponseEvent(senderPrivKey, recipientPubkey, requestID, result, encryption string) (*nip01.Event, error) {
	return buildResponseEvent(senderPrivKey, recipientPubkey, Response{RequestID: requestID, Result: result}, encryption)
}

// NewErrorResponseEvent builds and encrypts an error kind:24133 response
// event answering the request identified by requestID. Caller must sign
// it with senderPrivKey.
func NewErrorResponseEvent(senderPrivKey, recipientPubkey, requestID, errMsg, encryption string) (*nip01.Event, error) {
	return buildResponseEvent(senderPrivKey, recipientPubkey, Response{RequestID: requestID, Error: errMsg}, encryption)
}

// ParseResponseEvent decrypts and parses a kind:24133 response event. The
// encryption scheme is determined by the presence/absence of the
// response's "encryption" tag.
func ParseResponseEvent(event *nip01.Event, recipientPrivKey string) (*ResponseEvent, error) {
	return ParseResponseEventAs(event, recipientPrivKey, TaggedEncryption(event))
}

// ParseResponseEventAs is ParseResponseEvent with the scheme given instead
// of read from the tag.
func ParseResponseEventAs(event *nip01.Event, recipientPrivKey, encryption string) (*ResponseEvent, error) {
	if event.Kind != KindRequest {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrWrongKind, event.Kind, KindRequest)
	}

	plaintext, err := decryptContent(event.Content, encryption, recipientPrivKey, event.PubKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt response: %w", err)
	}

	var resp Response
	if err := json.Unmarshal([]byte(plaintext), &resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return &ResponseEvent{Event: event, Response: resp}, nil
}

// NewRequestEventWith is NewRequestEvent with the sender's key as a Key: it
// builds the kind:24133 request to recipientPubkey, encrypts it through key
// and signs it, so the sender's secret never becomes a string here.
func NewRequestEventWith(ctx context.Context, key Key, recipientPubkey, method string, params []string, encryption string) (event *nip01.Event, requestID string, err error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, "", fmt.Errorf("generate request id: %w", err)
	}
	requestID = id.String()
	if params == nil {
		params = []string{}
	}
	plaintext, err := json.Marshal(Request{RequestID: requestID, Method: method, Params: params})
	if err != nil {
		return nil, "", fmt.Errorf("marshal request: %w", err)
	}
	ev, err := sealedEvent(ctx, key, recipientPubkey, string(plaintext), encryption)
	if err != nil {
		return nil, "", fmt.Errorf("request: %w", err)
	}
	return ev, requestID, nil
}

// NewResponseEventWith is NewResponseEvent with the sender's key as a Key;
// the event comes back signed.
func NewResponseEventWith(ctx context.Context, key Key, recipientPubkey, requestID, result, encryption string) (*nip01.Event, error) {
	return responseEventWith(ctx, key, recipientPubkey, Response{RequestID: requestID, Result: result}, encryption)
}

// NewErrorResponseEventWith is NewErrorResponseEvent with the sender's key
// as a Key; the event comes back signed.
func NewErrorResponseEventWith(ctx context.Context, key Key, recipientPubkey, requestID, errMsg, encryption string) (*nip01.Event, error) {
	return responseEventWith(ctx, key, recipientPubkey, Response{RequestID: requestID, Error: errMsg}, encryption)
}

func responseEventWith(ctx context.Context, key Key, recipientPubkey string, resp Response, encryption string) (*nip01.Event, error) {
	plaintext, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal response: %w", err)
	}
	ev, err := sealedEvent(ctx, key, recipientPubkey, string(plaintext), encryption)
	if err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	return ev, nil
}

// sealedEvent is a signed kind:24133 from key to recipientPubkey whose
// content is plaintext encrypted with encryption.
func sealedEvent(ctx context.Context, key Key, recipientPubkey, plaintext, encryption string) (*nip01.Event, error) {
	if key == nil {
		return nil, errors.New("no key")
	}
	if encryption != EncryptionNIP04 && encryption != EncryptionNIP44V2 {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedEncryption, encryption)
	}
	content, err := key.Encrypt(ctx, encryption, recipientPubkey, plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	tags := [][]string{{"p", recipientPubkey}}
	if encryption == EncryptionNIP44V2 {
		tags = append(tags, []string{"encryption", encryption})
	}
	ev := nip01.NewUnsignedEvent(KindRequest, key.PubKey(), content, tags...)
	if err := key.Sign(ctx, ev); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return ev, nil
}

// ParseRequestEventWith is ParseRequestEventAs decrypting through key.
func ParseRequestEventWith(ctx context.Context, key Key, event *nip01.Event, encryption string) (*RequestEvent, error) {
	if event.Kind != KindRequest {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrWrongKind, event.Kind, KindRequest)
	}
	plaintext, err := key.Decrypt(ctx, encryption, event.PubKey, event.Content)
	if err != nil {
		return nil, fmt.Errorf("decrypt request: %w", err)
	}
	var req Request
	if err := json.Unmarshal([]byte(plaintext), &req); err != nil {
		return nil, fmt.Errorf("unmarshal request: %w", err)
	}
	return &RequestEvent{Event: event, Request: req}, nil
}

// ParseResponseEventWith is ParseResponseEventAs decrypting through key.
func ParseResponseEventWith(ctx context.Context, key Key, event *nip01.Event, encryption string) (*ResponseEvent, error) {
	if event.Kind != KindRequest {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrWrongKind, event.Kind, KindRequest)
	}
	plaintext, err := key.Decrypt(ctx, encryption, event.PubKey, event.Content)
	if err != nil {
		return nil, fmt.Errorf("decrypt response: %w", err)
	}
	var resp Response
	if err := json.Unmarshal([]byte(plaintext), &resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return &ResponseEvent{Event: event, Response: resp}, nil
}
