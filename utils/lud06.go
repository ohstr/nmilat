package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// PayResponse is a LUD-06 payRequest document (a LUD-16 identifier's
// well-known endpoint), plus NIP-57's allowsNostr/nostrPubkey fields and
// NIP-AZ's chain/* metadata entries already parsed out.
type PayResponse struct {
	Tag            string // "payRequest" for an LNURL-pay endpoint
	Callback       string
	MinSendable    int64
	MaxSendable    int64
	CommentAllowed int64  // LUD-12: max comment length; 0 means no comments
	Metadata       string // raw metadata string, as served
	AllowsNostr    bool
	NostrPubkey    string
	Chains         []string // never empty; see ParsePayMetadataChains
}

// ParsePayMetadataChains extracts the Lightning-routable chains a LUD-06
// payRequest's "metadata" field advertises (NIP-AZ's "chain/<name>"
// entries, e.g. "chain/flokicoin"). metadata is the raw metadata string
// exactly as the payRequest response carries it — a JSON-encoded array, not
// a nested array itself. Returns ["bitcoin"] when no chain entry is present,
// or when metadata is malformed.
func ParsePayMetadataChains(metadata string) []string {
	var entries [][]any
	if err := json.Unmarshal([]byte(metadata), &entries); err != nil {
		return []string{"bitcoin"}
	}
	var chains []string
	for _, entry := range entries {
		if len(entry) == 0 {
			continue
		}
		tag, ok := entry[0].(string)
		if !ok || !strings.HasPrefix(tag, "chain/") {
			continue
		}
		chains = append(chains, strings.TrimPrefix(tag, "chain/"))
	}
	if len(chains) == 0 {
		return []string{"bitcoin"}
	}
	return chains
}

// FetchLud16PayResponse fetches and parses a LUD-16 identifier's LNURL-pay
// document (http for an .onion domain). A transport failure, a 5xx or a 429
// is ErrLNURLUnreachable; another non-200 response, an ERROR reply or a
// document missing its callback URL is an *LNURLError. A malformed metadata
// field degrades to Chains = ["bitcoin"] instead of failing the whole fetch.
// FetchPayResponse also takes a bech32 LNURL.
func FetchLud16PayResponse(ctx context.Context, client *http.Client, lud16 string) (*PayResponse, error) {
	endpoint := GetLud16URL(lud16)
	if endpoint == "" {
		return nil, &LNURLError{Reason: fmt.Sprintf("invalid lud16 identifier %q", lud16)}
	}
	body, err := getLNURL(ctx, client, endpoint, false)
	if err != nil {
		return nil, err
	}
	return ParsePayResponse(lud16, body)
}

// ParsePayResponse parses an LNURL-pay document fetched for lud16. A
// LUD-06 {"status":"ERROR"} reply, a body that is not JSON or a document
// without a callback is an *LNURLError. CheckPayRequest checks the rest.
func ParsePayResponse(lud16 string, body []byte) (*PayResponse, error) {
	var wire struct {
		Status         string `json:"status"`
		Reason         string `json:"reason"`
		Tag            string `json:"tag"`
		Callback       string `json:"callback"`
		MinSendable    int64  `json:"minSendable"`
		MaxSendable    int64  `json:"maxSendable"`
		CommentAllowed int64  `json:"commentAllowed"`
		Metadata       string `json:"metadata"`
		AllowsNostr    bool   `json:"allowsNostr"`
		NostrPubkey    string `json:"nostrPubkey"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, &LNURLError{Reason: fmt.Sprintf("lud16 %q: parse pay response: %v", lud16, err), Err: err}
	}
	if strings.EqualFold(wire.Status, "ERROR") {
		return nil, &LNURLError{Reason: fmt.Sprintf("lud16 %q: %s", lud16, wire.Reason)}
	}
	if wire.Callback == "" {
		return nil, &LNURLError{Reason: fmt.Sprintf("lud16 %q: pay response has no callback", lud16)}
	}

	return &PayResponse{
		Tag:            wire.Tag,
		Callback:       wire.Callback,
		MinSendable:    wire.MinSendable,
		MaxSendable:    wire.MaxSendable,
		CommentAllowed: wire.CommentAllowed,
		Metadata:       wire.Metadata,
		AllowsNostr:    wire.AllowsNostr,
		NostrPubkey:    wire.NostrPubkey,
		Chains:         ParsePayMetadataChains(wire.Metadata),
	}, nil
}

// ErrPayCallbackFailed is returned when an LNURL-pay callback does not
// return an invoice: an *LNURLError from the callback, or an
// ErrLNURLUnreachable for its 5xx or 429 status, matches it.
var ErrPayCallbackFailed = errors.New("lnurl: callback did not return an invoice")

// PayInvoiceParams are the query parameters for an LNURL-pay callback.
type PayInvoiceParams struct {
	AmountMsat int64  // "amount", in the chain's milli-units (msat or mloki)
	Nostr      string // "nostr": a signed zap request (NIP-57) or AltZap request (NIP-AZ), as JSON; optional
	Lnurl      string // "lnurl": the bech32 LNURL of the endpoint; optional
	Comment    string // "comment" (LUD-12); sent only when CommentAllowed > 0, truncated to it
}

// RequestPayInvoice calls pay's LNURL-pay callback (LUD-06 step 2) and
// returns the BOLT11 invoice, unchecked (PayResponse.CheckInvoice checks
// it). A transport failure, a 5xx or a 429 is ErrLNURLUnreachable; an
// {"status":"ERROR","reason":...} reply, another non-200 status or an empty
// "pr" is an *LNURLError. Both match ErrPayCallbackFailed, except a
// transport failure.
func RequestPayInvoice(ctx context.Context, client *http.Client, pay *PayResponse, p PayInvoiceParams) (string, error) {
	u, err := url.Parse(pay.Callback)
	if err != nil {
		return "", &LNURLError{Reason: "callback is not a URL", Err: err, callback: true}
	}
	q := u.Query()
	q.Set("amount", fmt.Sprintf("%d", p.AmountMsat))
	if p.Nostr != "" {
		q.Set("nostr", p.Nostr)
	}
	if p.Lnurl != "" {
		q.Set("lnurl", p.Lnurl)
	}
	if p.Comment != "" && pay.CommentAllowed > 0 {
		comment := []rune(p.Comment)
		if int64(len(comment)) > pay.CommentAllowed {
			comment = comment[:pay.CommentAllowed]
		}
		q.Set("comment", string(comment))
	}
	u.RawQuery = q.Encode()

	body, err := getLNURL(ctx, client, u.String(), true)
	if err != nil {
		return "", err
	}
	var wire struct {
		PR     string `json:"pr"`
		Status string `json:"status"`
		Reason string `json:"reason"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(body, &wire)
	if strings.EqualFold(wire.Status, "ERROR") || wire.PR == "" {
		reason := wire.Reason
		if reason == "" {
			reason = wire.Error
		}
		if reason == "" {
			reason = "no invoice in the answer"
		}
		return "", &LNURLError{Reason: "callback: " + reason, callback: true}
	}
	return wire.PR, nil
}
