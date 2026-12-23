package utils

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/ohstr/nmilat/nip57/bolt11"
)

// maxLNURLBody bounds an LNURL service's answer.
const maxLNURLBody = 64 << 10

var (
	// ErrLNURLUnreachable is a transport failure talking to an LNURL
	// service: no connection, a timeout, a broken answer, or a 5xx or 429
	// status. Trying again later may work; the underlying error is
	// wrapped.
	ErrLNURLUnreachable = errors.New("lnurl: service unreachable")
	// ErrAmountOutOfRange is an amount outside a payRequest's minSendable
	// and maxSendable.
	ErrAmountOutOfRange = errors.New("lnurl: amount outside the service's minSendable to maxSendable")
)

// LNURLError is an LNURL service's refusal, or an answer that cannot be
// used: a {"status":"ERROR"} reply, a 4xx status, a document that is not
// a payRequest, an invoice that is not the one asked for, a domain that
// does not exist. Trying again does not help. Errors from the callback
// also match ErrPayCallbackFailed.
type LNURLError struct {
	Reason string
	Err    error // the cause, when there is one
	// callback marks a refusal of the callback (step 2), which
	// ErrPayCallbackFailed named before LNURLError existed.
	callback bool
}

func (e *LNURLError) Error() string { return "lnurl: " + e.Reason }

func (e *LNURLError) Unwrap() error { return e.Err }

func (e *LNURLError) Is(target error) bool { return e.callback && target == ErrPayCallbackFailed }

// unreachable is an ErrLNURLUnreachable with its cause.
type unreachable struct {
	reason   string
	err      error
	callback bool // a bad status from the callback, which ErrPayCallbackFailed named
}

func (e *unreachable) Error() string { return ErrLNURLUnreachable.Error() + ": " + e.reason }

func (e *unreachable) Unwrap() error { return e.err }

func (e *unreachable) Is(target error) bool {
	return target == ErrLNURLUnreachable || (e.callback && target == ErrPayCallbackFailed)
}

// IsOnionHost reports whether host (with or without a port) is a Tor
// .onion name, the one place LUD-01 and LUD-16 allow plain http.
func IsOnionHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".onion")
}

// CheckLNURLServiceURL parses an LNURL service URL (an LNURL's target, a
// payRequest callback) and checks LUD-01's rule: https, or http on an
// .onion host.
func CheckLNURLServiceURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, &LNURLError{Reason: "not a service URL"}
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && IsOnionHost(u.Host):
	default:
		return nil, &LNURLError{Reason: fmt.Sprintf("service URL scheme %q is not https (http only on .onion)", u.Scheme)}
	}
	return u, nil
}

// LNURLPayURL returns where a pay destination's payRequest is read: a
// Lightning address name@domain (LUD-16) at
// https://domain/.well-known/lnurlp/name, http for an .onion domain, or a
// bech32 LNURL (LUD-01) at the URL it encodes. Either may carry a
// "lightning:" prefix.
func LNURLPayURL(destination string) (*url.URL, error) {
	d := bolt11.TrimLightningPrefix(destination)
	if strings.HasPrefix(strings.ToLower(d), "lnurl1") {
		raw, err := DecodeLNURL(d)
		if err != nil {
			return nil, &LNURLError{Reason: "not an LNURL", Err: err}
		}
		return CheckLNURLServiceURL(raw)
	}
	endpoint := GetLud16URL(d)
	if endpoint == "" {
		return nil, &LNURLError{Reason: "neither a Lightning address nor an LNURL"}
	}
	return CheckLNURLServiceURL(endpoint)
}

// FetchPayResponse reads the payRequest of destination (see LNURLPayURL)
// with client (http.DefaultClient when nil). A transport failure is
// ErrLNURLUnreachable; a refusal or an unusable document is an
// *LNURLError.
func FetchPayResponse(ctx context.Context, client *http.Client, destination string) (*PayResponse, error) {
	u, err := LNURLPayURL(destination)
	if err != nil {
		return nil, err
	}
	body, err := getLNURL(ctx, client, u.String(), false)
	if err != nil {
		return nil, err
	}
	return ParsePayResponse(destination, body)
}

// getLNURL GETs one JSON answer of an LNURL service and sorts its
// failures: ErrLNURLUnreachable (transport, 5xx, 429) or *LNURLError.
// Another non-200 status is a refusal, with any LUD-06 reason it gives.
func getLNURL(ctx context.Context, client *http.Client, endpoint string, callback bool) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &LNURLError{Reason: "bad request URL", Err: err, callback: callback}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := lnurlClient(client).Do(req)
	if err != nil {
		var refused *LNURLError
		if errors.As(err, &refused) {
			return nil, &LNURLError{Reason: "redirected: " + refused.Reason, Err: err, callback: callback}
		}
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return nil, &LNURLError{Reason: "no such host " + dns.Name, Err: err, callback: callback}
		}
		return nil, &unreachable{reason: err.Error(), err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLNURLBody+1))
	switch {
	case err != nil:
		return nil, &unreachable{reason: "reading the answer: " + err.Error(), err: err}
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return nil, &unreachable{reason: fmt.Sprintf("%s answered %s", req.URL.Host, resp.Status), callback: callback}
	case len(body) > maxLNURLBody:
		return nil, &LNURLError{Reason: "answer too large", callback: callback}
	case resp.StatusCode != http.StatusOK:
		reason := fmt.Sprintf("%s answered %s", req.URL.Host, resp.Status)
		if r := lnurlReason(body); r != "" {
			reason += ": " + r
		}
		return nil, &LNURLError{Reason: reason, callback: callback}
	}
	return body, nil
}

// lnurlClient is client refusing a redirect to a URL that LUD-01 does not
// allow for the service itself, such as from https to http, where anybody on
// the way could change the invoice. The client's own CheckRedirect still
// applies, or net/http's limit of 10 redirects.
func lnurlClient(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if _, err := CheckLNURLServiceURL(req.URL.String()); err != nil {
			return err
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

// lnurlReason is the reason of a LUD-06 {"status":"ERROR"} answer, or "".
func lnurlReason(body []byte) string {
	var wire struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(body, &wire) != nil || !strings.EqualFold(wire.Status, "ERROR") {
		return ""
	}
	if wire.Reason == "" {
		return "ERROR"
	}
	return wire.Reason
}

// CheckPayRequest checks the payRequest is one a payer can use: tag
// "payRequest", a callback LUD-01 allows (CheckLNURLServiceURL), metadata
// that is a JSON array, and 0 < minSendable <= maxSendable.
func (p *PayResponse) CheckPayRequest() error {
	switch {
	case p.Tag != "payRequest":
		return &LNURLError{Reason: fmt.Sprintf("tag %q, not payRequest", p.Tag)}
	case !isJSONArray(p.Metadata):
		return &LNURLError{Reason: "metadata is not a JSON array"}
	case p.MinSendable <= 0 || p.MinSendable > p.MaxSendable:
		return &LNURLError{Reason: fmt.Sprintf("sendable range %d to %d msat", p.MinSendable, p.MaxSendable)}
	}
	_, err := CheckLNURLServiceURL(p.Callback)
	return err
}

func isJSONArray(s string) bool {
	var a []json.RawMessage
	return json.Unmarshal([]byte(s), &a) == nil
}

// CheckAmount refuses an amount outside minSendable to maxSendable with
// ErrAmountOutOfRange; a bound of 0 is no bound.
func (p *PayResponse) CheckAmount(amountMsat int64) error {
	if amountMsat <= 0 {
		return fmt.Errorf("%w: %d msat", ErrAmountOutOfRange, amountMsat)
	}
	if p.MinSendable > 0 && amountMsat < p.MinSendable {
		return fmt.Errorf("%w: %d msat below minimum %d", ErrAmountOutOfRange, amountMsat, p.MinSendable)
	}
	if p.MaxSendable > 0 && amountMsat > p.MaxSendable {
		return fmt.Errorf("%w: %d msat above maximum %d", ErrAmountOutOfRange, amountMsat, p.MaxSendable)
	}
	return nil
}

// MetadataHash is sha256 of the metadata string as served: the description
// hash LUD-06 requires of the callback's invoice.
func (p *PayResponse) MetadataHash() [32]byte { return sha256.Sum256([]byte(p.Metadata)) }

// CheckInvoice decodes the callback's invoice (nip57/bolt11, strictly) and
// checks LUD-06's rules: it asks exactly amountMsat and its description
// hash is MetadataHash. A failure is an *LNURLError that also matches
// ErrPayCallbackFailed. A NIP-57 zap invoice commits to the zap request
// instead; check it with Invoice.CheckDescription.
func (p *PayResponse) CheckInvoice(invoice string, amountMsat int64) (*bolt11.Invoice, error) {
	inv, err := bolt11.Decode(invoice)
	if err != nil {
		return nil, &LNURLError{Reason: "the callback's invoice: " + err.Error(), Err: err, callback: true}
	}
	if inv.AmountMsat != amountMsat {
		return nil, &LNURLError{Reason: fmt.Sprintf("the invoice asks %d msat, not %d", inv.AmountMsat, amountMsat), callback: true}
	}
	if err := inv.CheckDescription([]byte(p.Metadata)); err != nil || inv.DescriptionHash == nil {
		return nil, &LNURLError{Reason: "the invoice's description hash is not the metadata's", Err: bolt11.ErrDescription, callback: true}
	}
	return inv, nil
}
