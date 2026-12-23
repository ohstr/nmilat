package utils

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ohstr/nmilat/nip57/bolt11"
)

func TestLNURLPayURL(t *testing.T) {
	onion, _ := EncodeLNURL("http://abcdef.onion/lnurlp/x")
	plainHTTP, _ := EncodeLNURL("http://example.com/lnurlp/x")
	for in, want := range map[string]string{
		"alice@example.com":                   "https://example.com/.well-known/lnurlp/alice",
		"lightning:Alice@Example.com ":        "https://example.com/.well-known/lnurlp/alice",
		"bob@abcdef.onion":                    "http://abcdef.onion/.well-known/lnurlp/bob",
		"LIGHTNING:" + strings.ToUpper(onion): "http://abcdef.onion/lnurlp/x",
	} {
		u, err := LNURLPayURL(in)
		if err != nil || u.String() != want {
			t.Errorf("LNURLPayURL(%q) = %v, %v; want %s", in, u, err, want)
		}
	}
	var le *LNURLError
	for _, in := range []string{"", "alice", "lnurl1qqqq", plainHTTP, "a@b/c"} {
		if _, err := LNURLPayURL(in); !errors.As(err, &le) {
			t.Errorf("LNURLPayURL(%q): %v", in, err)
		}
	}
	if !IsOnionHost("x.onion:80") || !IsOnionHost("X.ONION.") || IsOnionHost("onion.example") {
		t.Fatal("IsOnionHost")
	}
	if _, err := DecodeLNURL(mustLNURL(t, "http://x.onion:8080/p")); err != nil {
		t.Fatalf("an .onion URL with a port: %v", err)
	}
}

func mustLNURL(t *testing.T, raw string) string {
	t.Helper()
	s, err := EncodeLNURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// lnurlServer serves a payRequest at /.well-known/lnurlp/alice and its
// callback at /cb, over TLS.
func lnurlServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request) bool) (*httptest.Server, string) {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler != nil && handler(w, r) {
			return
		}
		_, _ = fmt.Fprintf(w, `{"tag":"payRequest","callback":%q,"minSendable":1000,"maxSendable":100000,"metadata":"[[\"text/plain\",\"hi\"]]"}`, srv.URL+"/cb")
	}))
	t.Cleanup(srv.Close)
	return srv, "alice@" + strings.TrimPrefix(srv.URL, "https://")
}

func TestFetchPayResponseSortsFailures(t *testing.T) {
	ctx := context.Background()
	srv, addr := lnurlServer(t, nil)
	pr, err := FetchPayResponse(ctx, srv.Client(), addr)
	if err != nil || pr.CheckPayRequest() != nil || pr.MinSendable != 1000 {
		t.Fatalf("FetchPayResponse = %+v, %v", pr, err)
	}

	for name, c := range map[string]struct {
		status      int
		body        string
		unreachable bool
	}{
		"503":   {503, "busy", true},
		"429":   {429, "", true},
		"404":   {404, `{"status":"ERROR","reason":"no such user"}`, false},
		"ERROR": {200, `{"status":"ERROR","reason":"closed"}`, false},
		"HTML":  {200, "<html>", false},
		"huge":  {200, strings.Repeat(" ", maxLNURLBody+1), false},
	} {
		srv, addr := lnurlServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
			return true
		})
		_, err := FetchPayResponse(ctx, srv.Client(), addr)
		var le *LNURLError
		if got := errors.Is(err, ErrLNURLUnreachable); got != c.unreachable || got == errors.As(err, &le) {
			t.Errorf("%s: %v", name, err)
		}
		if errors.Is(err, ErrPayCallbackFailed) {
			t.Errorf("%s: a payRequest failure matches ErrPayCallbackFailed", name)
		}
		if name == "404" && !strings.Contains(err.Error(), "no such user") {
			t.Errorf("404: %v", err)
		}
	}

	// A closed server is unreachable; a domain that does not exist is not.
	srv.Close()
	if _, err := FetchPayResponse(ctx, srv.Client(), addr); !errors.Is(err, ErrLNURLUnreachable) {
		t.Errorf("closed server: %v", err)
	}
	noHost := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "nowhere.example", IsNotFound: true}
	})}
	var le *LNURLError
	if _, err := FetchPayResponse(ctx, noHost, "a@nowhere.example"); !errors.As(err, &le) || errors.Is(err, ErrLNURLUnreachable) {
		t.Errorf("no such host: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRequestPayInvoiceSortsFailures(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		status      int
		body        string
		unreachable bool
	}{
		"500":      {500, "", true},
		"ERROR":    {200, `{"status":"ERROR","reason":"amount too low"}`, false},
		"no pr":    {200, `{}`, false},
		"400":      {400, `{"status":"ERROR","reason":"bad amount"}`, false},
		"not JSON": {200, `nope`, false},
	} {
		srv, addr := lnurlServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/cb" {
				return false
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
			return true
		})
		pr, err := FetchPayResponse(ctx, srv.Client(), addr)
		if err != nil {
			t.Fatal(err)
		}
		_, err = RequestPayInvoice(ctx, srv.Client(), pr, PayInvoiceParams{AmountMsat: 5000})
		var le *LNURLError
		if !errors.Is(err, ErrPayCallbackFailed) || errors.Is(err, ErrLNURLUnreachable) != c.unreachable || errors.As(err, &le) == c.unreachable {
			t.Errorf("%s: %v", name, err)
		}
	}
	srv, addr := lnurlServer(t, nil)
	pr, _ := FetchPayResponse(ctx, srv.Client(), addr)
	srv.Close()
	if _, err := RequestPayInvoice(ctx, srv.Client(), pr, PayInvoiceParams{AmountMsat: 5000}); !errors.Is(err, ErrLNURLUnreachable) || errors.Is(err, ErrPayCallbackFailed) {
		t.Errorf("closed callback: %v", err)
	}
}

func TestPayResponseChecks(t *testing.T) {
	pr := &PayResponse{Tag: "payRequest", Callback: "https://example.com/cb", MinSendable: 1000, MaxSendable: 5000, Metadata: `[["text/plain","hi"]]`}
	if err := pr.CheckPayRequest(); err != nil {
		t.Fatal(err)
	}
	for _, msat := range []int64{0, 999, 5001} {
		if !errors.Is(pr.CheckAmount(msat), ErrAmountOutOfRange) {
			t.Errorf("CheckAmount(%d)", msat)
		}
	}
	if pr.CheckAmount(1000) != nil || pr.CheckAmount(5000) != nil {
		t.Error("CheckAmount refuses the bounds")
	}
	for name, mutate := range map[string]func(*PayResponse){
		"tag":      func(p *PayResponse) { p.Tag = "withdrawRequest" },
		"metadata": func(p *PayResponse) { p.Metadata = "hi" },
		"range":    func(p *PayResponse) { p.MinSendable = 6000 },
		"callback": func(p *PayResponse) { p.Callback = "http://example.com/cb" },
	} {
		bad := *pr
		mutate(&bad)
		var le *LNURLError
		if err := bad.CheckPayRequest(); !errors.As(err, &le) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (&PayResponse{Tag: "payRequest", Callback: "http://x.onion/cb", MinSendable: 1, MaxSendable: 1, Metadata: "[]"}).CheckPayRequest() != nil {
		t.Error("an .onion callback over http is LUD-01's")
	}

	key, _ := secp256k1.GeneratePrivateKey()
	invoice := func(msat int64, desc string) string {
		h := sha256.Sum256([]byte(desc))
		s, err := bolt11.Encode(&bolt11.Invoice{Prefix: "lnbc", AmountMsat: msat, Timestamp: time.Now(), PaymentHash: [32]byte{1},
			PaymentSecret: [32]byte{2}, DescriptionHash: &h}, key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if inv, err := pr.CheckInvoice(invoice(2000, pr.Metadata), 2000); err != nil || inv.AmountMsat != 2000 || inv.DescriptionHash == nil || *inv.DescriptionHash != pr.MetadataHash() {
		t.Fatalf("CheckInvoice = %+v, %v", inv, err)
	}
	for name, s := range map[string]string{
		"amount": invoice(2001, pr.Metadata), "hash": invoice(2000, "other"), "not an invoice": "lnbc1qqqq",
	} {
		var le *LNURLError
		if _, err := pr.CheckInvoice(s, 2000); !errors.As(err, &le) || !errors.Is(err, ErrPayCallbackFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A redirect may not leave HTTPS, where anybody on the way could swap the
// invoice; the client's own redirect rule still applies.
func TestLNURLRefusesARedirectToHTTP(t *testing.T) {
	target := "http://plain.example/x"
	var asked []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		asked = append(asked, req.URL.String())
		if len(asked) > 1 {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {target}}, Body: http.NoBody, Request: req}, nil
	})}
	var le *LNURLError
	_, err := FetchPayResponse(context.Background(), client, "alice@example.com")
	if !errors.As(err, &le) || errors.Is(err, ErrLNURLUnreachable) || len(asked) != 1 {
		t.Fatalf("%v after %q", err, asked)
	}

	asked, target = nil, "https://other.example/x"
	_, _ = FetchPayResponse(context.Background(), client, "alice@example.com")
	if len(asked) != 2 {
		t.Fatalf("an https redirect was not followed: %q", asked)
	}

	asked = nil
	own := errors.New("no redirects here")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return own }
	if _, err := FetchPayResponse(context.Background(), client, "alice@example.com"); !errors.Is(err, own) || len(asked) != 1 {
		t.Fatalf("the client's rule: %v after %q", err, asked)
	}
}
