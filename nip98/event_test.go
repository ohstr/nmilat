package nip98

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip46"
)

// The example in NIP-98, as its Authorization header carries it.
const specHeader = "Nostr eyJpZCI6ImZlOTY0ZTc1ODkwMzM2MGYyOGQ4NDI0ZDA5MmRhODQ5NGVkMjA3Y2JhODIzMTEwYmUzYTU3ZGZlNGI1Nzg3MzQiLCJwdWJrZXkiOiI2M2ZlNjMxOGRjNTg1ODNjZmUxNjgxMGY4NmRkMDllMThiZmQ3NmFhYmMyNGEwMDgxY2UyODU2ZjMzMDUwNGVkIiwiY29udGVudCI6IiIsImtpbmQiOjI3MjM1LCJjcmVhdGVkX2F0IjoxNjgyMzI3ODUyLCJ0YWdzIjpbWyJ1IiwiaHR0cHM6Ly9hcGkuc25vcnQuc29jaWFsL2FwaS92MS9uNXNwL2xpc3QiXSxbIm1ldGhvZCIsIkdFVCJdXSwic2lnIjoiNWVkOWQ4ZWM5NThiYzg1NGY5OTdiZGMyNGFjMzM3ZDAwNWFmMzcyMzI0NzQ3ZWZlNGEwMGUyNGY0YzMwNDM3ZmY0ZGQ4MzA4Njg0YmVkNDY3ZDlkNmJlM2U1YTUxN2JiNDNiMTczMmNjN2QzMzk0OWEzYWFmODY3MDVjMjIxODQifQ"

const (
	specPubkey = "63fe6318dc58583cfe16810f86dd09e18bfd76aabc24a0081ce2856f330504ed"
	specURL    = "https://api.snort.social/api/v1/n5sp/list"
	specAt     = 1682327852
)

func at(unix int64) func() time.Time { return func() time.Time { return time.Unix(unix, 0) } }

func TestSpecExample(t *testing.T) {
	// The spec's header has no base64 padding; pad it to the standard form.
	hdr := specHeader
	for (len(hdr)-len(AuthScheme))%4 != 0 {
		hdr += "="
	}
	ev, err := ParseAuthHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if ev.ID != "fe964e758903360f28d8424d092da8494ed207cba823110be3a57dfe4b578734" {
		t.Fatalf("decoded id %s", ev.ID)
	}
	// The example's id is not the hash of its own content (it hashes to
	// 2dd2dfec...), so no conforming verifier accepts it: it is refused as
	// invalid before any URL, method or time check.
	if _, err := VerifyEvent(ev, specURL, "GET", Options{AllowedPubkeys: []string{specPubkey}, Now: at(specAt)}); !errors.Is(err, ErrInvalidNIP98Event) {
		t.Fatalf("spec example: %v", err)
	}
	// Rebuilt with NewEvent from the same request and time, it has the
	// example's tags, kind, content and created_at.
	rebuilt := NewEvent(Request{URL: specURL, Method: "GET"}, time.Unix(specAt, 0))
	rebuilt.PubKey = specPubkey
	if len(rebuilt.Tags) != 2 || rebuilt.Tags[0][1] != ev.Tags[0][1] || rebuilt.Tags[1][1] != ev.Tags[1][1] ||
		rebuilt.CreatedAt != ev.CreatedAt || rebuilt.Kind != ev.Kind || rebuilt.Content != ev.Content {
		t.Fatalf("NewEvent %+v differs from the example %+v", rebuilt, ev)
	}
	if _, err := VerifyEvent(ev, specURL, "GET", Options{Now: at(specAt)}); !errors.Is(err, ErrNoAllowedPubkeys) {
		t.Fatalf("no allowed pubkeys: %v", err)
	}
}

func TestNewEventIsDeterministic(t *testing.T) {
	req := Request{URL: "https://example.com/rpc/Call", Method: "POST", Body: []byte(`{"a":1}`),
		Tags: [][]string{{"sharenote", "x"}}}
	now := time.Unix(1_760_000_000, 0)
	a, b := NewEvent(req, now), NewEvent(req, now)
	ha, _ := a.HashID()
	hb, _ := b.HashID()
	if string(ha) != string(hb) {
		t.Fatal("two NewEvent calls differ")
	}
	want := [][]string{{"u", req.URL}, {"method", "POST"}, {"payload", PayloadHash(req.Body)}, {"sharenote", "x"}}
	if len(a.Tags) != len(want) {
		t.Fatalf("tags %v", a.Tags)
	}
	for i := range want {
		if a.Tags[i][0] != want[i][0] || a.Tags[i][1] != want[i][1] {
			t.Fatalf("tag %d = %v, want %v", i, a.Tags[i], want[i])
		}
	}
	if a.CreatedAt != uint64(now.Unix()) || a.Kind != KindHTTPAuth || a.Content != "" {
		t.Fatalf("event %+v", a)
	}
	req.Tags[0][1] = "changed"
	if a.Tags[3][1] != "x" {
		t.Fatal("NewEvent must copy req.Tags")
	}
	if got := NewEvent(Request{URL: "u", Method: "GET"}, now); len(got.Tags) != 2 {
		t.Fatalf("nil body adds no payload tag: %v", got.Tags)
	}
}

func TestSignEventRoundTrip(t *testing.T) {
	key, err := nip46.NewLocalKey("0000000000000000000000000000000000000000000000000000000000000003")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0)
	req := Request{URL: "https://example.com/rpc/Call", Method: "POST", Body: []byte("body")}
	ev, err := SignEvent(context.Background(), key, req, now)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := SignEvent(context.Background(), key, req, now)
	if ev.ID != again.ID || ev.Sig != again.Sig {
		t.Fatal("SignEvent is not deterministic")
	}
	hdr, err := AuthHeader(ev)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseAuthHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{AllowedPubkeys: []string{key.PubKey()}, Body: req.Body, RequirePayload: true, Now: func() time.Time { return now }}
	if pk, err := VerifyEvent(back, req.URL, req.Method, opts); err != nil || pk != key.PubKey() {
		t.Fatalf("VerifyEvent = %s, %v", pk, err)
	}
	if _, err := VerifyEventAnyPubkey(back, req.URL, "GET", opts); !errors.Is(err, ErrMethodMismatch) {
		t.Fatalf("method: %v", err)
	}
	if _, err := VerifyEventAnyPubkey(back, req.URL+"?x=1", req.Method, opts); !errors.Is(err, ErrURLMismatch) {
		t.Fatalf("url: %v", err)
	}
	late := opts
	late.Now = func() time.Time { return now.Add(61 * time.Second) }
	if _, err := VerifyEventAnyPubkey(back, req.URL, req.Method, late); !errors.Is(err, ErrEventExpired) {
		t.Fatalf("window: %v", err)
	}
	if _, err := VerifyEvent(back, req.URL, req.Method, Options{AllowedPubkeys: []string{specPubkey}, Now: opts.Now}); !errors.Is(err, ErrWrongPubkey) {
		t.Fatalf("pubkey: %v", err)
	}
	opts.Body = []byte("other")
	if _, err := VerifyEvent(back, req.URL, req.Method, opts); !errors.Is(err, ErrPayloadMismatch) {
		t.Fatalf("payload: %v", err)
	}
	seen := NewSeenIDs(16)
	opts.Body, opts.Seen = req.Body, seen
	if _, err := VerifyEvent(back, req.URL, req.Method, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEvent(back, req.URL, req.Method, opts); !errors.Is(err, ErrReplayed) {
		t.Fatalf("replay: %v", err)
	}
}

// tamperingSigner signs a different event than the one it was handed.
type tamperingSigner struct{ *nip46.LocalKey }

func (s tamperingSigner) Sign(ctx context.Context, ev *nip01.Event) error {
	ev.Tags = append(ev.Tags, []string{"extra", "1"})
	return s.LocalKey.Sign(ctx, ev)
}

func TestSignEventRefusesATamperingSigner(t *testing.T) {
	key, _ := nip46.NewLocalKey("0000000000000000000000000000000000000000000000000000000000000003")
	_, err := SignEvent(context.Background(), tamperingSigner{key}, Request{URL: "https://x", Method: "GET"}, time.Now())
	if !errors.Is(err, ErrSigner) {
		t.Fatalf("got %v", err)
	}
	if _, err := SignEvent(context.Background(), nil, Request{}, time.Now()); !errors.Is(err, ErrNoSigner) {
		t.Fatalf("nil signer: %v", err)
	}
}

func TestParseAuthHeaderRefusesOtherSchemes(t *testing.T) {
	for _, v := range []string{"", "Nostr ", "Bearer abc", "nostr abc"} {
		if _, err := ParseAuthHeader(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}
