package nip98

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// eventJSON is the JSON a signed header carries.
func eventJSON(t *testing.T, header string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, AuthScheme))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func headerOf(json string) string {
	return AuthScheme + base64.StdEncoding.EncodeToString([]byte(json))
}

// nonzeroPadBits re-encodes json with "==" padding and the unused low bits
// of the last data character set, which StdEncoding decodes as if zero.
func nonzeroPadBits(json string) string {
	for len(json)%3 != 1 {
		json += " "
	}
	enc := base64.StdEncoding.EncodeToString([]byte(json))
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := len(enc) - 3
	enc = enc[:i] + string(alphabet[strings.IndexByte(alphabet, enc[i])|1]) + enc[i+1:]
	return AuthScheme + enc
}

// TestVerifyStrict_ReadsOneSpelling: a header encoding/json and
// StdEncoding read leniently into a valid login is refused under Strict.
func TestVerifyStrict_ReadsOneSpelling(t *testing.T) {
	good := signed(t, testPrivKey, nil, false)
	js := eventJSON(t, good)
	payload := func(ev *nip01.Event) string {
		for _, tag := range ev.Tags {
			if tag[0] == "payload" {
				return tag[1]
			}
		}
		return ""
	}
	ev, err := ParseAuthHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	sum := payload(ev)

	cases := []struct {
		name    string
		header  string
		lenient bool // Verify without Strict accepts it
		want    error
		tags    bool // refused for its tags: ParseAuthHeaderStrict reads it
	}{
		{name: "canonical", header: good, lenient: true},
		{name: "JSON whitespace", header: headerOf(" " + strings.Replace(js, `,"kind"`, ` , "kind"`, 1) + "\n"), lenient: true},
		{name: "duplicate key", header: headerOf(strings.Replace(js, `"content":""`, `"content":"","content":""`, 1)), lenient: true, want: ErrInvalidNIP98Event},
		{name: "Content and content", header: headerOf(`{"Content":"evil",` + js[1:]), lenient: true, want: ErrInvalidNIP98Event},
		{name: "extension key", header: headerOf(`{"relay":"x",` + js[1:]), lenient: true, want: ErrInvalidNIP98Event},
		{name: "invalid UTF-8", header: headerOf(strings.Replace(js, `"content":""`, "\"content\":\"\xff\"", 1)), want: ErrInvalidNIP98Event},
		{name: "kind as 27235.0", header: headerOf(strings.Replace(js, `"kind":27235`, `"kind":27235.0`, 1)), want: ErrInvalidNIP98Event},
		{name: "CRLF in the base64", header: good[:40] + "\r\n" + good[40:], lenient: true, want: ErrMissingAuthHeader},
		{name: "LF in the base64", header: good[:40] + "\n" + good[40:], lenient: true, want: ErrMissingAuthHeader},
		{name: "unpadded", header: AuthScheme + base64.RawStdEncoding.EncodeToString([]byte(js+" ")), want: ErrMissingAuthHeader},
		{name: "URL-safe alphabet", header: urlSafe(t), want: ErrMissingAuthHeader},
		{name: "nonzero pad bits", header: nonzeroPadBits(js), lenient: true, want: ErrMissingAuthHeader},
		{name: "two u tags", header: signed(t, testPrivKey, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, []string{"u", publicURL}) }, true), lenient: true, want: ErrInvalidNIP98Event, tags: true},
		{name: "two method tags", header: signed(t, testPrivKey, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, []string{"method", "POST"}) }, true), lenient: true, want: ErrInvalidNIP98Event, tags: true},
		{name: "two payload tags", header: signed(t, testPrivKey, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, []string{"payload", sum}) }, true), lenient: true, want: ErrInvalidNIP98Event, tags: true},
		{name: "payload upper case", header: signed(t, testPrivKey, setTag("payload", strings.ToUpper(sum)), true), lenient: true, want: ErrInvalidNIP98Event, tags: true},
		{name: "a u tag without a value", header: signed(t, testPrivKey, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, []string{"u"}) }, true), lenient: true, want: ErrInvalidNIP98Event, tags: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := backendRequest("POST", c.header)
			if _, err := Verify(r, withPubkey(t, strictOpts(nil))); (err == nil) != c.lenient {
				t.Fatalf("lenient: %v", err)
			}
			opts := withPubkey(t, strictOpts(NewSeenIDs(0)))
			opts.Strict = true
			_, err := Verify(r, opts)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("strict: %v, want %v", err, c.want)
			}
			_, err = ParseAuthHeaderStrict(c.header)
			if (c.want == nil || c.tags) != (err == nil) {
				t.Fatalf("ParseAuthHeaderStrict: %v", err)
			}
		})
	}
}

// urlSafe is a signed header in the URL-safe alphabet, its content chosen so
// that the two alphabets differ.
func urlSafe(t *testing.T) string {
	for n := 1; n < 8; n++ {
		h := signed(t, testPrivKey, func(ev *nip01.Event) { ev.Content = strings.Repeat("~", n) }, true)
		if strings.ContainsAny(h[len(AuthScheme):], "+/") {
			return AuthScheme + base64.URLEncoding.EncodeToString([]byte(eventJSON(t, h)))
		}
	}
	t.Fatal("no header with + or /")
	return ""
}

func withPubkey(t *testing.T, o Options) Options {
	o.AllowedPubkeys = []string{mustPubkey(t, testPrivKey)}
	return o
}

func TestDecodeEventStrict(t *testing.T) {
	js := eventJSON(t, signed(t, testPrivKey, nil, false))
	enc := base64.StdEncoding.EncodeToString([]byte(js))
	if ev, err := DecodeEventStrict(enc); err != nil || ev.Kind != KindHTTPAuth {
		t.Fatal(ev, err)
	}
	for name, s := range map[string]string{
		"kind 65536":   base64.StdEncoding.EncodeToString([]byte(strings.Replace(js, `"kind":27235`, `"kind":65536`, 1))),
		"kind 1e4":     base64.StdEncoding.EncodeToString([]byte(strings.Replace(js, `"kind":27235`, `"kind":1e4`, 1))),
		"ID":           base64.StdEncoding.EncodeToString([]byte(`{"ID":"x",` + js[1:])),
		"space":        " " + enc,
		"too long":     enc + strings.Repeat("A", MaxHeader),
		"not base64":   "%%%",
		"empty":        "",
		"tab in it":    enc[:8] + "\t" + enc[8:],
		"two values":   base64.StdEncoding.EncodeToString([]byte(js + js)),
		"not an event": base64.StdEncoding.EncodeToString([]byte(`[]`)),
	} {
		if _, err := DecodeEventStrict(s); !errors.Is(err, ErrInvalidNIP98Event) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseAuthHeaderStrict("Bearer " + enc); !errors.Is(err, ErrMissingAuthHeader) {
		t.Fatal(err)
	}
}

// TestVerifyEventStrict_Tags: VerifyEvent applies the tag rules to an
// event decoded elsewhere.
func TestVerifyEventStrict_Tags(t *testing.T) {
	ev, err := ParseAuthHeader(signed(t, testPrivKey, func(ev *nip01.Event) { ev.Tags = append(ev.Tags, []string{"u", publicURL}) }, true))
	if err != nil {
		t.Fatal(err)
	}
	opts := withPubkey(t, strictOpts(nil))
	if _, err := VerifyEvent(ev, publicURL, "POST", opts); err != nil {
		t.Fatal("lenient:", err)
	}
	opts.Strict = true
	if _, err := VerifyEvent(ev, publicURL, "POST", opts); !errors.Is(err, ErrInvalidNIP98Event) {
		t.Fatal("strict:", err)
	}
}
