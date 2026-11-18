package strictjson

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	v, err := Parse([]byte(` {"a":[1,"x",true,null,{"b":-2.5e3}]} `))
	if err != nil {
		t.Fatal(err)
	}
	o := v.(*Object)
	a := o.Vals["a"].([]any)
	if len(o.Keys) != 1 || a[0] != json.Number("1") || a[1] != "x" || a[2] != true || a[3] != nil || a[4].(*Object).Vals["b"] != json.Number("-2.5e3") {
		t.Fatal(o)
	}
	// Duplicate keys at any depth, nesting past MaxDepth, trailing data, a
	// second value, invalid JSON, a BOM.
	for _, s := range []string{`{"a":1,"a":2}`, `{"x":{"a":1,"a":1}}`, `[{"k":1,"k":1}]`,
		strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1), `{} {}`, `{}x`, `{"a":01}`, `{"a":+1}`,
		`{'a':1}`, ``, `{"a":1,}`, `[1,]`, "\ufeff{}", "{\"a\":\"x\ny\"}", `{"a":"\x"}`, strings.Repeat("[", 1_000_000)} {
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrSyntax) {
			t.Fatalf("%.80q: %v", s, err)
		}
	}
	// Keys compare byte for byte: "a" and "A" are two keys.
	if _, err := Parse([]byte(`{"a":1,"A":2}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth))); err != nil {
		t.Fatal("MaxDepth itself", err)
	}
	// An unpaired surrogate escape reads as U+FFFD, a pair as its character.
	if v, err := Parse([]byte(`["\ud800","\udc00\ud800x","😀"]`)); err != nil ||
		v.([]any)[0] != "�" || v.([]any)[1] != "��x" || v.([]any)[2] != "\U0001F600" {
		t.Fatal(v, err)
	}
}

func TestInvalidUTF8(t *testing.T) {
	for _, bad := range []string{"\x80", "\xe2\x82", "\xed\xa0\x80", "\xc0\xaf", "\xf4\x90\x80\x80", "\xff"} {
		for _, s := range []string{`{"d":"x` + bad + `"}`, `{"` + bad + `":1}`, `[1]` + bad} {
			if _, err := Parse([]byte(s)); !errors.Is(err, ErrSyntax) {
				t.Fatalf("% x: %v", s, err)
			}
		}
	}
	if v, err := Parse([]byte(`["é中😀"]`)); err != nil || v.([]any)[0] != "é中😀" {
		t.Fatal(v, err)
	}
}

func TestValueBudget(t *testing.T) {
	arr := func(n int) []byte { return []byte("[" + strings.TrimSuffix(strings.Repeat("0,", n-1), ",") + "]") }
	if _, err := Parse(arr(MaxValues)); err != nil {
		t.Fatal("MaxValues values", err)
	}
	if _, err := Parse(arr(MaxValues + 1)); !errors.Is(err, ErrSyntax) {
		t.Fatal("MaxValues + 1 values", err)
	}
}

func TestIntegerLiterals(t *testing.T) {
	for s, want := range map[string][2]bool{"0": {true, true}, "7": {true, true}, "10": {true, true}, "-7": {false, true},
		"-0": {false, false}, "01": {false, false}, "+1": {false, false}, "1.0": {false, false}, "1e3": {false, false},
		"": {false, false}, "-": {false, false}, "-01": {false, false}} {
		if IsUint(s) != want[0] || IsInt(s) != want[1] {
			t.Fatal(s)
		}
	}
}

func TestReadEvent(t *testing.T) {
	const (
		pk  = `"pubkey":"` + "0000000000000000000000000000000000000000000000000000000000000001" + `"`
		id  = `"id":"` + "00000000000000000000000000000000000000000000000000000000000000ab" + `"`
		sig = `"sig":"` + "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" + `"`
	)
	ok := `{` + id + `,` + pk + `,"created_at":1700000000,"kind":27235,"tags":[["u","x"],[]],"content":"",` + sig + `}`
	ev, err := ReadEvent([]byte(ok))
	if err != nil || ev.Kind != 27235 || ev.CreatedAt != 1700000000 || len(ev.Tags) != 2 || len(ev.Tags[1]) != 0 {
		t.Fatal(ev, err)
	}
	if ev, err := ReadEvent([]byte(`{` + pk + `,"created_at":0,"kind":0,"tags":[],"content":"x","id":"","sig":""}`)); err != nil || ev.ID != "" {
		t.Fatal("unsigned, empty id and sig:", err)
	}
	body := pk + `,"created_at":1,"kind":1,"tags":[]`
	for name, s := range map[string]string{
		"duplicate content":    `{` + body + `,"content":"a","content":"b"}`,
		"Content and content":  `{` + body + `,"Content":"evil","content":"a"}`,
		"Content alone":        `{` + body + `,"Content":"a"}`,
		"extension key":        `{` + body + `,"content":"a","relay":"x"}`,
		"invalid UTF-8":        "{" + body + ",\"content\":\"\xff\"}",
		"kind 65536":           `{` + pk + `,"created_at":1,"kind":65536,"tags":[],"content":""}`,
		"kind 1e3":             `{` + pk + `,"created_at":1,"kind":1e3,"tags":[],"content":""}`,
		"kind -1":              `{` + pk + `,"created_at":1,"kind":-1,"tags":[],"content":""}`,
		"kind 1.0":             `{` + pk + `,"created_at":1,"kind":1.0,"tags":[],"content":""}`,
		"created_at past 2^64": `{` + pk + `,"created_at":18446744073709551616,"kind":1,"tags":[],"content":""}`,
		"created_at leading 0": `{` + pk + `,"created_at":01,"kind":1,"tags":[],"content":""}`,
		"no content":           `{` + body + `}`,
		"tags null":            `{` + pk + `,"created_at":1,"kind":1,"tags":null,"content":""}`,
		"tag of a number":      `{` + pk + `,"created_at":1,"kind":1,"tags":[["a",1]],"content":""}`,
		"pubkey upper":         `{"pubkey":"` + strings.Repeat("A", 64) + `","created_at":1,"kind":1,"tags":[],"content":""}`,
		"short id":             `{` + body + `,"content":"","id":"ab"}`,
		"not an object":        `[1]`,
		"trailing":             `{` + body + `,"content":""}{}`,
	} {
		if _, err := ReadEvent([]byte(s)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
