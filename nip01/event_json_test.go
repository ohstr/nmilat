package nip01

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEventMarshalJSONNilTagsAsEmptyArray(t *testing.T) {
	ev := Event{Kind: 1, Content: "hi"}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"tags":[]`) {
		t.Fatalf("nil tags must marshal as [], got %s", b)
	}
	b, err = json.Marshal(&ev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"tags":[]`) {
		t.Fatalf("pointer: nil tags must marshal as [], got %s", b)
	}
	if ev.Tags != nil {
		t.Fatal("MarshalJSON must not mutate the event")
	}
}

func TestEventMarshalJSONRoundTrip(t *testing.T) {
	in := Event{ID: strings.Repeat("a", 64), PubKey: strings.Repeat("b", 64), CreatedAt: 7, Kind: 1,
		Tags: [][]string{{"e", "x"}}, Content: "c", Sig: strings.Repeat("c", 128)}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"id":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","pubkey":"` +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + `","created_at":7,"kind":1,"tags":[["e","x"]],"content":"c","sig":"` +
		"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" + `"}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	var out Event
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.ID != in.ID || out.Tags[0][1] != "x" || out.Sig != in.Sig {
		t.Fatalf("round trip: %+v", out)
	}
}
