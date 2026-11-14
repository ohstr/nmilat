package nip01

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFilterTagMatchesFirstValueOnly(t *testing.T) {
	ev := &Event{Kind: 1, Tags: [][]string{{"e", "id1", "wss://relay.example/", "reply"}}}

	cases := []struct {
		values []string
		want   bool
	}{
		{[]string{"id1"}, true},
		{[]string{"wss://relay.example/"}, false}, // a relay hint is not the tag's value
		{[]string{"reply"}, false},                 // nor is a marker
		{[]string{"x", "id1"}, true},
	}
	for _, c := range cases {
		f := &SubscriptionFilter{Tags: map[string][]string{"e": c.values}}
		if got := f.Match(ev); got != c.want {
			t.Errorf("#e %v: got %v, want %v", c.values, got, c.want)
		}
	}
}

func TestFilterTagWithNoValuesMatchesNothing(t *testing.T) {
	ev := &Event{Kind: 1, Tags: [][]string{{"a", "30023:pk:d"}}}
	for _, values := range [][]string{nil, {}} {
		f := &SubscriptionFilter{Tags: map[string][]string{"a": values}}
		if f.Match(ev) {
			t.Errorf("#a %#v must match nothing", values)
		}
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"#a":[]`) {
			t.Errorf("#a %#v must marshal as [], got %s", values, b)
		}
	}
	if !(&SubscriptionFilter{}).Match(ev) {
		t.Error("a filter without the key must not constrain the tag")
	}
}

func TestMatchIgnoringTimestamps(t *testing.T) {
	f := &SubscriptionFilter{Kinds: []int{1059}, Since: 100, Until: 200}
	old := &Event{Kind: 1059, CreatedAt: 50}
	if f.Match(old) {
		t.Fatal("Match must apply since")
	}
	if !f.MatchIgnoringTimestamps(old) {
		t.Fatal("MatchIgnoringTimestamps must ignore since")
	}
	if f.MatchIgnoringTimestamps(&Event{Kind: 1, CreatedAt: 150}) {
		t.Fatal("other constraints still apply")
	}
	if f.Since != 100 || f.Until != 200 {
		t.Fatal("the filter must not change")
	}
}
