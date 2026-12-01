package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// rawOf is ev's JSON with extra spliced in after the opening brace.
func rawOf(t *testing.T, ev *nip01.Event, extra string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage("{" + extra + string(b[1:]))
}

// TestSharedPoolRawEvent: each delivered event carries the bytes the relay
// sent, and AcceptRaw sees them, so a strict reader refuses an event that
// encoding/json reads leniently into a valid one (a case-variant key).
func TestSharedPoolRawEvent(t *testing.T) {
	good := note(t, 1_700_000_000, "signed")
	plain := rawOf(t, good, "")
	// encoding/json folds "Content" onto content and keeps the last: the
	// event decodes as good, and verifies.
	variant := rawOf(t, note(t, 1_700_000_001, "signed too"), `"Content":"evil",`)
	r := newScriptRelay(t, &scriptRelay{rawEvents: []json.RawMessage{plain, variant}}, false)
	filter := nip01.SubscriptionFilter{Kinds: []int{1}}

	p := fastPool(SharedPoolConfig{})
	got, err := p.Fetch(context.Background(), []string{r.url.String()}, filter)
	p.Close()
	if err != nil || len(got) != 2 {
		t.Fatalf("default Accept: %d events, %v", len(got), err)
	}
	if !bytes.Equal(got[0].Raw, plain) || !bytes.Equal(got[1].Raw, variant) {
		t.Fatalf("raw not as sent:\n%s\n%s", got[0].Raw, got[1].Raw)
	}

	var mu sync.Mutex
	var seen []string
	p = fastPool(SharedPoolConfig{AcceptRaw: func(raw json.RawMessage, ev *nip01.Event) error {
		mu.Lock()
		seen = append(seen, string(raw))
		mu.Unlock()
		if strings.Contains(string(raw), `"Content"`) {
			return errors.New("case-variant key")
		}
		return ev.Verify(nip01.WithoutPowCheck())
	}})
	defer p.Close()
	got, err = p.Fetch(context.Background(), []string{r.url.String()}, filter)
	if err != nil || len(got) != 1 || got[0].Event.ID != good.ID || !bytes.Equal(got[0].Raw, plain) {
		t.Fatalf("AcceptRaw: %v %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[1] != string(variant) {
		t.Fatalf("AcceptRaw saw %q", seen)
	}
	if h := healthOf(t, p, r.url.String()); h.Invalid != 1 {
		t.Errorf("health %+v", h)
	}
}
