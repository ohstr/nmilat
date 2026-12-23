package relay

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// Markup in an event is stored, and sent over a WebSocket, as it is; the
// HTTP bridge escapes it, since a browser may open that response. The event
// verifies either way.
func TestMarkupIsEscapedOverHTTPOnly(t *testing.T) {
	const markup = `<script>alert(1 & 2)</script>`
	ev := nip01.NewEvent(1, markup, []string{"t", "<b>"})
	if err := ev.Sign(queryTestPrivKey); err != nil {
		t.Fatal(err)
	}
	store := newStoreWithEvents(t, []*nip01.Event{ev})
	check := func(raw []byte) {
		t.Helper()
		var got nip01.Event
		if err := json.Unmarshal(raw, &got); err != nil || got.ID != ev.ID || got.Content != markup || got.Verify() != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}

	stored, err := store.FindEvents(t.Context(), &nip01.SubscriptionFilter{IDs: []string{ev.ID}})
	if err != nil || len(stored) != 1 {
		t.Fatalf("%d events, %v", len(stored), err)
	}
	if !strings.Contains(string(stored[0].Bytes), markup) {
		t.Errorf("stored as %s", stored[0].Bytes)
	}
	check(stored[0].Bytes)

	resp := postQuery(t, newQueryTestServer(t, store), []byte(`[{"kinds":[1]}]`), true)
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s, %v", resp.StatusCode, body, err)
	}
	if strings.ContainsAny(string(body), "<>&") {
		t.Errorf("unescaped over HTTP: %s", body)
	}
	check([]byte(strings.TrimSuffix(strings.TrimPrefix(string(body), "["), "]")))
}
