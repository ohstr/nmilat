package wire

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/internal/jsontext"
	"github.com/ohstr/nmilat/nip01"
)

// A frame carries an event's markup as it is, through a writer that does
// not escape either, and nil tags as [].
func TestFramesDoNotEscapeMarkup(t *testing.T) {
	ev := &nip01.Event{Kind: 1, Content: "<a & b>"}
	for name, m := range map[string]json.Marshaler{
		"EVENT to a relay":   NewEventPacket(ev),
		"AUTH":               &AuthPacket{Event: ev},
		"EVENT to a client":  &EventSubscriptionResponse{SubscriptionID: "s", Event: ev},
		"stored event bytes": &EventSubscriptionResponse{SubscriptionID: "s", EventBytes: []byte(`{"tags":[],"content":"<a & b>"}`)},
	} {
		b, err := jsontext.Marshal(m)
		if err != nil || !strings.Contains(string(b), `"content":"<a & b>"`) || !strings.Contains(string(b), `"tags":[]`) {
			t.Errorf("%s: %s, %v", name, b, err)
		}
	}
	if ev.Tags != nil {
		t.Error("marshalling changed the event")
	}
	b, err := NewEventPacket(nil).MarshalJSON()
	if err != nil || string(b) != `["EVENT",null]` {
		t.Errorf("no event: %s, %v", b, err)
	}
}
