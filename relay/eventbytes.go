package relay

import (
	"github.com/ohstr/nmilat/internal/jsontext"
	"github.com/ohstr/nmilat/nip01"
)

// eventBytes is ev's JSON as the relay stores it and sends it over a
// WebSocket: "&", "<" and ">" as they are, so an event takes no more room
// than when the relay accepted it. An HTTP response must escape it
// (json.HTMLEscape).
func eventBytes(ev *nip01.Event) ([]byte, error) {
	type fields nip01.Event // without Event's MarshalJSON, which escapes
	f := fields(*ev)
	if f.Tags == nil {
		f.Tags = [][]string{}
	}
	return jsontext.Marshal(f)
}
