// Package jsontext encodes JSON that is not meant for an HTML page.
package jsontext

import (
	"bytes"
	"encoding/json"
)

// Marshal is json.Marshal without its escaping for HTML: "&", "<" and ">"
// come out as they are instead of as \u0026, six times as long. Use it for
// WebSocket frames and storage, never for an HTTP response. A value whose
// own MarshalJSON escapes keeps what that wrote.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
