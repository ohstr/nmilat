// Package eventjson keeps the JSON of the types that embed *nip01.Event.
package eventjson

import "errors"

// Flatten, embedded next to a *nip01.Event, stops Go from promoting the
// event's MarshalJSON to the embedding type: with two MarshalJSON at the
// same depth neither is promoted, so encoding/json writes the event's
// fields together with the type's own. Without it the type marshals as the
// bare event and its other fields are lost.
//
// A type that embeds it is not the event's wire form: marshal its Event for
// that (which also writes nil tags as []).
type Flatten struct{}

// MarshalJSON is never called through an embedding type.
func (Flatten) MarshalJSON() ([]byte, error) {
	return nil, errors.New("eventjson: Flatten embedded without a *nip01.Event")
}
