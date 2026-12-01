package strictjson

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
)

// MaxKind is the largest event kind: NIP-01 kinds are 0 to 65535.
const MaxKind = 65535

// ErrMalformed wraps every ReadEvent refusal.
var ErrMalformed = errors.New("strictjson: malformed event")

var eventKeys = map[string]bool{"id": true, "pubkey": true, "created_at": true, "kind": true, "tags": true, "content": true, "sig": true}

// ReadEvent reads one event from text by Parse's rules, with:
//   - only the keys id, pubkey, created_at, kind, tags, content and sig, so
//     no case variant ("Content") and no extension field;
//   - pubkey, created_at, kind, tags and content required; id and sig
//     optional, "" read as absent;
//   - created_at and kind unsigned integer literals (no sign, fraction,
//     exponent or leading zero), created_at within uint64, kind at most
//     MaxKind;
//   - tags an array of arrays of strings, content a string;
//   - pubkey and id 64, sig 128 characters of lowercase hex.
//
// It does not verify the id or signature.
func ReadEvent(text []byte) (*nip01.Event, error) {
	v, err := Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	o, ok := v.(*Object)
	if !ok {
		return nil, fmt.Errorf("%w: not an object", ErrMalformed)
	}
	bad := func(what string) (*nip01.Event, error) {
		return nil, fmt.Errorf("%w: %s", ErrMalformed, what)
	}
	for _, k := range o.Keys {
		if !eventKeys[k] {
			return bad(fmt.Sprintf("key %q", k))
		}
	}
	ev := &nip01.Event{}
	if ev.PubKey, ok = o.Vals["pubkey"].(string); !ok || !lowerHex(ev.PubKey, 64) {
		return bad("pubkey")
	}
	if ev.ID, ok = optional(o, "id"); !ok || ev.ID != "" && !lowerHex(ev.ID, 64) {
		return bad("id")
	}
	if ev.Sig, ok = optional(o, "sig"); !ok || ev.Sig != "" && !lowerHex(ev.Sig, 128) {
		return bad("sig")
	}
	if ev.Content, ok = o.Vals["content"].(string); !ok {
		return bad("content")
	}
	kind, ok := o.Vals["kind"].(json.Number)
	if !ok || !IsUint(string(kind)) || len(kind) > 5 {
		return bad("kind")
	}
	if ev.Kind, _ = strconv.Atoi(string(kind)); ev.Kind > MaxKind {
		return bad("kind above 65535")
	}
	at, ok := o.Vals["created_at"].(json.Number)
	if !ok || !IsUint(string(at)) {
		return bad("created_at")
	}
	if ev.CreatedAt, err = strconv.ParseUint(string(at), 10, 64); err != nil {
		return bad("created_at out of range")
	}
	tags, ok := o.Vals["tags"].([]any)
	if !ok {
		return bad("tags")
	}
	ev.Tags = make([][]string, len(tags))
	for i, t := range tags {
		elems, ok := t.([]any)
		if !ok {
			return bad(fmt.Sprintf("tag %d", i))
		}
		ev.Tags[i] = make([]string, len(elems))
		for j, e := range elems {
			if ev.Tags[i][j], ok = e.(string); !ok {
				return bad(fmt.Sprintf("tag %d element %d", i, j))
			}
		}
	}
	return ev, nil
}

func optional(o *Object, k string) (string, bool) {
	v, has := o.Vals[k]
	if !has {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
