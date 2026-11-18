// Package strictjson reads JSON text one way, so that one text is never two
// values to two readers: valid UTF-8 (RFC 3629) or nothing; exactly one
// value and nothing after it; object keys compared byte for byte
// (case-sensitive), each at most once per object; objects and arrays nested
// at most MaxDepth deep; at most MaxValues values in all; numbers kept as
// their literal text. A string's unpaired surrogate escape is read as
// U+FFFD. encoding/json, by contrast, folds key case, keeps the last of two
// keys and replaces invalid UTF-8.
//
// ReadEvent reads a Nostr event under these rules with only the seven
// NIP-01 keys.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of objects and arrays a text may have,
// the outermost value at depth 1.
const MaxDepth = 64

// MaxValues is the most JSON values (objects, arrays, strings, numbers,
// true, false, null; the outermost value included, object keys not) a text
// may hold.
const MaxValues = 65536

// ErrSyntax wraps every refusal: text that is not valid UTF-8, not exactly
// one JSON value, a duplicate key, nesting deeper than MaxDepth or more
// than MaxValues values.
var ErrSyntax = errors.New("strictjson: not strict JSON")

// Object is a JSON object: its keys in the order written, each once, and
// their values.
type Object struct {
	Keys []string
	Vals map[string]any
}

// Parse reads raw as exactly one JSON value. Values are *Object, []any, string, json.Number (the literal), bool and
// nil.
func Parse(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: not valid UTF-8", ErrSyntax)
	}
	p := scanner{s: raw}
	p.space()
	v, err := p.value(1)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.i != len(p.s) {
		return nil, fmt.Errorf("%w: data after the value", ErrSyntax)
	}
	return v, nil
}

// scanner reads one JSON text; values counts the values read so far.
type scanner struct {
	s      []byte
	i      int
	values int
}

func (p *scanner) fail(what string) error {
	return fmt.Errorf("%w: %s at byte %d", ErrSyntax, what, p.i)
}

// space skips the four RFC 8259 whitespace bytes.
func (p *scanner) space() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *scanner) value(depth int) (any, error) {
	if p.values++; p.values > MaxValues {
		return nil, fmt.Errorf("%w: more than %d values", ErrSyntax, MaxValues)
	}
	if p.i >= len(p.s) {
		return nil, p.fail("unexpected end")
	}
	switch c := p.s[p.i]; {
	case c == '{' || c == '[':
		if depth > MaxDepth {
			return nil, fmt.Errorf("%w: nested deeper than %d", ErrSyntax, MaxDepth)
		}
		if c == '{' {
			return p.object(depth)
		}
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	case c == 't':
		return true, p.literal("true")
	case c == 'f':
		return false, p.literal("false")
	case c == 'n':
		return nil, p.literal("null")
	}
	return nil, p.fail("unexpected character")
}

func (p *scanner) literal(lit string) error {
	if !bytes.HasPrefix(p.s[p.i:], []byte(lit)) {
		return p.fail("invalid literal")
	}
	p.i += len(lit)
	return nil
}

func (p *scanner) object(depth int) (any, error) {
	p.i++ // {
	o := &Object{Vals: map[string]any{}}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return o, nil
	}
	for {
		p.space()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, p.fail("expected a key")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := o.Vals[k]; dup {
			return nil, fmt.Errorf("%w: duplicate key %q", ErrSyntax, k)
		}
		p.space()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, p.fail("expected ':'")
		}
		p.i++
		p.space()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		o.Keys = append(o.Keys, k)
		o.Vals[k] = v
		p.space()
		if p.i >= len(p.s) {
			return nil, p.fail("unexpected end")
		}
		switch p.s[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return o, nil
		default:
			return nil, p.fail("expected ',' or '}'")
		}
	}
}

func (p *scanner) array(depth int) (any, error) {
	p.i++ // [
	a := []any{}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return a, nil
	}
	for {
		p.space()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.space()
		if p.i >= len(p.s) {
			return nil, p.fail("unexpected end")
		}
		switch p.s[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return a, nil
		default:
			return nil, p.fail("expected ',' or ']'")
		}
	}
}

// number reads an RFC 8259 number and keeps its literal: -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?.
func (p *scanner) number() (any, error) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	switch {
	case p.i < len(p.s) && p.s[p.i] == '0':
		p.i++
	case p.i < len(p.s) && p.s[p.i] >= '1' && p.s[p.i] <= '9':
		p.digits()
	default:
		return nil, p.fail("invalid number")
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if p.digits() == 0 {
			return nil, p.fail("invalid number")
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if p.digits() == 0 {
			return nil, p.fail("invalid number")
		}
	}
	return json.Number(p.s[start:p.i]), nil
}

func (p *scanner) digits() int {
	start := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	return p.i - start
}

// str reads a string (the text is valid UTF-8): no raw byte below 0x20; the escapes \" \\ \/ \b \f \n \r \t \uXXXX;
// a \u surrogate pair is the character it encodes, any other surrogate escape U+FFFD (as encoding/json reads it).
func (p *scanner) str() (string, error) {
	p.i++ // "
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '"' {
			s := string(p.s[start:p.i])
			p.i++
			return s, nil
		}
		if c == '\\' {
			break
		}
		if c < 0x20 {
			return "", p.fail("control character in a string")
		}
		p.i++
	}
	b := append([]byte(nil), p.s[start:p.i]...)
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return string(b), nil
		case c < 0x20:
			return "", p.fail("control character in a string")
		case c != '\\':
			b = append(b, c)
			p.i++
			continue
		}
		if p.i+1 >= len(p.s) {
			return "", p.fail("unexpected end")
		}
		e := p.s[p.i+1]
		p.i += 2
		switch e {
		case '"', '\\', '/':
			b = append(b, e)
		case 'b':
			b = append(b, '\b')
		case 'f':
			b = append(b, '\f')
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 't':
			b = append(b, '\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", p.fail("invalid \\u escape")
			}
			if utf16.IsSurrogate(r) {
				// A high surrogate followed by a low one is one character; otherwise U+FFFD, and the next escape is
				// read on its own.
				if p.i+1 < len(p.s) && p.s[p.i] == '\\' && p.s[p.i+1] == 'u' {
					save := p.i
					p.i += 2
					r2, ok := p.hex4()
					if dec := utf16.DecodeRune(r, r2); ok && dec != utf8.RuneError {
						b = utf8.AppendRune(b, dec)
						continue
					}
					p.i = save
				}
				r = utf8.RuneError
			}
			b = utf8.AppendRune(b, r)
		default:
			return "", p.fail("invalid escape")
		}
	}
	return "", p.fail("unexpected end")
}

func (p *scanner) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	var r rune
	for _, c := range p.s[p.i : p.i+4] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			c = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	p.i += 4
	return r, true
}

// IsUint reports whether s is an unsigned integer literal: 0, or a digit 1–9 followed by digits — no sign, fraction,
// exponent or leading zero.
func IsUint(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsInt reports whether s is an integer literal: IsUint, or "-" followed by a non-zero IsUint ("-0" is not one).
func IsInt(s string) bool {
	if len(s) > 1 && s[0] == '-' {
		return s[1] != '0' && IsUint(s[1:])
	}
	return IsUint(s)
}
