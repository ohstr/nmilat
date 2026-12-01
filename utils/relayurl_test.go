package utils

import "testing"

func TestNormalizeRelayURL(t *testing.T) {
	for in, want := range map[string]string{
		"wss://Relay.Example.com":         "wss://relay.example.com/",
		"WSS://relay.example.com:443/":    "wss://relay.example.com/",
		"ws://relay.example.com:80":       "ws://relay.example.com/",
		"ws://127.0.0.1:5500":             "ws://127.0.0.1:5500/",
		"wss://relay.example.com/inbox":   "wss://relay.example.com/inbox",
		"wss://relay.example.com/inbox/":  "wss://relay.example.com/inbox/",
		"wss://relay.example.com/?x=1#f":  "wss://relay.example.com/",
		"wss://relay.example.com?":        "wss://relay.example.com/",
		"  wss://relay.example.com  ":     "wss://relay.example.com/",
		"wss://user:pw@relay.example.com": "wss://relay.example.com/",
		"ws://[::1]:7777":                 "ws://[::1]:7777/",
		"wss://[2001:DB8::1]:443":         "wss://[2001:db8::1]/",
		"wss://[2001:db8::1]":             "wss://[2001:db8::1]/",
	} {
		got, err := NormalizeRelayURL(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		// Idempotent.
		if again, err := NormalizeRelayURL(got); err != nil || again != got {
			t.Errorf("%q not idempotent: %q, %v", got, again, err)
		}
	}
	for _, bad := range []string{"", "relay.example.com", "https://relay.example.com", "wss://", "wss://:443", "ws//x"} {
		if got, err := NormalizeRelayURL(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestSameRelayURL(t *testing.T) {
	if !SameRelayURL("wss://Relay.example:443", "wss://relay.example/") {
		t.Error("spellings of one relay differ")
	}
	if SameRelayURL("wss://relay.example/a", "wss://relay.example/b") {
		t.Error("two paths compare equal")
	}
	if SameRelayURL("https://relay.example", "https://relay.example") {
		t.Error("an invalid URL matched")
	}
}
