package nip42

import (
	"errors"
	"testing"
	"time"
)

func TestNewChallenge(t *testing.T) {
	c1 := NewChallenge()
	c2 := NewChallenge()

	if len(c1) == 0 {
		t.Error("NewChallenge() returned empty string")
	}

	if c1 == c2 {
		t.Error("NewChallenge() returned duplicate strings")
	}
}

func TestNewAuthEvent(t *testing.T) {
	ev := NewAuthEvent("test-challenge", "ws://test.relay")

	if ev.Kind != KindClientAuth {
		t.Errorf("expected kind %d, got %d", KindClientAuth, ev.Kind)
	}
	if err := ValidateAuthEvent(ev.Kind, ev.Tags, ev.CreatedAt, "test-challenge", "ws://test.relay"); err != nil {
		t.Errorf("expected NewAuthEvent's output to pass ValidateAuthEvent, got: %v", err)
	}
}

func TestValidateAuthEvent(t *testing.T) {
	validChallenge := "test-challenge"
	validRelay := "ws://test.relay"
	now := uint64(time.Now().Unix())

	tests := []struct {
		name      string
		kind      int
		tags      [][]string
		createdAt uint64
		challenge string
		relayURL  string
		wantErrIs error
	}{
		{
			name: "valid auth event",
			kind: KindClientAuth,
			tags: [][]string{
				{"relay", validRelay},
				{"challenge", validChallenge},
			},
			createdAt: now,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: nil,
		},
		{
			name: "invalid kind",
			kind: 1, // Text note
			tags: [][]string{
				{"relay", validRelay},
				{"challenge", validChallenge},
			},
			createdAt: now,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrWrongKind,
		},
		{
			name: "created too long ago",
			kind: KindClientAuth,
			tags: [][]string{
				{"relay", validRelay},
				{"challenge", validChallenge},
			},
			createdAt: now - 601,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrTimestampOutOfSync,
		},
		{
			name: "created too far in future",
			kind: KindClientAuth,
			tags: [][]string{
				{"relay", validRelay},
				{"challenge", validChallenge},
			},
			createdAt: now + 601,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrTimestampOutOfSync,
		},
		{
			name: "missing relay tag",
			kind: KindClientAuth,
			tags: [][]string{
				{"challenge", validChallenge},
			},
			createdAt: now,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrRelayTagMismatch,
		},
		{
			name: "wrong relay tag",
			kind: KindClientAuth,
			tags: [][]string{
				{"relay", "ws://wrong.relay"},
				{"challenge", validChallenge},
			},
			createdAt: now,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrRelayTagMismatch,
		},
		{
			name: "missing challenge tag",
			kind: KindClientAuth,
			tags: [][]string{
				{"relay", validRelay},
			},
			createdAt: now,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrChallengeMismatch,
		},
		{
			name: "wrong challenge tag",
			kind: KindClientAuth,
			tags: [][]string{
				{"relay", validRelay},
				{"challenge", "wrong-challenge"},
			},
			createdAt: now,
			challenge: validChallenge,
			relayURL:  validRelay,
			wantErrIs: ErrChallengeMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAuthEvent(tt.kind, tt.tags, tt.createdAt, tt.challenge, tt.relayURL)
			if tt.wantErrIs == nil {
				if err != nil {
					t.Errorf("ValidateAuthEvent() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErrIs) {
				t.Errorf("ValidateAuthEvent() error = %v, want errors.Is match for %v", err, tt.wantErrIs)
			}
		})
	}
}

func TestRelayURLsMatch(t *testing.T) {
	tests := []struct {
		name     string
		tag      string
		relayURL string
		want     bool
	}{
		{"exact", "wss://relay.example", "wss://relay.example", true},
		{"exact with path", "wss://relay.example/nostr", "wss://relay.example/nostr", true},
		{"trailing slash on tag", "wss://relay.example/", "wss://relay.example", true},
		{"trailing slash on config", "wss://relay.example", "wss://relay.example/", true},
		{"trailing slash on path", "wss://relay.example/nostr/", "wss://relay.example/nostr", true},
		{"upper-case host", "wss://Relay.EXAMPLE", "wss://relay.example", true},
		{"upper-case scheme", "WSS://relay.example", "wss://relay.example", true},
		{"wss default port", "wss://relay.example:443", "wss://relay.example", true},
		{"ws default port", "ws://relay.example", "ws://relay.example:80/", true},
		{"explicit port", "ws://localhost:7777", "ws://localhost:7777/", true},
		{"ipv6 with port", "ws://[::1]:7777", "ws://[::1]:7777/", true},
		{"ipv6 port differs", "ws://[::1]:7777", "ws://[::1]:7778", false},
		{"query and fragment ignored", "wss://relay.example/?x=1#f", "wss://relay.example", true},
		{"tls proxy: wss tag, ws config", "wss://relay.example", "ws://relay.example", true},
		{"downgrade refused: ws tag, wss config", "ws://relay.example/", "wss://relay.example", false},
		{"downgrade refused: ws tag :443, wss config", "ws://relay.example:443", "wss://relay.example", false},
		{"different host", "wss://attacker.example", "wss://relay.example", false},
		{"subdomain is a different host", "wss://evil.relay.example", "wss://relay.example", false},
		{"different path", "wss://relay.example/other", "wss://relay.example/nostr", false},
		{"path vs root", "wss://relay.example/nostr", "wss://relay.example", false},
		{"path is case-sensitive", "wss://relay.example/Nostr", "wss://relay.example/nostr", false},
		{"different port", "ws://localhost:7778", "ws://localhost:7777", false},
		{"internal port vs proxy", "wss://relay.example", "ws://relay.example:7777", false},
		{"empty config", "wss://relay.example", "", false},
		{"empty tag", "", "wss://relay.example", false},
		{"both empty", "", "", false},
		{"non-websocket scheme", "https://relay.example", "wss://relay.example", false},
		{"no scheme", "relay.example", "wss://relay.example", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RelayURLsMatch(tt.tag, tt.relayURL); got != tt.want {
				t.Errorf("RelayURLsMatch(%q, %q) = %v, want %v", tt.tag, tt.relayURL, got, tt.want)
			}
		})
	}
}

func TestValidateAuthEvent_NormalizedRelayTag(t *testing.T) {
	now := uint64(time.Now().Unix())
	const chal = "c"
	tags := func(relay string) [][]string {
		return [][]string{{"relay", relay}, {"challenge", chal}}
	}
	if err := ValidateAuthEvent(KindClientAuth, tags("wss://Relay.Example:443/"), now, chal, "wss://relay.example"); err != nil {
		t.Fatalf("normalized relay tag: got %v, want nil", err)
	}
	if err := ValidateAuthEvent(KindClientAuth, tags("wss://relay.example"), now, chal, ""); !errors.Is(err, ErrRelayTagMismatch) {
		t.Fatalf("empty relay URL: got %v, want ErrRelayTagMismatch", err)
	}
	if err := ValidateAuthEvent(KindClientAuth, tags(""), now, chal, ""); !errors.Is(err, ErrRelayTagMismatch) {
		t.Fatalf("empty relay URL and tag: got %v, want ErrRelayTagMismatch", err)
	}
	if err := ValidateAuthEvent(KindClientAuth, tags("wss://relay.example/other"), now, chal, "wss://relay.example"); !errors.Is(err, ErrRelayTagMismatch) {
		t.Fatalf("different path: got %v, want ErrRelayTagMismatch", err)
	}
}
