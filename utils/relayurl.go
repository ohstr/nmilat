package utils

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// NormalizeRelayURL returns the canonical form of a ws:// or wss:// relay
// URL, so two spellings of one relay compare equal (as pool keys, NIP-65 and
// NIP-17 relay lists, NIP-42 relay tags, NIP-66 d tags):
//
//   - the scheme and host are lowercased;
//   - a default port (wss 443, ws 80) is dropped;
//   - an empty path becomes "/";
//   - the query, fragment and userinfo are dropped.
//
// This is RFC 3986 §6.2.2–6.2.3 normalization, which NIP-66 names for its d
// tag (its example is "wss://some.relay/"). It is not go-nostr's form, which
// strips the trailing slash instead: "wss://relay.example" and
// "wss://relay.example/" both normalize to "wss://relay.example/" here. A
// path other than "/" is kept as given, trailing slash included. Anything but
// a ws or wss URL with a host is refused.
func NormalizeRelayURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid relay URL %q", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return "", fmt.Errorf("invalid relay URL %q: want ws:// or wss://", raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("invalid relay URL %q: no host", raw)
	}
	port := u.Port()
	if (u.Scheme == "wss" && port == "443") || (u.Scheme == "ws" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		u.Host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"): // an IPv6 literal keeps its brackets
		u.Host = "[" + host + "]"
	default:
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.RawQuery, u.Fragment, u.User, u.ForceQuery = "", "", nil, false
	return u.String(), nil
}

// SameRelayURL reports whether a and b name the same relay once both are
// normalized; an invalid URL is the same as nothing.
func SameRelayURL(a, b string) bool {
	na, err := NormalizeRelayURL(a)
	if err != nil {
		return false
	}
	nb, err := NormalizeRelayURL(b)
	return err == nil && na == nb
}
