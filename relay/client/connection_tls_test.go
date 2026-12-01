package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// headerRecordingServer accepts WebSockets and records each handshake's headers.
func headerRecordingServer(t *testing.T, tlsOn bool, got chan<- http.Header) *httptest.Server {
	t.Helper()
	up := websocket.Upgrader{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.Header.Clone():
		default:
		}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	})
	var srv *httptest.Server
	if tlsOn {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv
}

func wsURL(t *testing.T, srv *httptest.Server) *url.URL {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Scheme = strings.Replace(u.Scheme, "http", "ws", 1)
	return u
}

// ConnectionConfig stays comparable: callers compare configs with ==.
var _ = ConnectionConfig{} == ConnectionConfig{}

func TestConnectionTLSClientConfig(t *testing.T) {
	srv := headerRecordingServer(t, true, make(chan http.Header, 1))
	u := wsURL(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The test server's certificate is self-signed: the system roots refuse it.
	if c, err := NewConnection(ctx, u, &ConnectionConfig{HandshakeTimeout: 2 * time.Second}); err == nil {
		c.Close()
		t.Fatal("a self-signed relay was accepted without its root")
	}

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	conn, err := NewConnection(ctx, u, &ConnectionConfig{TLSClientConfig: &tls.Config{RootCAs: roots}})
	if err != nil {
		t.Fatalf("with the server's root: %v", err)
	}
	conn.Close()
}

func TestConnectionHeaderAndDialer(t *testing.T) {
	got := make(chan http.Header, 1)
	srv := headerRecordingServer(t, false, got)
	u := wsURL(t, srv)
	realAddr := u.Host
	u.Host = "relay.invalid:80" // only the custom dialer can reach it

	dialed := make(chan string, 1)
	cfg := &ConnectionConfig{Dial: &DialOptions{
		Header: http.Header{"User-Agent": {"nmilat-test"}, "Authorization": {"Bearer x"}},
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed <- addr
			var d net.Dialer
			return d.DialContext(ctx, network, realAddr)
		},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := NewConnection(ctx, u, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if addr := <-dialed; addr != "relay.invalid:80" {
		t.Fatalf("dialer asked for %q", addr)
	}
	h := <-got
	if h.Get("User-Agent") != "nmilat-test" || h.Get("Authorization") != "Bearer x" {
		t.Fatalf("handshake headers %v", h)
	}
}
