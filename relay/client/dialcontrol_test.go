package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip47"
)

func connCount(r *scriptRelay) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// waitFor polls cond for up to 5s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func publishOK(t *testing.T, p *SharedPool, relay string, ev *nip01.Event) {
	t.Helper()
	res := p.Publish(context.Background(), []string{relay}, ev)
	if !res[0].Outcome.Stored() {
		t.Fatalf("publish to %s: %+v", relay, res[0])
	}
}

// refuseLoopback is a DialControl that records what it saw and refuses
// loopback addresses.
type refuseLoopback struct {
	mu    sync.Mutex
	seen  []string
	allow bool
}

var errRefusedAddr = errors.New("test: internal address refused")

func (c *refuseLoopback) control(network, address string, _ syscall.RawConn) error {
	c.mu.Lock()
	c.seen = append(c.seen, address)
	allow := c.allow
	c.mu.Unlock()
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if ap.Addr().IsLoopback() && !allow {
		return errRefusedAddr
	}
	return nil
}

func (c *refuseLoopback) setAllow() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.allow = true
}

func (c *refuseLoopback) addresses() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.seen)
}

// localhostURL names r by "localhost": a name that resolves to a loopback
// address, as a public name resolving to an internal one would.
func localhostURL(r *scriptRelay) string {
	_, port, _ := net.SplitHostPort(r.url.Host)
	return "ws://localhost:" + port + "/"
}

// The dial control sees the resolved address, not the name, and refusing
// it stops the connection.
func TestConnectionDialControl(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	u, _ := r.url.Parse(localhostURL(r))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ctl := &refuseLoopback{}
	if c, err := NewConnection(ctx, u, &ConnectionConfig{Dial: &DialOptions{Control: ctl.control}}); err == nil {
		c.Close()
		t.Fatal("a name resolving to loopback was dialed")
	} else if !errors.Is(err, errRefusedAddr) {
		t.Fatalf("error %v, want the control's", err)
	}
	seen := ctl.addresses()
	if len(seen) == 0 {
		t.Fatal("the control was not called")
	}
	for _, a := range seen {
		if _, err := netip.ParseAddrPort(a); err != nil || strings.Contains(a, "localhost") {
			t.Fatalf("the control saw %q, not a resolved address", a)
		}
	}

	ctl.setAllow()
	c, err := NewConnection(ctx, u, &ConnectionConfig{Dial: &DialOptions{Control: ctl.control}})
	if err != nil {
		t.Fatalf("an approved address: %v", err)
	}
	c.Close()

	both := &DialOptions{Control: ctl.control, NetDialContext: (&net.Dialer{}).DialContext}
	if _, err := NewConnection(ctx, u, &ConnectionConfig{Dial: both}); !errors.Is(err, ErrDialControlWithDialer) {
		t.Fatalf("Control with NetDialContext: %v", err)
	}
}

// SharedPoolConfig.DialControl is told the relay and runs after the
// Connection's own control.
func TestSharedPoolDialControl(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	relay := localhostURL(r)
	base := &refuseLoopback{allow: true}
	var mu sync.Mutex
	var relays []string
	ctl := &refuseLoopback{}
	p := fastPool(SharedPoolConfig{
		PublishTimeout: 300 * time.Millisecond,
		Connection:     &ConnectionConfig{Dial: &DialOptions{Control: base.control}},
		DialControl: func(rl, network, address string, c syscall.RawConn) error {
			mu.Lock()
			relays = append(relays, rl)
			mu.Unlock()
			return ctl.control(network, address, c)
		},
	})
	defer p.Close()

	if res := p.Publish(context.Background(), []string{relay}, note(t, 1, "refused")); res[0].Outcome != Failed {
		t.Fatalf("publish through a refused address: %+v", res[0])
	}
	waitFor(t, "the refusal in the relay's health", func() bool {
		return strings.Contains(healthOf(t, p, relay).LastError, errRefusedAddr.Error())
	})
	// A publication once the attempt failed says why.
	res := p.Publish(context.Background(), []string{relay}, note(t, 1, "refused"))
	if res[0].Outcome != Failed || !strings.Contains(res[0].Reason, errRefusedAddr.Error()) {
		t.Fatalf("publish through a refused address: %+v", res[0])
	}
	if len(base.addresses()) == 0 || len(ctl.addresses()) == 0 {
		t.Fatal("a control was not called")
	}
	mu.Lock()
	if relays[0] != relay {
		t.Fatalf("DialControl told relay %q, want %q", relays[0], relay)
	}
	mu.Unlock()
	if h := healthOf(t, p, relay); h.Connected || !strings.Contains(h.LastError, errRefusedAddr.Error()) {
		t.Fatalf("health %+v", h)
	}
	if connCount(r) != 0 {
		t.Fatal("the relay got a connection")
	}

	// An approving control lets the pool connect (after its backoff).
	ctl.setAllow()
	waitFor(t, "the relay to connect", func() bool { return connCount(r) == 1 })
	publishOK(t, p, relay, note(t, 2, "approved"))
}

// PoolConfig.Dial reaches every connection of a Pool.
func TestPoolDialControl(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	ctl := &refuseLoopback{}
	g := nip01.NewSubscriptionFilterGroup()
	g.Add(&nip01.SubscriptionFilter{Kinds: []int{1}})
	p, err := NewPool(PoolConfig{Filter: g, Dial: &DialOptions{Control: ctl.control}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		p.Wait()
	}()
	if err := p.Add(ctx, localhostURL(r)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the control to be asked", func() bool { return len(ctl.addresses()) > 0 })
	if st := p.Statuses(); len(st) != 1 || st[0].Connected {
		t.Fatalf("statuses %+v", st)
	}
	if connCount(r) != 0 {
		t.Fatal("the relay got a connection")
	}
}

// WithNWCDialControl approves every relay hint's address.
func TestNWCDialControl(t *testing.T) {
	pairing := newTestPairing(t, func(*nip01.Event) []*nip01.Event { return nil })
	u := pairing.RelayURLs[0]
	pairing.RelayURLs = []string{strings.Replace(u, "127.0.0.1", "localhost", 1)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl := &refuseLoopback{}
	c, err := NewNWCClient(ctx, pairing, nip47.EncryptionNIP44V2, WithNWCDialControl(ctl.control),
		WithNWCConnectionConfig(&ConnectionConfig{HandshakeTimeout: 2 * time.Second}))
	if err == nil {
		c.Close()
		t.Fatal("a hint resolving to loopback was dialed")
	}
	if !strings.Contains(err.Error(), errRefusedAddr.Error()) || len(ctl.addresses()) == 0 {
		t.Fatalf("error %v, control saw %v", err, ctl.addresses())
	}
	ctl.setAllow()
	c, err = NewNWCClient(ctx, pairing, nip47.EncryptionNIP44V2, WithNWCDialControl(ctl.control))
	if err != nil {
		t.Fatalf("an approved hint: %v", err)
	}
	c.Close()
}
