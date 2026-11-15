package bunker

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	relayclient "github.com/ohstr/nmilat/relay/client"
)

// addrControl records each address it is asked about and refuses them all
// when refuse is set.
type addrControl struct {
	mu     sync.Mutex
	seen   []string
	refuse bool
}

var errAddrRefused = errors.New("test: address refused")

func (c *addrControl) control(_, address string, _ syscall.RawConn) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, address)
	if c.refuse {
		return errAddrRefused
	}
	return nil
}

func (c *addrControl) addresses() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.seen...)
}

// ServerConfig.Dial and ClientOptions.Dial reach the relay connections of
// the server and of the client's own pool; a refusing control keeps the
// client off the relay.
func TestDialControlOnServerAndClient(t *testing.T) {
	srvCtl := &addrControl{}
	h := startServer(t, ServerConfig{Dial: &relayclient.DialOptions{Control: srvCtl.control}})
	cliCtl := &addrControl{}
	c := dial(t, h, ClientOptions{Dial: &relayclient.DialOptions{Control: cliCtl.control}})
	if err := c.Sign(ctx5(t), note("through approved addresses")); err != nil {
		t.Fatal(err)
	}
	for name, ctl := range map[string]*addrControl{"server": srvCtl, "client": cliCtl} {
		seen := ctl.addresses()
		if len(seen) == 0 {
			t.Fatalf("the %s's control was not asked", name)
		}
		for _, a := range seen {
			if _, err := netip.ParseAddrPort(a); err != nil {
				t.Fatalf("the %s's control saw %q, not a resolved address", name, a)
			}
		}
	}

	refusing := &addrControl{refuse: true}
	uri, err := h.srv.NewBunkerURI(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if c, err := Dial(ctx, uri, ClientOptions{Dial: &relayclient.DialOptions{Control: refusing.control}}); err == nil {
		_ = c.Close()
		t.Fatal("Dial succeeded through a refused address")
	} else if len(refusing.addresses()) == 0 {
		t.Fatalf("Dial failed without asking the control: %v", err)
	}
}
