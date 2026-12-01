package client

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
)

var kind1 = nip01.SubscriptionFilter{Kinds: []int{1}}

// downRelay is a relay URL nothing listens on.
const downRelay = "ws://127.0.0.1:1/"

// silentRelay accepts TCP connections and never answers the handshake.
func silentRelay(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	return "ws://" + ln.Addr().String() + "/"
}

func fetchReport(t *testing.T, p *SharedPool, timeout time.Duration, relays ...string) *FetchReport {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rep, err := p.FetchWithReport(ctx, relays, kind1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Relays) != len(relays) {
		t.Fatalf("%d results for %d relays: %+v", len(rep.Relays), len(relays), rep.Relays)
	}
	return rep
}

func wantOutcome(t *testing.T, res FetchResult, relay string, want FetchOutcome, reason string) {
	t.Helper()
	if res.Relay != relay || res.Outcome != want || !strings.Contains(res.Reason, reason) {
		t.Errorf("result %+v, want %s %s with reason containing %q", res, relay, want, reason)
	}
}

func TestFetchReportOutcomes(t *testing.T) {
	stored := note(t, 1_700_000_000, "stored")
	tests := []struct {
		name    string
		relay   *scriptRelay
		auth    bool
		outcome FetchOutcome
		reason  string
		events  int
	}{
		{"eose", &scriptRelay{}, false, FetchEOSE, "", 1},
		{"closed", &scriptRelay{closeReq: "blocked: not here"}, false, FetchClosed, "blocked: not here", 0},
		{"auth-required", &scriptRelay{requireAuth: true}, false, FetchAuthRequired, "auth-required: sign in", 0},
		{"auth-refused", &scriptRelay{requireAuth: true, refuseAuth: "invalid: who are you"}, true, FetchAuthFailed, "invalid: who are you", 0},
		{"auth-insufficient", &scriptRelay{requireAuth: true, closeReq: "auth-required: not this key"}, true, FetchAuthFailed, "auth-required: not this key", 0},
		{"timeout", &scriptRelay{noEOSE: true}, false, FetchTimeout, "no EOSE", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newScriptRelay(t, tc.relay, false)
			r.events = append(r.events, stored)
			cfg := SharedPoolConfig{}
			if tc.auth {
				signer, err := keys.GenerateSecret()
				if err != nil {
					t.Fatal(err)
				}
				cfg.Auth = signer
			}
			p := fastPool(cfg)
			defer p.Close()
			rep := fetchReport(t, p, 500*time.Millisecond, r.url.String())
			wantOutcome(t, rep.Relays[0], r.url.String(), tc.outcome, tc.reason)
			if len(rep.Events) != tc.events {
				t.Errorf("%d events, want %d", len(rep.Events), tc.events)
			}
			if got, want := rep.Require(1) == nil, tc.outcome == FetchEOSE; got != want {
				t.Errorf("Require(1) passes = %v, want %v", got, want)
			}
		})
	}
}

func TestFetchReportUnreachable(t *testing.T) {
	p := fastPool(SharedPoolConfig{PublishTimeout: 300 * time.Millisecond, DialTimeout: 200 * time.Millisecond})
	defer p.Close()
	rep := fetchReport(t, p, 5*time.Second, downRelay)
	wantOutcome(t, rep.Relays[0], downRelay, FetchUnreachable, "not connected")
}

func TestFetchReportTimeoutBeforeConnecting(t *testing.T) {
	silent := silentRelay(t)
	p := fastPool(SharedPoolConfig{DialTimeout: 5 * time.Second})
	defer p.Close()
	rep := fetchReport(t, p, 300*time.Millisecond, silent)
	wantOutcome(t, rep.Relays[0], silent, FetchTimeout, "not connected")
}

func TestFetchReportConnectionLost(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{noEOSE: true}, false)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	go func() {
		for r.reqCount() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		r.dropAll()
	}()
	rep := fetchReport(t, p, 5*time.Second, r.url.String())
	wantOutcome(t, rep.Relays[0], r.url.String(), FetchUnreachable, "connection lost")
}

func TestFetchReportMixedRelays(t *testing.T) {
	stored := note(t, 1_700_000_000, "stored")
	complete := newScriptRelay(t, &scriptRelay{}, false)
	complete.events = append(complete.events, stored)
	hanging := newScriptRelay(t, &scriptRelay{noEOSE: true}, false)
	hanging.events = append(hanging.events, stored)
	closing := newScriptRelay(t, &scriptRelay{closeReq: "restricted: members only"}, false)

	p := fastPool(SharedPoolConfig{PublishTimeout: 300 * time.Millisecond, DialTimeout: 200 * time.Millisecond})
	defer p.Close()
	relays := []string{complete.url.String(), hanging.url.String(), closing.url.String(), downRelay, complete.url.String()}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rep, err := p.FetchWithReport(ctx, relays, kind1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Relays) != 4 {
		t.Fatalf("results %+v, want one per distinct relay", rep.Relays)
	}
	wantOutcome(t, rep.Relays[0], complete.url.String(), FetchEOSE, "")
	wantOutcome(t, rep.Relays[1], hanging.url.String(), FetchTimeout, "no EOSE")
	wantOutcome(t, rep.Relays[2], closing.url.String(), FetchClosed, "restricted: members only")
	wantOutcome(t, rep.Relays[3], downRelay, FetchUnreachable, "not connected")
	if len(rep.Events) != 1 || rep.Events[0].Event.ID != stored.ID {
		t.Errorf("events %+v, want the stored one once", rep.Events)
	}
	if rep.Completed() != 1 || rep.Require(1) != nil {
		t.Errorf("Completed %d, Require(1) %v", rep.Completed(), rep.Require(1))
	}
	err = rep.Require(2)
	var inc *FetchIncompleteError
	if !errors.Is(err, ErrFetchIncomplete) || !errors.As(err, &inc) || inc.Need != 2 || inc.Completed != 1 || len(inc.Relays) != 4 {
		t.Fatalf("Require(2) = %v", err)
	}
	for _, want := range []string{"1 of 4", "need 2", "timeout", "closed (restricted: members only)", "unreachable"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}

// "Nothing announced" and "no relay answered" both bring no events; only the
// report tells them apart. Fetch keeps its old answer for both.
func TestFetchReportTellsNothingAnnouncedFromNoAnswer(t *testing.T) {
	empty := newScriptRelay(t, &scriptRelay{}, false)
	refusing := newScriptRelay(t, &scriptRelay{closeReq: "error: shutting down"}, false)
	p := fastPool(SharedPoolConfig{PublishTimeout: 300 * time.Millisecond, DialTimeout: 200 * time.Millisecond})
	defer p.Close()

	rep := fetchReport(t, p, time.Second, empty.url.String(), downRelay)
	if len(rep.Events) != 0 || rep.Require(1) != nil {
		t.Errorf("nothing announced: events %v, Require(1) %v", rep.Events, rep.Require(1))
	}
	rep = fetchReport(t, p, time.Second, refusing.url.String(), downRelay)
	if len(rep.Events) != 0 || !errors.Is(rep.Require(1), ErrFetchIncomplete) {
		t.Errorf("no answer: events %v, Require(1) %v", rep.Events, rep.Require(1))
	}

	got, err := p.Fetch(context.Background(), []string{refusing.url.String(), downRelay}, kind1)
	if err != nil || len(got) != 0 {
		t.Errorf("Fetch = %v, %v; want no events and no error, as before", got, err)
	}
	if _, err := p.FetchWithReport(context.Background(), []string{"not a relay"}, kind1); err == nil {
		t.Error("FetchWithReport took a bad URL")
	}
	if _, err := p.Fetch(context.Background(), []string{"not a relay"}, kind1); err == nil {
		t.Error("Fetch took a bad URL")
	}
}

func TestFetchReportOnClosedPool(t *testing.T) {
	p := fastPool(SharedPoolConfig{})
	p.Close()
	if _, err := p.FetchWithReport(context.Background(), []string{downRelay}, kind1); !errors.Is(err, ErrPoolClosed) {
		t.Errorf("err = %v, want ErrPoolClosed", err)
	}
}

func TestFetchOutcomeStrings(t *testing.T) {
	want := map[FetchOutcome]string{
		FetchEOSE: "eose", FetchClosed: "closed", FetchAuthRequired: "auth-required",
		FetchAuthFailed: "auth-failed", FetchTimeout: "timeout", FetchUnreachable: "unreachable", 0: "unknown",
	}
	for o, s := range want {
		if o.String() != s || o.Complete() != (o == FetchEOSE) {
			t.Errorf("%d: %q complete=%v", o, o.String(), o.Complete())
		}
	}
}
