package keyset

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.miloapis.com/auth-provider-zitadel/internal/workloadidentity/fetch"
)

func TestHostLimitBurstThenRefill(t *testing.T) {
	var l hostLimits
	for i := range hostBurst {
		if ok, _ := l.take("idp.example.com", start); !ok {
			t.Fatalf("fetch %d of the burst refused", i+1)
		}
		l.done("idp.example.com")
	}
	if ok, wait := l.take("idp.example.com", start); ok || wait != busyRetry {
		t.Fatalf("past the burst: %v, wait %s; want refused, wait %s (the floor)", ok, wait, busyRetry)
	}
	if ok, wait := l.take("idp.example.com", start.Add(hostRefill/2)); ok || wait != busyRetry {
		t.Fatalf("halfway to a token: %v, wait %s; want the floor", ok, wait)
	}
	if ok, _ := l.take("idp.example.com", start.Add(hostRefill)); !ok {
		t.Fatal("a refilled token refused")
	}
}

func TestHostLimitInFlight(t *testing.T) {
	var l hostLimits
	for range hostInFlight {
		if ok, _ := l.take("idp.example.com", start); !ok {
			t.Fatal("a fetch within the in-flight limit refused")
		}
	}
	if ok, wait := l.take("idp.example.com", start); ok || wait != busyRetry {
		t.Fatalf("past the in-flight limit: %v, wait %s", ok, wait)
	}
	l.done("idp.example.com")
	if ok, _ := l.take("idp.example.com", start); !ok {
		t.Fatal("a fetch refused once one finished")
	}
}

func TestHostLimitHostsAreIndependentAndCaseFolded(t *testing.T) {
	for _, u := range []string{"https://IDP.Example.COM:443/tenant/.well-known/openid-configuration", "https://idp.example.com./keys"} {
		if h := hostOf(u); h != "idp.example.com" {
			t.Fatalf("hostOf(%q) = %q", u, h)
		}
	}
	var l hostLimits
	for range hostBurst {
		l.take(hostOf("https://IDP.example.com/a"), start)
		l.done("idp.example.com")
	}
	if ok, _ := l.take(hostOf("https://idp.example.com/b"), start); ok {
		t.Fatal("another path, or another case, on a spent host was allowed")
	}
	if ok, _ := l.take("other.example.com", start); !ok {
		t.Fatal("a spent host held back another")
	}
}

func TestHostLimitEvictsIdleHosts(t *testing.T) {
	var l hostLimits
	l.take("busy.example.com", start)
	l.take("idle.example.com", start)
	l.done("idle.example.com")
	l.evict(start.Add(hostIdle))
	if _, ok := l.hosts["idle.example.com"]; ok {
		t.Fatal("an idle host with a full bucket kept")
	}
	if _, ok := l.hosts["busy.example.com"]; !ok {
		t.Fatal("a host with a fetch in flight dropped")
	}
}

// Through the cache: issuers on many paths of one host, all due at once, are fetched only as fast as the host's
// limit allows; the rest wait with nothing known yet, never failing, and another host is unaffected.
func TestCacheHoldsOneHostToItsLimit(t *testing.T) {
	f := newFakeFetcher()
	c, now := testCache(f, hostBurst+10)
	busy := 0
	for i := range hostBurst + 5 {
		o := c.Obtain(context.Background(), "project", Source{ExplicitURL: fmt.Sprintf("https://keys.example.com/cluster-%d/jwks", i)})
		switch {
		case o.Busy:
			busy++
			if o.Next != busyRetry {
				t.Fatalf("a held fetch asks to look again after %s; want %s", o.Next, busyRetry)
			}
		case o.Err != nil:
			t.Fatalf("issuer %d failed: %v", i, o.Err)
		}
	}
	if busy != 5 {
		t.Fatalf("%d issuers held; want the 5 past the burst of %d", busy, hostBurst)
	}
	if o := c.Obtain(context.Background(), "project", Source{ExplicitURL: "https://keys.other.example/jwks"}); o.Busy || o.Err != nil {
		t.Fatalf("another host: %+v", o)
	}
	*now = now.Add(5 * hostRefill)
	for i := hostBurst; i < hostBurst+5; i++ {
		if o := c.Obtain(context.Background(), "project", Source{ExplicitURL: fmt.Sprintf("https://keys.example.com/cluster-%d/jwks", i)}); o.Busy {
			t.Fatalf("issuer %d still held once the bucket refilled", i)
		}
	}
}

// Discovery documents count against the issuer's host too: many issuers on paths of one identity provider's host are
// discovered only as fast as that host's limit allows.
func TestCacheHoldsDiscoveryToTheIssuersHost(t *testing.T) {
	f := newFakeFetcher()
	c, _ := testCache(f, hostBurst+10)
	busy := 0
	for i := range hostBurst + 5 {
		if o := c.Obtain(context.Background(), "project", Source{IssuerURI: fmt.Sprintf("https://idp.example.com/tenant-%d", i)}); o.Busy {
			busy++
		}
	}
	if busy != 5 {
		t.Fatalf("%d issuers held; want the 5 past the burst of %d on the issuers' host", busy, hostBurst)
	}
}

// One project's fetches in flight take at most projectSlots of the slots, so another project's still run.
func TestCacheGivesEachProjectAShareOfTheSlots(t *testing.T) {
	f := newFakeFetcher()
	f.gate, f.started = make(chan struct{}), make(chan struct{}, projectSlots+1)
	c, _ := testCache(f, DefaultFetchSlots)
	done := make(chan Outcome, projectSlots+1)
	for i := range projectSlots {
		go func() {
			done <- c.Obtain(context.Background(), "a", Source{ExplicitURL: fmt.Sprintf("https://a%d.example.com/keys", i)})
		}()
	}
	for range projectSlots {
		select {
		case <-f.started:
		case <-time.After(5 * time.Second):
			t.Fatal("a fetch never started")
		}
	}
	// Past its share, project a is told to look again; it must not start a fetch.
	fourth := make(chan Outcome, 1)
	go func() {
		fourth <- c.Obtain(context.Background(), "a", Source{ExplicitURL: "https://a-more.example.com/keys"})
	}()
	select {
	case o := <-fourth:
		if !o.Busy {
			close(f.gate)
			t.Fatalf("project a's fetch past its share: %+v, want Busy", o)
		}
	case <-f.started:
		close(f.gate)
		t.Fatal("project a's fetch past its share started")
	case <-time.After(5 * time.Second):
		close(f.gate)
		t.Fatal("project a's fetch past its share waited")
	}
	go func() { done <- c.Obtain(context.Background(), "b", Source{ExplicitURL: "https://b.example.com/keys"}) }()
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatal("another project's fetch waited on project a's")
	}
	close(f.gate)
	for range projectSlots + 1 {
		<-done
	}
}

// URLs that keep changing can't grow the cache past maxEntries.
func TestCacheIsCapped(t *testing.T) {
	c, _ := testCache(newFakeFetcher(), 0)
	for i := range maxEntries + 100 {
		c.Obtain(context.Background(), "project", Source{ExplicitURL: fmt.Sprintf("https://k%d.example.com/keys", i)})
	}
	if n := len(c.entries); n > maxEntries+1 {
		t.Fatalf("%d entries; want at most %d", n, maxEntries+1)
	}
	if _, ok := c.entries[fmt.Sprintf("keys https://k%d.example.com/keys", maxEntries+99)]; !ok {
		t.Fatal("the newest entry was dropped")
	}
}

// A panic reading a document is that URL's failure; its slot comes back.
func TestCacheSurvivesAPanicInAFetch(t *testing.T) {
	f := newFakeFetcher()
	f.keySet = func(jwksURI string) (fetch.Result, error) {
		if jwksURI == "https://bad.example.com/keys" {
			panic("a malformed document")
		}
		return fetch.Result{Body: []byte(`{"keys":[` + edKey + `]}`)}, nil
	}
	c, _ := testCache(f, 1)
	if o := c.Obtain(context.Background(), "project", Source{ExplicitURL: "https://bad.example.com/keys"}); o.Err == nil {
		t.Fatalf("a panicking fetch: %+v, want an error", o)
	}
	if o := c.Obtain(context.Background(), "project", Source{ExplicitURL: "https://good.example.com/keys"}); o.Busy || o.Err != nil {
		t.Fatalf("the next fetch, with the only slot: %+v", o)
	}
}
