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
// limit allows; the rest wait with nothing known yet, never failing, and another host is unaffected. Each issuer is
// in a project of its own and already has keys, so neither a project's share nor the reserve is what holds it.
func TestCacheHoldsOneHostToItsLimit(t *testing.T) {
	f := newFakeFetcher()
	c, now := testCache(f, hostBurst+10)
	busy := 0
	for i := range hostBurst + 5 {
		u := fmt.Sprintf("https://keys.example.com/cluster-%d/jwks", i)
		o := c.Obtain(context.Background(), fmt.Sprintf("project-%d", i), Source{ExplicitURL: u, HeldJWKSURI: u})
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
		u := fmt.Sprintf("https://keys.example.com/cluster-%d/jwks", i)
		if o := c.Obtain(context.Background(), fmt.Sprintf("project-%d", i), Source{ExplicitURL: u, HeldJWKSURI: u}); o.Busy {
			t.Fatalf("issuer %d still held once the bucket refilled", i)
		}
	}
}

// Discovery documents count against the issuer's host too: many issuers on paths of one identity provider's host are
// discovered only as fast as that host's limit allows. Each issuer is in a project of its own with keys, as above.
func TestCacheHoldsDiscoveryToTheIssuersHost(t *testing.T) {
	f := newFakeFetcher()
	c, _ := testCache(f, hostBurst+10)
	busy := 0
	for i := range hostBurst + 5 {
		if o := c.Obtain(context.Background(), fmt.Sprintf("project-%d", i), Source{IssuerURI: fmt.Sprintf("https://idp.example.com/tenant-%d", i), HeldJWKSURI: jwksURL}); o.Busy {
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

// starvedFor runs span on c's test clock. Each second, each of greedy projects names a new URL, made from variant, on
// the host of jwksURL, before project "good" reads jwksURL as its issuer's reconciles would: when the cache said to
// look again, and at least every recheckInterval, its status holding keys from jwksURL once it has them. It returns
// the longest good went without a successful fetch.
func starvedFor(c *Cache, now *time.Time, variant string, greedy int, span time.Duration) time.Duration {
	good := Source{ExplicitURL: jwksURL}
	begin, n := *now, 0
	due, last, worst := *now, *now, time.Duration(0)
	for now.Sub(begin) < span {
		for p := range greedy {
			n++
			c.Obtain(context.Background(), fmt.Sprintf("greedy-%d", p), Source{ExplicitURL: fmt.Sprintf(variant, n)})
		}
		if !now.Before(due) {
			o := c.Obtain(context.Background(), "good", good)
			if o.FetchedAt.After(last) {
				last = o.FetchedAt
			}
			if !o.FetchedAt.IsZero() {
				good.HeldJWKSURI = jwksURL
			}
			due = now.Add(min(recheckInterval, o.Next))
		}
		worst = max(worst, now.Sub(last))
		*now = now.Add(time.Second)
	}
	return worst
}

// One project naming a new URL on a host every second, by query or by path, takes only its own share of the host's
// fetches, so another project's issuer there is still refreshed about on schedule.
func TestCacheKeepsOneProjectFromStarvingAnother(t *testing.T) {
	for name, variant := range map[string]string{
		"queries": "https://keys.example.com/jwks?n=%d",
		"paths":   "https://keys.example.com/n/%d/jwks",
	} {
		t.Run(name, func(t *testing.T) {
			c, now := testCache(newFakeFetcher(), DefaultFetchSlots)
			if gap := starvedFor(c, now, variant, 1, 35*time.Minute); gap > 2*defaultFreshness {
				t.Fatalf("the other project went %s without a refresh; want at most %s", gap, 2*defaultFreshness)
			}
		})
	}
}

// A project takes at most its share of a host: past its burst its fetches wait, while another project's fetches from
// the same host still run.
func TestCacheGivesEachProjectAShareOfAHost(t *testing.T) {
	c, now := testCache(newFakeFetcher(), DefaultFetchSlots)
	held := 0
	for i := range shareBurst + 3 {
		o := c.Obtain(context.Background(), "greedy", Source{ExplicitURL: fmt.Sprintf("https://keys.example.com/%d/jwks", i)})
		switch {
		case o.Busy && o.Next != shareRefill:
			t.Fatalf("a fetch past the share asks to look again after %s; want %s", o.Next, shareRefill)
		case o.Busy:
			held++
		case o.Err != nil:
			t.Fatalf("issuer %d failed: %v", i, o.Err)
		}
	}
	if held != 3 {
		t.Fatalf("%d of the project's issuers held; want the 3 past its share's burst of %d", held, shareBurst)
	}
	if o := c.Obtain(context.Background(), "other", Source{ExplicitURL: jwksURL}); o.Busy || o.Err != nil {
		t.Fatalf("another project on the same host: %+v", o)
	}
	*now = now.Add(shareRefill)
	if o := c.Obtain(context.Background(), "greedy", Source{ExplicitURL: fmt.Sprintf("https://keys.example.com/%d/jwks", shareBurst)}); o.Busy {
		t.Fatal("a held issuer still held once its project's share refilled")
	}
}

// A project's share isn't spent while the host limit holds its fetches back: asking again and again while the host is
// spent costs it nothing, so it fetches as soon as the host has room.
func TestCacheKeepsAProjectsShareWhileTheHostIsSpent(t *testing.T) {
	c, now := testCache(newFakeFetcher(), DefaultFetchSlots)
	for i := range hostBurst {
		u := fmt.Sprintf("https://keys.example.com/%d/jwks", i)
		if o := c.Obtain(context.Background(), fmt.Sprintf("project-%d", i), Source{ExplicitURL: u, HeldJWKSURI: u}); o.Busy {
			t.Fatalf("issuer %d held within the host's burst", i)
		}
	}
	waiting := Source{ExplicitURL: jwksURL, HeldJWKSURI: jwksURL}
	for range 2 * shareBurst {
		if o := c.Obtain(context.Background(), "waiting", waiting); !o.Busy {
			t.Fatal("a fetch from a spent host ran")
		}
	}
	*now = now.Add(hostRefill)
	if o := c.Obtain(context.Background(), "waiting", waiting); o.Busy || o.Err != nil {
		t.Fatalf("once the host had room, the waiting project was still held: %+v", o)
	}
}

// A take that must leave spare tokens stops while that many remain, and a take that needn't can still use them.
func TestHostLimitTakeSparingLeavesTheReserve(t *testing.T) {
	var l hostLimits
	for i := range hostBurst - reserveHostTokens {
		if ok, _ := l.takeSparing("idp.example.com", start, reserveHostTokens); !ok {
			t.Fatalf("fetch %d refused with more than the reserve left", i+1)
		}
		l.done("idp.example.com")
	}
	if ok, wait := l.takeSparing("idp.example.com", start, reserveHostTokens); ok || wait != max(busyRetry, hostRefill) {
		t.Fatalf("at the reserve: %v, wait %s; want refused until one more token", ok, wait)
	}
	for range reserveHostTokens {
		if ok, _ := l.take("idp.example.com", start); !ok {
			t.Fatal("a fetch that may use the reserve was refused it")
		}
		l.done("idp.example.com")
	}
}

// A take that must leave the reserve also leaves one of the host's fetches in flight, for a take that needn't.
func TestHostLimitTakeSparingLeavesAFetchInFlight(t *testing.T) {
	var l hostLimits
	for range hostInFlight - 1 {
		if ok, _ := l.takeSparing("idp.example.com", start, reserveHostTokens); !ok {
			t.Fatal("a fetch refused with more than one place in flight left")
		}
	}
	if ok, wait := l.takeSparing("idp.example.com", start, reserveHostTokens); ok || wait != busyRetry {
		t.Fatalf("at the last place in flight: %v, wait %s; want refused, wait %s", ok, wait, busyRetry)
	}
	if ok, _ := l.take("idp.example.com", start); !ok {
		t.Fatal("a fetch that may use the reserve was refused the last place in flight")
	}
}

// Many projects naming new URLs on a host, each within its share but together past the host's refill, can't hold back
// the refresh of an issuer that already has keys, even once the cache has dropped that issuer's entry: whether it has
// keys comes from its status, not from the cache.
func TestCacheKeepsRefreshesWhileManyProjectsAsk(t *testing.T) {
	c, now := testCache(newFakeFetcher(), DefaultFetchSlots)
	c.maxEntries = 64
	if gap := starvedFor(c, now, "https://keys.example.com/jwks?n=%d", 10, 35*time.Minute); gap > 2*defaultFreshness {
		t.Fatalf("an issuer with keys went %s without a refresh; want at most %s", gap, 2*defaultFreshness)
	}
}

// Projects with slow servers can take every slot outside the reserve, but an issuer that already has keys still gets
// one, and a new issuer doesn't.
func TestCacheKeepsSlotsForIssuersWithKeys(t *testing.T) {
	f := newFakeFetcher()
	outside := DefaultFetchSlots - reserveSlots
	f.gate, f.started = make(chan struct{}), make(chan struct{}, outside+1)
	c, _ := testCache(f, DefaultFetchSlots)
	done := make(chan Outcome, outside+2)
	for i := range outside {
		go func() {
			done <- c.Obtain(context.Background(), fmt.Sprintf("slow-%d", i/2), Source{ExplicitURL: fmt.Sprintf("https://slow%d.example.com/keys", i)})
		}()
	}
	for range outside {
		select {
		case <-f.started:
		case <-time.After(5 * time.Second):
			close(f.gate)
			t.Fatal("a fetch never started")
		}
	}
	go func() {
		done <- c.Obtain(context.Background(), "new", Source{ExplicitURL: "https://new.example.com/keys"})
	}()
	select {
	case o := <-done:
		if !o.Busy {
			close(f.gate)
			t.Fatalf("a new issuer's fetch past the slots outside the reserve: %+v, want Busy", o)
		}
	case <-f.started:
		close(f.gate)
		t.Fatal("a new issuer's fetch took a reserved slot")
	case <-time.After(5 * time.Second):
		close(f.gate)
		t.Fatal("a new issuer's fetch waited")
	}
	go func() {
		done <- c.Obtain(context.Background(), "refresh", Source{ExplicitURL: jwksURL, HeldJWKSURI: jwksURL})
	}()
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		close(f.gate)
		t.Fatal("an issuer with keys was refused a reserved slot")
	}
	close(f.gate)
	for range outside + 1 {
		<-done
	}
}

// A new issuer's fetch leaves the reserve of its host's tokens. An issuer with keys from a URL may use the reserve to
// refresh it, but not to fetch a key set URL its discovery document now names instead.
func TestCacheKeepsHostTokensForIssuersWithKeys(t *testing.T) {
	c, _ := testCache(newFakeFetcher(), hostBurst+10)
	for i := range hostBurst - reserveHostTokens {
		if o := c.Obtain(context.Background(), fmt.Sprintf("project-%d", i), Source{ExplicitURL: fmt.Sprintf("https://keys.example.com/%d/jwks", i)}); o.Busy {
			t.Fatalf("issuer %d held with more than the reserve left", i)
		}
	}
	if o := c.Obtain(context.Background(), "new", Source{ExplicitURL: "https://keys.example.com/new/jwks"}); !o.Busy {
		t.Fatalf("a new issuer's fetch took the reserve: %+v", o)
	}
	moved := Source{IssuerURI: "https://idp.example.com", HeldJWKSURI: "https://keys.example.com/old/jwks"}
	if o := c.Obtain(context.Background(), "moved", moved); !o.Busy {
		t.Fatalf("a key set URL the issuer's keys didn't come from took the reserve: %+v", o)
	}
	if o := c.Obtain(context.Background(), "refresh", Source{ExplicitURL: jwksURL, HeldJWKSURI: jwksURL}); o.Busy || o.Err != nil {
		t.Fatalf("an issuer with keys from its URL was refused the reserve: %+v", o)
	}
}
