package keyset

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.miloapis.com/auth-provider-zitadel/internal/workloadidentity/fetch"
	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// The fetch schedule. A key set stays fresh for its max-age, clamped to between minFreshness and maxFreshness, or
// for defaultFreshness when it names none, each with jitter of up to a tenth either way. A failing URL is retried
// after minBackoff, doubling up to maxBackoff.
const (
	minFreshness     = 5 * time.Minute
	maxFreshness     = time.Hour
	defaultFreshness = 15 * time.Minute
	minBackoff       = time.Minute
	maxBackoff       = 15 * time.Minute

	// DefaultFetchSlots bounds the fetches in flight at once, across every project.
	DefaultFetchSlots = 10
	// projectSlots is the most fetches one project may have in flight, so one project's slow servers can't hold every
	// slot while others wait.
	projectSlots = 3
	// reserveSlots and reserveHostTokens are kept back for issuers that already have keys: a fetch for any other
	// issuer must leave that many of the slots and of its host's tokens, so many projects naming new URLs can't hold
	// back the refreshes that keep existing issuers' keys current.
	reserveSlots      = 2
	reserveHostTokens = hostBurst / 4
	// busyRetry is when to look again at a URL another reconcile is fetching, or when every slot is taken.
	busyRetry = 5 * time.Second
	// idleEntry is how long an entry no reconcile reads is kept: URLs are chosen by customers, and a live issuer is
	// read at least every recheckInterval, so only a reconcile delayed that long loses its last document. maxEntries
	// bounds the rest.
	idleEntry = time.Hour
	// maxEntries bounds the cache (each entry holds at most a key set's 32 KiB): past it, the least recently read
	// entries not being fetched are dropped, so edits that keep naming new URLs can't grow it without bound.
	maxEntries = 2048
)

// fetchLog records each failed attempt, once, for operators: its stage and a category finer than status gives. Never the
// URL or its host, which are a project's, nor the error's own text, which can hold both, an address or what a server
// sent. A fetch serves every issuer with its URL, so the reconcile that reads it logs which issuer, and why.
var fetchLog = logf.Log.WithName("workloadidentityissuer-fetch")

// errReadPanicked stands for a panic while a response was read. The panic's value may quote the response.
var errReadPanicked = errors.New("reading the response panicked")

// fetcher is what the cache needs from *fetch.Fetcher.
type fetcher interface {
	Discovery(ctx context.Context, issuerURI, etag string) (string, fetch.Result, error)
	KeySet(ctx context.Context, jwksURI, etag string) (fetch.Result, error)
}

// Source is where an issuer's key set comes from: its discovery document, or ExplicitURL when set.
type Source struct {
	IssuerURI   string
	ExplicitURL string
	// HeldJWKSURI is the key set URL the issuer's status already has usable keys from, fetched from this same source;
	// empty when it has none. Its fetches, and its discovery document's, may use the reserve.
	HeldJWKSURI string
}

// Outcome is what the cache knows of one issuer's key set. Its times are in whole seconds, as status holds them, so
// a reconcile that fetched nothing writes nothing.
type Outcome struct {
	// JWKSURI is the key set's URL; empty when discovery has not named one.
	JWKSURI string
	// Document is the key set last fetched from JWKSURI; empty when none has been.
	Document string
	// FetchedAt is the last successful fetch of the key set, a 304 included.
	FetchedAt time.Time
	// AttemptAt is the last attempt to fetch the discovery document or the key set.
	AttemptAt time.Time
	// Err is the latest attempt's failure; nil after a success. Reason is its status reason.
	Err    error
	Reason string
	// Busy says nothing is known yet, because another reconcile is fetching the URL or every slot is taken.
	Busy bool
	// Next is when the issuer should be looked at again.
	Next time.Duration
}

// Cache fetches key sets for every project's issuers, keyed by URL, so issuers sharing a URL share its fetches.
// A reconcile never waits on another's fetch or on a free slot: it uses what the cache already has, or is told to
// look again shortly. It is safe for concurrent use.
type Cache struct {
	f      fetcher
	now    func() time.Time
	jitter func(time.Duration) time.Duration
	slots  chan struct{}
	// fresh bounds the fetches outside the reserve, below slots; one is taken first, so the reserve can't be raced away.
	fresh chan struct{}
	// maxEntries is the cache's target size.
	maxEntries int
	// hosts bounds the fetches to each URL host, across every project; shares bounds each project's fetches to each.
	hosts  hostLimits
	shares hostLimits
	// projects counts each project's fetches in flight; projectMu guards it.
	projectMu sync.Mutex
	projects  map[string]int

	mu        sync.Mutex
	entries   map[string]*entry
	evictedAt time.Time
}

// NewCache returns a cache that fetches with f, at most slots at a time.
func NewCache(f fetcher, slots int) *Cache {
	if slots <= 0 {
		slots = DefaultFetchSlots
	}
	return &Cache{
		f:          f,
		now:        time.Now,
		jitter:     func(d time.Duration) time.Duration { return time.Duration(float64(d) * (0.9 + 0.2*rand.Float64())) },
		slots:      make(chan struct{}, slots),
		fresh:      make(chan struct{}, max(1, slots-reserveSlots)),
		maxEntries: maxEntries,
		entries:    map[string]*entry{},
		projects:   map[string]int{},
		shares:     hostLimits{inFlight: projectSlots, burst: shareBurst, refill: shareRefill},
	}
}

// entry is one URL's state. Its lock is never held during a fetch.
type entry struct {
	url        string // the cache's key: the stage, "discovery" or "keys", a space, and the URL
	mu         sync.Mutex
	fetching   bool
	value      string // a discovery document's jwks_uri, or a key set
	etag       string
	fetchedAt  time.Time
	freshUntil time.Time
	attemptAt  time.Time
	err        error
	failures   int
	retryAt    time.Time
	usedAt     time.Time
}

// state is a copy of an entry's fields, and whether it was too busy to say anything.
type state struct {
	value     string
	fetchedAt time.Time
	attemptAt time.Time
	err       error
	busy      bool
	next      time.Duration
}

// Obtain returns what the cache knows of src's key set, fetching what is due.
// The fetch is charged to project, the project whose issuer asked.
func (c *Cache) Obtain(ctx context.Context, project string, src Source) Outcome {
	now := c.now()
	c.evict(now)
	var out Outcome
	jwksURI := src.ExplicitURL
	if jwksURI == "" {
		d := c.refresh(ctx, c.entry("discovery "+src.IssuerURI, now), project, hostOf(src.IssuerURI), src.HeldJWKSURI != "", now, func(ctx context.Context, etag string) (string, fetch.Result, error) {
			return c.f.Discovery(ctx, src.IssuerURI, etag)
		})
		if d.busy {
			return Outcome{Busy: true, Next: d.next}
		}
		out.AttemptAt, out.Next = d.attemptAt, d.next
		if d.err == nil && d.value == "" {
			d.err = errors.New("the discovery document named no jwks_uri")
		}
		if d.err != nil {
			// No key set is fetched while discovery fails: the issuer's own document must name it.
			out.Err, out.Reason = d.err, iamv1alpha1.WorkloadIdentityIssuerDiscoveryFailedReason
			if errors.Is(d.err, fetch.ErrIssuerMismatch) {
				out.Reason = iamv1alpha1.WorkloadIdentityIssuerDiscoveryIssuerMismatchReason
			}
			return out
		}
		jwksURI = d.value
	}
	// The key set's fetch uses the reserve only for the URL the issuer's keys came from, not one a document names anew.
	k := c.refresh(ctx, c.entry("keys "+jwksURI, now), project, hostOf(jwksURI), src.HeldJWKSURI != "" && src.HeldJWKSURI == jwksURI, now, func(ctx context.Context, etag string) (string, fetch.Result, error) {
		r, err := c.f.KeySet(ctx, jwksURI, etag)
		return string(r.Body), r, err
	})
	if k.busy {
		return Outcome{Busy: true, Next: k.next}
	}
	out.JWKSURI, out.Document, out.FetchedAt = jwksURI, k.value, k.fetchedAt
	if k.attemptAt.After(out.AttemptAt) {
		out.AttemptAt = k.attemptAt
	}
	if out.Next == 0 || k.next < out.Next {
		out.Next = k.next
	}
	if k.err != nil {
		out.Err, out.Reason = k.err, iamv1alpha1.WorkloadIdentityIssuerKeySetFetchFailedReason
	}
	return out
}

func (c *Cache) entry(key string, now time.Time) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		e = &entry{url: key}
		c.entries[key] = e
	}
	e.mu.Lock()
	e.usedAt = now
	e.mu.Unlock()
	return e
}

// evict drops entries no reconcile has read for idleEntry, at most once a minute.
func (c *Cache) evict(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.evictedAt) < time.Minute && len(c.entries) <= c.maxEntries {
		return
	}
	c.evictedAt = now
	c.hosts.evict(now)
	c.shares.evict(now)
	type idle struct {
		key    string
		usedAt time.Time
	}
	var kept []idle
	for key, e := range c.entries {
		e.mu.Lock()
		fetching, usedAt := e.fetching, e.usedAt
		e.mu.Unlock()
		switch {
		case fetching:
		case now.Sub(usedAt) > idleEntry:
			delete(c.entries, key)
		default:
			kept = append(kept, idle{key, usedAt})
		}
	}
	if len(c.entries) <= c.maxEntries {
		return
	}
	// Still over the cap: drop the least recently read entries not being fetched.
	slices.SortFunc(kept, func(a, b idle) int { return a.usedAt.Compare(b.usedAt) })
	for _, k := range kept[:min(len(kept), len(c.entries)-c.maxEntries)] {
		delete(c.entries, k.key)
	}
}

// takeProject reserves one of project's fetches in flight, if it has one left.
func (c *Cache) takeProject(project string) bool {
	c.projectMu.Lock()
	defer c.projectMu.Unlock()
	if c.projects[project] >= projectSlots {
		return false
	}
	c.projects[project]++
	return true
}

// projectDone releases a fetch takeProject reserved.
func (c *Cache) projectDone(project string) {
	c.projectMu.Lock()
	defer c.projectMu.Unlock()
	if c.projects[project]--; c.projects[project] <= 0 {
		delete(c.projects, project)
	}
}

// refresh fetches e's URL when it is due, a slot is free and its host is within both the project's share and the
// per-host limit, and returns e's state. Unless held says the issuer already has keys from this URL's source, the
// fetch must also leave the reserve. A value already held is kept across failures and 304s.
func (c *Cache) refresh(ctx context.Context, e *entry, project, host string, held bool, now time.Time,
	get func(ctx context.Context, etag string) (string, fetch.Result, error)) state {
	e.mu.Lock()
	due := !e.fetching && (e.attemptAt.IsZero() ||
		(e.err == nil && !now.Before(e.freshUntil)) || (e.err != nil && !now.Before(e.retryAt)))
	if !due {
		defer e.mu.Unlock()
		if e.fetching && e.attemptAt.IsZero() {
			return state{busy: true, next: busyRetry}
		}
		s := e.snapshot(now)
		if e.fetching {
			s.next = busyRetry
		}
		return s
	}
	// waiting is e's state when it can't be fetched now: busy if nothing is known yet, otherwise what it holds.
	waiting := func(next time.Duration) state {
		defer e.mu.Unlock()
		if e.attemptAt.IsZero() {
			return state{busy: true, next: next}
		}
		s := e.snapshot(now)
		s.next = next
		return s
	}
	spare := 0.0
	if !held {
		select {
		case c.fresh <- struct{}{}:
		default:
			return waiting(busyRetry)
		}
		spare = reserveHostTokens
	}
	release := func() {
		<-c.slots
		if !held {
			<-c.fresh
		}
	}
	select {
	case c.slots <- struct{}{}:
	default:
		if !held {
			<-c.fresh
		}
		return waiting(busyRetry)
	}
	if !c.takeProject(project) {
		release()
		return waiting(busyRetry)
	}
	share := project + "\x00" + host
	if ok, wait := c.shares.take(share, now); !ok {
		release()
		c.projectDone(project)
		return waiting(wait)
	}
	if ok, wait := c.hosts.takeSparing(host, now, spare); !ok {
		c.shares.giveBack(share)
		release()
		c.projectDone(project)
		return waiting(wait)
	}
	e.fetching = true
	etag := e.etag
	e.mu.Unlock()

	value, r, err := func() (value string, r fetch.Result, err error) {
		// The slot and the in-flight counts come back however the fetch ends: a panic reading a customer's document
		// becomes that URL's failure, rather than a slot lost for good and a URL never fetched again.
		defer func() {
			release()
			c.hosts.done(host)
			c.shares.done(share)
			c.projectDone(project)
			if p := recover(); p != nil {
				fetchLog.Info("reading a response panicked", "type", fmt.Sprintf("%T", p), "stack", string(debug.Stack()))
				err = errReadPanicked
			}
		}()
		return get(ctx, etag)
	}()
	at := c.now().Truncate(time.Second)

	e.mu.Lock()
	defer e.mu.Unlock()
	e.fetching, e.attemptAt = false, at
	if err != nil {
		stage, _, _ := strings.Cut(e.url, " ")
		category, message := describeFailure(err)
		fetchLog.Info("a key fetch failed", "stage", stage, "category", category, "message", message, "failures", e.failures+1)
		e.err = err
		e.failures++
		e.retryAt = at.Add(backoff(e.failures))
		return e.snapshot(at)
	}
	e.err, e.failures = nil, 0
	if !r.NotModified {
		e.value = value
	}
	if r.ETag != "" || !r.NotModified {
		e.etag = r.ETag
	}
	e.fetchedAt = at
	e.freshUntil = at.Add(c.jitter(freshness(r.MaxAge)))
	return e.snapshot(at)
}

// snapshot copies e's fields; e.mu is held.
func (e *entry) snapshot(now time.Time) state {
	s := state{value: e.value, fetchedAt: e.fetchedAt, attemptAt: e.attemptAt, err: e.err}
	until := e.freshUntil
	if e.err != nil {
		until = e.retryAt
	}
	s.next = max(until.Sub(now), time.Second)
	return s
}

// freshness clamps a key set's max-age to the schedule; zero means it named none.
func freshness(maxAge time.Duration) time.Duration {
	if maxAge == 0 {
		return defaultFreshness
	}
	return min(max(maxAge, minFreshness), maxFreshness)
}

// backoff is the wait before the next attempt after failures consecutive failures.
func backoff(failures int) time.Duration {
	if failures > 5 {
		failures = 5
	}
	return min(minBackoff<<(failures-1), maxBackoff)
}
