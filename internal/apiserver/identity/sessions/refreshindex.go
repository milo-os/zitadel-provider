package sessions

import (
	"context"
	"sync"
	"time"

	"k8s.io/klog/v2"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const (
	// DefaultRefreshIndexLookback is how far back the index reads events on
	// start. It matches Zitadel's default absolute refresh token lifetime of
	// 90 days, the longest a token can work unless the instance raises it, so
	// every token that can still work was issued inside it.
	DefaultRefreshIndexLookback = 90 * 24 * time.Hour

	// DefaultRefreshIndexPollInterval is how often the index reads new events.
	DefaultRefreshIndexPollInterval = 30 * time.Second

	// refreshIndexOverlap is how far before the last event seen each poll
	// starts, so an event committed late with an earlier date is still read.
	refreshIndexOverlap = time.Minute

	refreshIndexPageSize = 1000
)

// OIDCSessionEventLister reads oidc_session events created strictly after
// from, oldest first.
type OIDCSessionEventLister interface {
	ListOIDCSessionEvents(ctx context.Context, from time.Time, limit uint32) ([]zitadel.OIDCSessionEvent, error)
}

// RefreshLookup reports what the refresh tokens of a sign-in session allow.
type RefreshLookup interface {
	// Lookup returns the latest time a working refresh token of the session
	// lasts until (zero when none works) and the last time one of its tokens
	// was issued or renewed. ok is false when the index knows nothing about
	// the session or is not ready yet.
	Lookup(sessionID string, now time.Time) (signedInUntil, lastUsed time.Time, ok bool)
}

// oidcEntry is the refresh token state of one OIDC session.
type oidcEntry struct {
	sessionID string
	// absoluteEnd and idleEnd stay zero until refresh_token.added is seen.
	absoluteEnd time.Time
	idleEnd     time.Time
	revoked     bool
	// lastUsed is the time of the latest event. A revoked entry is pruned
	// at the end of the same Sync, so a revoke never shows as a use.
	lastUsed time.Time
}

// liveUntil is when the refresh token stops working, or zero if it already
// has or its lifetime is unknown. Zitadel refuses a refresh token once either
// its absolute or its idle end has passed, or after it is revoked.
func (e *oidcEntry) liveUntil(now time.Time) time.Time {
	if e.revoked || e.absoluteEnd.IsZero() || e.idleEnd.IsZero() {
		return time.Time{}
	}
	end := e.absoluteEnd
	if e.idleEnd.Before(end) {
		end = e.idleEnd
	}
	if !end.After(now) {
		return time.Time{}
	}
	return end
}

func (e *oidcEntry) extendIdle(at time.Time, idle time.Duration) {
	if idle <= 0 {
		return
	}
	if end := at.Add(idle); end.After(e.idleEnd) {
		e.idleEnd = end
	}
}

// RefreshIndex maps sign-in sessions to the refresh tokens issued for them,
// built from Zitadel's oidc_session events. It is safe for concurrent use.
type RefreshIndex struct {
	src          OIDCSessionEventLister
	lookback     time.Duration
	pollInterval time.Duration
	now          func() time.Time

	mu        sync.RWMutex
	ready     bool
	cursor    time.Time
	oidc      map[string]*oidcEntry
	bySession map[string]map[string]struct{}
}

// NewRefreshIndex builds an empty index. Zero durations take the defaults.
func NewRefreshIndex(src OIDCSessionEventLister, lookback, pollInterval time.Duration) *RefreshIndex {
	if lookback <= 0 {
		lookback = DefaultRefreshIndexLookback
	}
	if pollInterval <= 0 {
		pollInterval = DefaultRefreshIndexPollInterval
	}
	return &RefreshIndex{
		src:          src,
		lookback:     lookback,
		pollInterval: pollInterval,
		now:          time.Now,
		oidc:         map[string]*oidcEntry{},
		bySession:    map[string]map[string]struct{}{},
	}
}

// Lookup implements RefreshLookup.
func (x *RefreshIndex) Lookup(sessionID string, now time.Time) (signedInUntil, lastUsed time.Time, ok bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if !x.ready {
		return time.Time{}, time.Time{}, false
	}
	ids := x.bySession[sessionID]
	if len(ids) == 0 {
		return time.Time{}, time.Time{}, false
	}
	for id := range ids {
		e := x.oidc[id]
		if until := e.liveUntil(now); until.After(signedInUntil) {
			signedInUntil = until
		}
		if e.lastUsed.After(lastUsed) {
			lastUsed = e.lastUsed
		}
	}
	return signedInUntil, lastUsed, true
}

// Run reads the lookback window, then polls for new events until ctx ends.
// A failed read is logged and retried on the next poll. Until the first full
// read succeeds, Lookup reports nothing and sessions keep Zitadel's values.
func (x *RefreshIndex) Run(ctx context.Context) {
	failing := false
	ticker := time.NewTicker(x.pollInterval)
	defer ticker.Stop()
	for {
		err := x.Sync(ctx)
		switch {
		case err != nil && !failing:
			klog.ErrorS(err, "Could not read refresh token events; sessions keep Zitadel's expiry until a read succeeds")
			failing = true
		case err == nil && failing:
			klog.InfoS("Reading refresh token events again")
			failing = false
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sync reads every event since the last one seen (or the whole lookback
// window on the first call), applies them and drops ended entries.
func (x *RefreshIndex) Sync(ctx context.Context) error {
	now := x.now()
	x.mu.RLock()
	from := x.cursor.Add(-refreshIndexOverlap)
	if x.cursor.IsZero() {
		from = now.Add(-x.lookback)
	}
	x.mu.RUnlock()

	latest := from
	for {
		events, err := x.src.ListOIDCSessionEvents(ctx, from, refreshIndexPageSize)
		if err != nil {
			return err
		}
		x.apply(events)
		for _, ev := range events {
			if ev.CreatedAt.After(latest) {
				latest = ev.CreatedAt
			}
		}
		if len(events) < refreshIndexPageSize {
			break
		}
		// Zitadel returns events strictly after from, and the events of one
		// command share a creation date, so the next page starts just before
		// the last date read. Events at that date come back again, which
		// apply ignores.
		last := events[len(events)-1].CreatedAt
		next := last.Add(-time.Microsecond)
		if !next.After(from) {
			// More than a page of events share one creation date. Step past
			// it rather than reading the same page forever.
			klog.InfoS("Skipping events past a full page that share one creation date", "createdAt", last)
			next = last
		}
		from = next
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	if latest.After(x.cursor) {
		x.cursor = latest
	}
	x.pruneLocked(now)
	if !x.ready {
		x.ready = true
		klog.InfoS("Refresh token index ready", "oidcSessions", len(x.oidc), "signInSessions", len(x.bySession))
	}
	return nil
}

// apply folds events into the index. Applying an event again, or events in a
// different order, gives the same state.
func (x *RefreshIndex) apply(events []zitadel.OIDCSessionEvent) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, ev := range events {
		if ev.OIDCSessionID == "" {
			continue
		}
		e := x.oidc[ev.OIDCSessionID]
		if e == nil {
			e = &oidcEntry{}
			x.oidc[ev.OIDCSessionID] = e
		}
		if ev.CreatedAt.After(e.lastUsed) {
			e.lastUsed = ev.CreatedAt
		}
		switch ev.Type {
		case zitadel.OIDCSessionAdded:
			x.linkLocked(ev.OIDCSessionID, ev.SessionID, e)
		case zitadel.RefreshTokenAdded:
			if ev.Lifetime > 0 {
				e.absoluteEnd = ev.CreatedAt.Add(ev.Lifetime)
			}
			e.extendIdle(ev.CreatedAt, ev.IdleLifetime)
		case zitadel.RefreshTokenRenewed:
			e.extendIdle(ev.CreatedAt, ev.IdleLifetime)
		case zitadel.RefreshTokenRevoked:
			e.revoked = true
		}
	}
}

func (x *RefreshIndex) linkLocked(oidcSessionID, sessionID string, e *oidcEntry) {
	if sessionID == "" || e.sessionID != "" {
		return
	}
	e.sessionID = sessionID
	ids := x.bySession[sessionID]
	if ids == nil {
		ids = map[string]struct{}{}
		x.bySession[sessionID] = ids
	}
	ids[oidcSessionID] = struct{}{}
}

// pruneLocked drops OIDC sessions that can no longer matter: a refresh token
// that stopped working, or an entry without one whose last event is older
// than the lookback window.
func (x *RefreshIndex) pruneLocked(now time.Time) {
	for id, e := range x.oidc {
		ended := e.revoked || (!e.absoluteEnd.IsZero() && e.liveUntil(now).IsZero())
		stale := e.absoluteEnd.IsZero() && now.Sub(e.lastUsed) > x.lookback
		if !ended && !stale {
			continue
		}
		delete(x.oidc, id)
		if ids := x.bySession[e.sessionID]; ids != nil {
			delete(ids, id)
			if len(ids) == 0 {
				delete(x.bySession, e.sessionID)
			}
		}
	}
}
