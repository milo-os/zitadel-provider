package sessions

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const (
	testAbsolute = 720 * time.Hour
	testIdle     = 336 * time.Hour
)

// eventLog serves events like admin.ListEvents: created strictly after from,
// oldest first, at most limit.
type eventLog struct {
	events []zitadel.OIDCSessionEvent
	err    error
	// failCall, when above zero, makes that call (1-based) fail.
	failCall int
	froms    []time.Time
}

func (l *eventLog) ListOIDCSessionEvents(_ context.Context, from time.Time, limit uint32) ([]zitadel.OIDCSessionEvent, error) {
	l.froms = append(l.froms, from)
	if l.err != nil {
		return nil, l.err
	}
	if l.failCall == len(l.froms) {
		return nil, errors.New("connection reset")
	}
	sorted := append([]zitadel.OIDCSessionEvent(nil), l.events...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].CreatedAt.Before(sorted[j].CreatedAt) })
	var out []zitadel.OIDCSessionEvent
	for _, ev := range sorted {
		if ev.CreatedAt.After(from) && uint32(len(out)) < limit {
			out = append(out, ev)
		}
	}
	return out, nil
}

func signIn(oidcID, sessionID string, at time.Time) []zitadel.OIDCSessionEvent {
	return []zitadel.OIDCSessionEvent{
		{Type: zitadel.OIDCSessionAdded, OIDCSessionID: oidcID, SessionID: sessionID, CreatedAt: at},
		{Type: zitadel.RefreshTokenAdded, OIDCSessionID: oidcID, CreatedAt: at, Lifetime: testAbsolute, IdleLifetime: testIdle},
	}
}

func renew(oidcID string, at time.Time) zitadel.OIDCSessionEvent {
	return zitadel.OIDCSessionEvent{Type: zitadel.RefreshTokenRenewed, OIDCSessionID: oidcID, CreatedAt: at, IdleLifetime: testIdle}
}

func revoke(oidcID string, at time.Time) zitadel.OIDCSessionEvent {
	return zitadel.OIDCSessionEvent{Type: zitadel.RefreshTokenRevoked, OIDCSessionID: oidcID, CreatedAt: at}
}

func syncedIndex(t *testing.T, events ...zitadel.OIDCSessionEvent) *RefreshIndex {
	t.Helper()
	x := NewRefreshIndex(&eventLog{events: events}, 0, 0)
	x.now = func() time.Time { return testNow }
	if err := x.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error: %v", err)
	}
	return x
}

func TestRefreshIndexLookup(t *testing.T) {
	signedIn := testNow.Add(-20 * 24 * time.Hour)
	tests := []struct {
		name      string
		events    []zitadel.OIDCSessionEvent
		wantUntil time.Time
		wantLast  time.Time
		wantOK    bool
	}{
		{
			name:      "fresh sign-in lasts until the idle end",
			events:    signIn("V2_a", "s-1", testNow.Add(-time.Hour)),
			wantUntil: testNow.Add(-time.Hour).Add(testIdle),
			wantLast:  testNow.Add(-time.Hour),
			wantOK:    true,
		},
		{
			name:      "renewal moves the idle end and the last use",
			events:    append(signIn("V2_a", "s-1", signedIn), renew("V2_a", testNow.Add(-2*time.Hour))),
			wantUntil: signedIn.Add(testAbsolute),
			wantLast:  testNow.Add(-2 * time.Hour),
			wantOK:    true,
		},
		{
			name:      "renewal never passes the absolute end",
			events:    append(signIn("V2_a", "s-1", testNow.Add(-29*24*time.Hour)), renew("V2_a", testNow.Add(-time.Hour))),
			wantUntil: testNow.Add(-29 * 24 * time.Hour).Add(testAbsolute),
			wantLast:  testNow.Add(-time.Hour),
			wantOK:    true,
		},
		{
			name:   "revoked token is dropped",
			events: append(signIn("V2_a", "s-1", testNow.Add(-time.Hour)), revoke("V2_a", testNow.Add(-time.Minute))),
			wantOK: false,
		},
		{
			name:   "idle token is dropped",
			events: signIn("V2_a", "s-1", testNow.Add(-15*24*time.Hour)),
			wantOK: false,
		},
		{
			name: "latest working token of the sign-in wins",
			events: append(append(signIn("V2_a", "s-1", testNow.Add(-10*24*time.Hour)),
				signIn("V2_b", "s-1", testNow.Add(-time.Hour))...), revoke("V2_b", testNow.Add(-time.Minute))),
			wantUntil: testNow.Add(-10 * 24 * time.Hour).Add(testIdle),
			wantLast:  testNow.Add(-10 * 24 * time.Hour),
			wantOK:    true,
		},
		{
			name:   "unknown session",
			events: signIn("V2_a", "s-other", testNow.Add(-time.Hour)),
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := syncedIndex(t, tt.events...)
			until, last, ok := x.Lookup("s-1", testNow)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !until.Equal(tt.wantUntil) || !last.Equal(tt.wantLast) {
				t.Fatalf("Lookup() = (%v, %v), want (%v, %v)", until, last, tt.wantUntil, tt.wantLast)
			}
		})
	}
}

func TestRefreshIndexRevokeIsNotAUse(t *testing.T) {
	events := append(signIn("V2_a", "s-1", testNow.Add(-2*time.Hour)), signIn("V2_b", "s-1", testNow.Add(-time.Hour))...)
	events = append(events, revoke("V2_b", testNow.Add(-time.Minute)))
	x := syncedIndex(t, events...)
	_, last, ok := x.Lookup("s-1", testNow)
	if !ok || !last.Equal(testNow.Add(-2*time.Hour)) {
		t.Fatalf("last use = %v (ok %v), want the remaining token's sign-in", last, ok)
	}
}

func TestRefreshIndexApplyIsOrderFreeAndIdempotent(t *testing.T) {
	events := append(signIn("V2_a", "s-1", testNow.Add(-3*24*time.Hour)), renew("V2_a", testNow.Add(-time.Hour)), renew("V2_a", testNow.Add(-2*24*time.Hour)))
	want := syncedIndex(t, events...)
	wantUntil, wantLast, _ := want.Lookup("s-1", testNow)

	reversed := make([]zitadel.OIDCSessionEvent, len(events))
	for i, ev := range events {
		reversed[len(events)-1-i] = ev
	}
	x := NewRefreshIndex(&eventLog{}, 0, 0)
	x.now = func() time.Time { return testNow }
	x.apply(reversed)
	x.apply(events)
	if err := x.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	until, last, ok := x.Lookup("s-1", testNow)
	if !ok || !until.Equal(wantUntil) || !last.Equal(wantLast) {
		t.Fatalf("Lookup() = (%v, %v, %v), want (%v, %v, true)", until, last, ok, wantUntil, wantLast)
	}
}

func TestRefreshIndexNotReadyUntilFirstRead(t *testing.T) {
	log := &eventLog{events: signIn("V2_a", "s-1", testNow.Add(-time.Hour)), err: errors.New("permission denied")}
	x := NewRefreshIndex(log, 0, 0)
	x.now = func() time.Time { return testNow }
	if err := x.Sync(context.Background()); err == nil {
		t.Fatal("Sync() error = nil, want the read error")
	}
	if _, _, ok := x.Lookup("s-1", testNow); ok {
		t.Fatal("Lookup() ok before a successful read")
	}
	log.err = nil
	if err := x.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := x.Lookup("s-1", testNow); !ok {
		t.Fatal("Lookup() not ok after a successful read")
	}
}

func TestRefreshIndexReadsWindowThenPollsWithOverlap(t *testing.T) {
	log := &eventLog{events: signIn("V2_a", "s-1", testNow.Add(-time.Hour))}
	x := NewRefreshIndex(log, 0, 0)
	x.now = func() time.Time { return testNow }
	for i := 0; i < 2; i++ {
		if err := x.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !log.froms[0].Equal(testNow.Add(-DefaultRefreshIndexLookback)) {
		t.Fatalf("first read from %v, want the lookback start", log.froms[0])
	}
	if want := testNow.Add(-time.Hour).Add(-refreshIndexOverlap); !log.froms[1].Equal(want) {
		t.Fatalf("second read from %v, want %v", log.froms[1], want)
	}
}

func TestRefreshIndexPagesThroughEvents(t *testing.T) {
	var events []zitadel.OIDCSessionEvent
	start := testNow.Add(-10 * time.Hour)
	for i := 0; i < refreshIndexPageSize+5; i++ {
		events = append(events, renew("V2_a", start.Add(time.Duration(i)*time.Second)))
	}
	events = append(events, signIn("V2_a", "s-1", start.Add(-time.Second))...)
	x := syncedIndex(t, events...)
	_, last, ok := x.Lookup("s-1", testNow)
	if want := start.Add(time.Duration(refreshIndexPageSize+4) * time.Second); !ok || !last.Equal(want) {
		t.Fatalf("last use = %v (ok %v), want the last event of the second page %v", last, ok, want)
	}
}

func TestRefreshIndexStepsPastAFullPageWithOneDate(t *testing.T) {
	at := testNow.Add(-time.Hour)
	var events []zitadel.OIDCSessionEvent
	for i := 0; i < refreshIndexPageSize; i++ {
		events = append(events, renew("V2_a", at))
	}
	x := NewRefreshIndex(&eventLog{events: events}, 0, 0)
	x.now = func() time.Time { return testNow }
	done := make(chan error, 1)
	go func() { done <- x.Sync(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Sync() kept reading the same page")
	}
}

func TestRefreshIndexNotReadyAfterAPartialRead(t *testing.T) {
	var events []zitadel.OIDCSessionEvent
	events = append(events, signIn("V2_a", "s-1", testNow.Add(-2*time.Hour))...)
	for i := 0; i < refreshIndexPageSize; i++ {
		events = append(events, renew("V2_a", testNow.Add(-time.Hour).Add(time.Duration(i)*time.Millisecond)))
	}
	x := NewRefreshIndex(&eventLog{events: events, failCall: 2}, 0, 0)
	x.now = func() time.Time { return testNow }
	if err := x.Sync(context.Background()); err == nil {
		t.Fatal("Sync() error = nil, want the second page's error")
	}
	if _, _, ok := x.Lookup("s-1", testNow); ok {
		t.Fatal("Lookup() ok after a read that stopped partway")
	}
}

func TestRefreshIndexDropsEntriesWithoutATokenAfterTheLookback(t *testing.T) {
	x := syncedIndex(t)
	x.apply([]zitadel.OIDCSessionEvent{
		{Type: zitadel.OIDCSessionAdded, OIDCSessionID: "V2_old", SessionID: "s-old", CreatedAt: testNow.Add(-DefaultRefreshIndexLookback - time.Hour)},
		{Type: zitadel.OIDCSessionAdded, OIDCSessionID: "V2_new", SessionID: "s-new", CreatedAt: testNow.Add(-time.Hour)},
	})
	if err := x.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := x.oidc["V2_old"]; ok {
		t.Fatal("entry older than the lookback window was kept")
	}
	if _, ok := x.bySession["s-old"]; ok {
		t.Fatal("sign-in session of a dropped entry was kept")
	}
	if _, ok := x.oidc["V2_new"]; !ok {
		t.Fatal("recent entry without a refresh token was dropped")
	}
}

func TestRefreshIndexReadsEventsSharingADateAcrossAPage(t *testing.T) {
	// The page ends on a renewal, and the revoke written with the same date
	// falls on the next page.
	shared := testNow.Add(-time.Minute)
	events := signIn("V2_a", "s-1", testNow.Add(-2*time.Hour))
	for i := len(events); i < refreshIndexPageSize-1; i++ {
		events = append(events, renew("V2_a", testNow.Add(-time.Hour).Add(time.Duration(i)*time.Millisecond)))
	}
	events = append(events, renew("V2_a", shared), revoke("V2_a", shared))
	x := syncedIndex(t, events...)
	if _, _, ok := x.Lookup("s-1", testNow); ok {
		t.Fatal("Lookup() ok: the revoke on the next page was missed")
	}
}
