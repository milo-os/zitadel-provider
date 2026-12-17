package webhook

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

// fakeSessionLinks answers the event reads from maps and counts calls: links
// for LoginSessionIDOfOIDCSession, terminated for SessionTerminated.
type fakeSessionLinks struct {
	mu         sync.Mutex
	links      map[string]string
	err        error
	calls      int
	terminated map[string]bool
	termErr    error
	termCalls  int
}

func (f *fakeSessionLinks) SessionTerminated(_ context.Context, sessionID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.termCalls++
	if f.termErr != nil {
		return false, f.termErr
	}
	return f.terminated[sessionID], nil
}

func (f *fakeSessionLinks) LoginSessionIDOfOIDCSession(_ context.Context, oidcSessionID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	id, ok := f.links[oidcSessionID]
	if !ok {
		return "", errors.New("no oidc_session.added event")
	}
	return id, nil
}

// fakeSessions answers GetSession: IDs in gone get NotFound, err fails every call.
type fakeSessions struct {
	mu    sync.Mutex
	gone  map[string]bool
	err   error
	calls int
}

func (f *fakeSessions) GetSession(_ context.Context, id string) (*zitadel.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if f.gone[id] {
		return nil, status.Error(codes.NotFound, "Errors.Session.NotFound")
	}
	return &zitadel.Session{ID: id}, nil
}

const (
	testOIDCSession = "V2_368400000000000001"
	testJTI         = testOIDCSession + "-at_368400000000000002"
	testLoginSess   = "368399999999999999"
)

func TestEndedSessionGuard(t *testing.T) {
	tests := []struct {
		name      string
		jti       string
		links     *fakeSessionLinks
		sessions  *fakeSessions
		wantEnded bool
	}{
		{
			name:      "deleted sign-in session",
			jti:       testJTI,
			links:     &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}, terminated: map[string]bool{testLoginSess: true}},
			sessions:  &fakeSessions{gone: map[string]bool{testLoginSess: true}},
			wantEnded: true,
		},
		{
			name:     "sign-in session still there",
			jti:      testJTI,
			links:    &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}},
			sessions: &fakeSessions{},
		},
		{
			name:     "token without a sign-in session, such as a machine token",
			jti:      testJTI,
			links:    &fakeSessionLinks{links: map[string]string{testOIDCSession: ""}},
			sessions: &fakeSessions{gone: map[string]bool{"": true}},
		},
		{
			name:     "link lookup fails",
			jti:      testJTI,
			links:    &fakeSessionLinks{err: status.Error(codes.PermissionDenied, "No matching permissions found")},
			sessions: &fakeSessions{gone: map[string]bool{testLoginSess: true}},
		},
		{
			name:     "session lookup fails with something other than NotFound",
			jti:      testJTI,
			links:    &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}},
			sessions: &fakeSessions{err: status.Error(codes.Unavailable, "zitadel down")},
		},
		{
			name:     "session missing without a terminate event, as after a lock or a rebuild",
			jti:      testJTI,
			links:    &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}},
			sessions: &fakeSessions{gone: map[string]bool{testLoginSess: true}},
		},
		{
			name:     "terminate event cannot be read",
			jti:      testJTI,
			links:    &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}, termErr: errors.New("zitadel down")},
			sessions: &fakeSessions{gone: map[string]bool{testLoginSess: true}},
		},
		{
			name:     "empty jti",
			jti:      "",
			links:    &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}},
			sessions: &fakeSessions{gone: map[string]bool{testLoginSess: true}},
		},
		{
			name:     "jti that does not name an OIDC session",
			jti:      "368400000000000002",
			links:    &fakeSessionLinks{links: map[string]string{"368400000000000002": testLoginSess}},
			sessions: &fakeSessions{gone: map[string]bool{testLoginSess: true}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewEndedSessionGuard(tt.links, tt.sessions)
			if got := g.Ended(context.Background(), tt.jti); got != tt.wantEnded {
				t.Errorf("Ended() = %v, want %v", got, tt.wantEnded)
			}
		})
	}
}

func TestEndedSessionGuardNilLetsEveryTokenThrough(t *testing.T) {
	var g *EndedSessionGuard
	if g.Ended(context.Background(), testJTI) {
		t.Error("a nil guard ended a session")
	}
}

func TestEndedSessionGuardRemembersTheLinkAndTheEnd(t *testing.T) {
	links := &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}, terminated: map[string]bool{testLoginSess: true}}
	sessions := &fakeSessions{gone: map[string]bool{testLoginSess: true}}
	g := NewEndedSessionGuard(links, sessions)

	for i := 0; i < 3; i++ {
		if !g.Ended(context.Background(), testJTI) {
			t.Fatalf("call %d: Ended() = false, want true", i)
		}
	}
	if links.calls != 1 || sessions.calls != 1 || links.termCalls != 1 {
		t.Errorf("lookups = %d links, %d sessions, %d terminate reads; want 1 each", links.calls, sessions.calls, links.termCalls)
	}
}

func TestEndedSessionGuardRechecksALiveSessionAfterTheTTL(t *testing.T) {
	links := &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}}
	sessions := &fakeSessions{gone: map[string]bool{}}
	g := NewEndedSessionGuard(links, sessions)
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }

	if g.Ended(context.Background(), testJTI) {
		t.Fatal("live session reported ended")
	}
	sessions.mu.Lock()
	sessions.gone[testLoginSess] = true
	sessions.mu.Unlock()
	links.mu.Lock()
	links.terminated = map[string]bool{testLoginSess: true}
	links.mu.Unlock()

	if g.Ended(context.Background(), testJTI) {
		t.Error("ended within the TTL; the live answer should still be cached")
	}
	now = now.Add(liveSessionTTL + time.Second)
	if !g.Ended(context.Background(), testJTI) {
		t.Error("not ended after the TTL")
	}
}

func TestEndedSessionGuardRetriesAFailedLinkLookup(t *testing.T) {
	links := &fakeSessionLinks{err: errors.New("temporary")}
	sessions := &fakeSessions{gone: map[string]bool{testLoginSess: true}}
	g := NewEndedSessionGuard(links, sessions)

	if g.Ended(context.Background(), testJTI) {
		t.Fatal("ended while the link lookup failed")
	}
	links.mu.Lock()
	links.err = nil
	links.links = map[string]string{testOIDCSession: testLoginSess}
	links.terminated = map[string]bool{testLoginSess: true}
	links.mu.Unlock()

	if !g.Ended(context.Background(), testJTI) {
		t.Error("a failed lookup was remembered; want a retry")
	}
}

func TestEndedSessionGuardPausesAfterARefusedLookup(t *testing.T) {
	links := &fakeSessionLinks{err: status.Error(codes.PermissionDenied, "No matching permissions found")}
	sessions := &fakeSessions{gone: map[string]bool{testLoginSess: true}}
	g := NewEndedSessionGuard(links, sessions)
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if g.Ended(context.Background(), testJTI) {
			t.Fatalf("call %d: ended while lookups are refused", i)
		}
	}
	if links.calls != 1 {
		t.Errorf("link lookups while refused = %d, want 1", links.calls)
	}

	links.mu.Lock()
	links.err = nil
	links.links = map[string]string{testOIDCSession: testLoginSess}
	links.terminated = map[string]bool{testLoginSess: true}
	links.mu.Unlock()
	now = now.Add(refusedLookupPause + time.Second)
	if !g.Ended(context.Background(), testJTI) {
		t.Error("not ended once lookups resume")
	}
}

func TestEndedSessionGuardDoesNotPauseAfterAnOutage(t *testing.T) {
	links := &fakeSessionLinks{err: status.Error(codes.Unavailable, "zitadel down")}
	g := NewEndedSessionGuard(links, &fakeSessions{})

	g.Ended(context.Background(), testJTI)
	g.Ended(context.Background(), testJTI)
	if links.calls != 2 {
		t.Errorf("link lookups = %d, want 2; only refusals pause lookups", links.calls)
	}
}

func TestEndedSessionGuardKeepsEndedSessionsDuringAPause(t *testing.T) {
	links := &fakeSessionLinks{links: map[string]string{testOIDCSession: testLoginSess}, terminated: map[string]bool{testLoginSess: true}}
	sessions := &fakeSessions{gone: map[string]bool{testLoginSess: true}}
	g := NewEndedSessionGuard(links, sessions)

	if !g.Ended(context.Background(), testJTI) {
		t.Fatal("deleted session not ended")
	}
	// Another token's lookup is refused, which pauses lookups.
	links.mu.Lock()
	links.err = status.Error(codes.PermissionDenied, "No matching permissions found")
	links.mu.Unlock()
	if g.Ended(context.Background(), "V2_368400000000000003-at_1") {
		t.Fatal("ended a token whose lookup was refused")
	}

	if !g.Ended(context.Background(), testJTI) {
		t.Error("a remembered ended session was let through during the pause")
	}
}
