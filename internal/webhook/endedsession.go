package webhook

import (
	"context"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const (
	sessionLookupTimeout = 2 * time.Second
	// liveSessionTTL is how long a session found to exist is trusted before
	// it is read again.
	liveSessionTTL = 30 * time.Second
	// refusedLookupPause is how long lookups stop after Zitadel refuses one,
	// so a missing permission costs one failed call a minute, not one per
	// TokenReview.
	refusedLookupPause = time.Minute
	// maxRemembered bounds each cache; a full cache is cleared and refills.
	maxRemembered = 50000
	// oidcSessionPrefix marks the OIDC session part of a Zitadel token ID,
	// which has the form <oidcSessionID>-<tokenID>.
	oidcSessionPrefix = "V2_"
)

// SessionEventReader reads the events behind a token's session.
// LoginSessionIDOfOIDCSession finds the sign-in session an OIDC session was
// created from; an empty ID means it has none, as for machine tokens.
// SessionTerminated reports whether a sign-in session was ended.
type SessionEventReader interface {
	LoginSessionIDOfOIDCSession(ctx context.Context, oidcSessionID string) (string, error)
	SessionTerminated(ctx context.Context, sessionID string) (bool, error)
}

// SessionReader reads one sign-in session by ID.
type SessionReader interface {
	GetSession(ctx context.Context, id string) (*zitadel.Session, error)
}

// EndedSessionGuard reports whether a token belongs to a sign-in session that
// has been deleted. Zitadel keeps refreshing such tokens, so TokenReview
// refuses them itself.
//
// A session ends only when it is missing and its session.terminated event
// exists. The sessions table alone is not enough: Zitadel also drops the
// sessions of locked or deactivated users from it, and a rebuilt or lagging
// table can miss live sessions. Events are never undone, so an ended session
// is remembered for good. A failed, slow or refused lookup lets the token
// through.
type EndedSessionGuard struct {
	links    SessionEventReader
	sessions SessionReader
	timeout  time.Duration
	now      func() time.Time

	mu           sync.Mutex
	linked       map[string]string    // OIDC session ID -> sign-in session ID
	ended        map[string]struct{}  // sign-in session IDs found terminated
	liveUntil    map[string]time.Time // sign-in session ID -> when to read it again
	refusedUntil time.Time            // no lookups before this, after a refused one
}

// NewEndedSessionGuard returns a guard reading from links and sessions.
func NewEndedSessionGuard(links SessionEventReader, sessions SessionReader) *EndedSessionGuard {
	return &EndedSessionGuard{
		links:     links,
		sessions:  sessions,
		timeout:   sessionLookupTimeout,
		now:       time.Now,
		linked:    map[string]string{},
		ended:     map[string]struct{}{},
		liveUntil: map[string]time.Time{},
	}
}

// Ended reports whether the token with this introspected jti belongs to a
// deleted sign-in session.
func (g *EndedSessionGuard) Ended(ctx context.Context, jti string) bool {
	if g == nil || g.links == nil || g.sessions == nil {
		return false
	}
	oidcSessionID, _, found := strings.Cut(jti, "-")
	if !found || !strings.HasPrefix(oidcSessionID, oidcSessionPrefix) {
		return false
	}
	log := logf.FromContext(ctx).WithName("ended-session-guard")
	// Remembered verdicts need no lookup, so they hold during a pause.
	if g.knownEnded(oidcSessionID) {
		return true
	}
	if g.pausedAfterRefusal() {
		return false
	}

	sessionID, ok := g.loginSessionID(ctx, oidcSessionID)
	if !ok || sessionID == "" {
		return false
	}

	g.mu.Lock()
	_, isEnded := g.ended[sessionID]
	until, isLive := g.liveUntil[sessionID]
	g.mu.Unlock()
	if isEnded {
		return true
	}
	if isLive && g.now().Before(until) {
		return false
	}

	lookupCtx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	_, err := g.sessions.GetSession(lookupCtx, sessionID)
	switch {
	case status.Code(err) == codes.NotFound:
		return g.confirmTerminated(lookupCtx, oidcSessionID, sessionID)
	case err != nil:
		g.noteRefusal(err)
		log.Error(err, "Could not read the session; letting the token through", "session", sessionID)
		return false
	default:
		g.markLive(sessionID)
		return false
	}
}

// confirmTerminated checks a session missing from the sessions table against
// its session.terminated event and reports whether it ended.
func (g *EndedSessionGuard) confirmTerminated(ctx context.Context, oidcSessionID, sessionID string) bool {
	log := logf.FromContext(ctx).WithName("ended-session-guard")
	terminated, err := g.links.SessionTerminated(ctx, sessionID)
	if err != nil {
		g.noteRefusal(err)
		log.Error(err, "Could not read the session's events; letting the token through", "session", sessionID)
		return false
	}
	if !terminated {
		// Missing but never ended, as for a locked user's session.
		// Introspection already judges the user, so treat it as live.
		g.markLive(sessionID)
		return false
	}
	g.mu.Lock()
	remember(g.ended, sessionID, struct{}{})
	delete(g.liveUntil, sessionID)
	g.mu.Unlock()
	log.Info("Refusing a token of a deleted session", "oidcSession", oidcSessionID, "session", sessionID)
	return true
}

// knownEnded reports whether the OIDC session's sign-in session is already
// remembered as ended, without any lookup.
func (g *EndedSessionGuard) knownEnded(oidcSessionID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	sessionID, known := g.linked[oidcSessionID]
	if !known || sessionID == "" {
		return false
	}
	_, ended := g.ended[sessionID]
	return ended
}

// markLive trusts the session until liveSessionTTL has passed.
func (g *EndedSessionGuard) markLive(sessionID string) {
	g.mu.Lock()
	remember(g.liveUntil, sessionID, g.now().Add(liveSessionTTL))
	g.mu.Unlock()
}

// noteRefusal stops lookups for refusedLookupPause when Zitadel refused one
// for a missing permission or a bad key.
func (g *EndedSessionGuard) noteRefusal(err error) {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unauthenticated:
		g.mu.Lock()
		g.refusedUntil = g.now().Add(refusedLookupPause)
		g.mu.Unlock()
	}
}

// pausedAfterRefusal reports whether lookups are paused after a refusal.
func (g *EndedSessionGuard) pausedAfterRefusal() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now().Before(g.refusedUntil)
}

// loginSessionID returns the sign-in session of an OIDC session, reading it
// once and remembering it, since the link never changes. ok is false when the
// lookup failed.
func (g *EndedSessionGuard) loginSessionID(ctx context.Context, oidcSessionID string) (string, bool) {
	g.mu.Lock()
	sessionID, known := g.linked[oidcSessionID]
	g.mu.Unlock()
	if known {
		return sessionID, true
	}

	lookupCtx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	sessionID, err := g.links.LoginSessionIDOfOIDCSession(lookupCtx, oidcSessionID)
	if err != nil {
		g.noteRefusal(err)
		logf.FromContext(ctx).WithName("ended-session-guard").Error(err,
			"Could not find the session of a token; letting it through", "oidcSession", oidcSessionID)
		return "", false
	}
	g.mu.Lock()
	remember(g.linked, oidcSessionID, sessionID)
	g.mu.Unlock()
	return sessionID, true
}

// remember stores key in m, clearing m first when it is full.
func remember[V any](m map[string]V, key string, value V) {
	if _, ok := m[key]; !ok && len(m) >= maxRemembered {
		clear(m)
	}
	m[key] = value
}
