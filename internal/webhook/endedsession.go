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
	// maxRemembered bounds each cache; a full cache is cleared and refills.
	maxRemembered = 50000
	// oidcSessionPrefix marks the OIDC session part of a Zitadel token ID,
	// which has the form <oidcSessionID>-<tokenID>.
	oidcSessionPrefix = "V2_"
)

// SessionLinkReader finds the sign-in session an OIDC session was created
// from. An empty ID means the OIDC session has none, as for machine tokens.
type SessionLinkReader interface {
	LoginSessionIDOfOIDCSession(ctx context.Context, oidcSessionID string) (string, error)
}

// SessionReader reads one sign-in session by ID.
type SessionReader interface {
	GetSession(ctx context.Context, id string) (*zitadel.Session, error)
}

// EndedSessionGuard reports whether a token belongs to a sign-in session that
// has been deleted. Zitadel keeps refreshing such tokens, so TokenReview
// refuses them itself. Only a definite NotFound for the session ends it; a
// failed, slow or refused lookup lets the token through.
type EndedSessionGuard struct {
	links    SessionLinkReader
	sessions SessionReader
	timeout  time.Duration
	now      func() time.Time

	mu        sync.Mutex
	linked    map[string]string    // OIDC session ID -> sign-in session ID
	ended     map[string]struct{}  // sign-in session IDs found deleted
	liveUntil map[string]time.Time // sign-in session ID -> when to read it again
}

// NewEndedSessionGuard returns a guard reading from links and sessions.
func NewEndedSessionGuard(links SessionLinkReader, sessions SessionReader) *EndedSessionGuard {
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
		g.mu.Lock()
		remember(g.ended, sessionID, struct{}{})
		delete(g.liveUntil, sessionID)
		g.mu.Unlock()
		log.Info("Refusing a token of a deleted session", "oidcSession", oidcSessionID, "session", sessionID)
		return true
	case err != nil:
		log.Error(err, "Could not read the session; letting the token through", "session", sessionID)
		return false
	default:
		g.mu.Lock()
		remember(g.liveUntil, sessionID, g.now().Add(liveSessionTTL))
		g.mu.Unlock()
		return false
	}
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
