package sessions

import (
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/fields"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const (
	// activeFieldSelector opts a List request into active sessions only.
	activeFieldSelector = "status.active"

	// DefaultSessionIdleWindow is how long a session without an expiration
	// date stays active after its last change.
	DefaultSessionIdleWindow = 30 * 24 * time.Hour
)

// activeOnlyRequested reports whether the selector carries
// status.active=true. Any other value for status.active is an error; a
// selector without it means "no filter".
func activeOnlyRequested(selector fields.Selector) (bool, error) {
	if selector == nil || selector.Empty() {
		return false, nil
	}
	v, found := selector.RequiresExactMatch(activeFieldSelector)
	if !found {
		return false, nil
	}
	if v != "true" {
		return false, fmt.Errorf("unsupported value %q for field selector %s: only \"true\" is supported", v, activeFieldSelector)
	}
	return true, nil
}

// isSessionActive applies the active rule:
//   - a session with an expiration date is active until that date;
//   - a session without one is active while its last change falls within
//     idleWindow (creation date when Zitadel reports no change date).
func isSessionActive(s zitadel.Session, now time.Time, idleWindow time.Duration) bool {
	if s.ExpiresAt != nil {
		return s.ExpiresAt.After(now)
	}
	lastSeen := s.CreatedAt
	if s.LastUpdated != nil {
		lastSeen = *s.LastUpdated
	}
	return now.Sub(lastSeen) <= idleWindow
}

// filterActiveSessions returns a new slice holding only active sessions.
func filterActiveSessions(in []zitadel.Session, now time.Time, idleWindow time.Duration) []zitadel.Session {
	out := make([]zitadel.Session, 0, len(in))
	for _, s := range in {
		if isSessionActive(s, now, idleWindow) {
			out = append(out, s)
		}
	}
	return out
}
