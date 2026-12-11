package sessions

import (
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/selection"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const (
	// recentFieldSelector opts a List request into sessions created within
	// the recent window.
	recentFieldSelector = "status.recent"

	// DefaultSessionRecentWindow is how far back a session's creation date
	// may lie for the session to count as recent.
	DefaultSessionRecentWindow = 14 * 24 * time.Hour
)

// recentOnlyRequested reports whether the selector carries
// status.recent=true. A selector without status.recent means "no filter".
// Any other requirement on status.recent (another value, or the != operator)
// is an error, so callers never get the unfiltered list by mistake.
func recentOnlyRequested(selector fields.Selector) (bool, error) {
	if selector == nil || selector.Empty() {
		return false, nil
	}
	recentOnly := false
	for _, req := range selector.Requirements() {
		if req.Field != recentFieldSelector {
			continue
		}
		if req.Operator != selection.Equals && req.Operator != selection.DoubleEquals {
			return false, fmt.Errorf("unsupported operator %q for field selector %s: only \"=\" is supported", req.Operator, recentFieldSelector)
		}
		if req.Value != "true" {
			return false, fmt.Errorf("unsupported value %q for field selector %s: only \"true\" is supported", req.Value, recentFieldSelector)
		}
		recentOnly = true
	}
	return recentOnly, nil
}

// isSessionRecent applies the recent rule: the session was created within
// window of now. Only the creation date counts; expiration and last change
// are ignored. A session without a creation date is not recent.
func isSessionRecent(s zitadel.Session, now time.Time, window time.Duration) bool {
	if s.CreatedAt.IsZero() {
		return false
	}
	return now.Sub(s.CreatedAt) <= window
}

// filterRecentSessions returns a new slice holding only recent sessions, in
// their original order.
func filterRecentSessions(in []zitadel.Session, now time.Time, window time.Duration) []zitadel.Session {
	out := make([]zitadel.Session, 0, len(in))
	for _, s := range in {
		if isSessionRecent(s, now, window) {
			out = append(out, s)
		}
	}
	return out
}
