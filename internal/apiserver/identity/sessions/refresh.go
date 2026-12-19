package sessions

import (
	"time"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

// withRefresh returns a copy of s extended with what its refresh tokens
// allow. A device keeps working on a refresh token long after Zitadel's
// sign-in session expires, so:
//   - ExpiresAt becomes the later of the session's expiry and the end of its
//     latest working refresh token;
//   - LastUpdated becomes the later of the session's change date and the last
//     token issue or renewal.
//
// A session without an expiry keeps none; the idle rule in isSessionActive
// then reads the newer LastUpdated. Without a RefreshLookup, or when it knows
// nothing about the session, s comes back unchanged. The result never moves a
// date earlier.
func (r *REST) withRefresh(s zitadel.Session, now time.Time) zitadel.Session {
	if r.Refresh == nil {
		return s
	}
	until, lastUsed, ok := r.Refresh.Lookup(s.ID, now)
	if !ok {
		return s
	}
	if s.ExpiresAt != nil && until.After(*s.ExpiresAt) {
		s.ExpiresAt = &until
	}
	last := s.CreatedAt
	if s.LastUpdated != nil {
		last = *s.LastUpdated
	}
	if lastUsed.After(last) {
		s.LastUpdated = &lastUsed
	}
	return s
}

// withRefreshAll applies withRefresh to every session, returning a new slice.
func (r *REST) withRefreshAll(in []zitadel.Session, now time.Time) []zitadel.Session {
	if r.Refresh == nil {
		return in
	}
	out := make([]zitadel.Session, len(in))
	for i, s := range in {
		out[i] = r.withRefresh(s, now)
	}
	return out
}
