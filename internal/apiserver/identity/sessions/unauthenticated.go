package sessions

import "go.miloapis.com/auth-provider-zitadel/pkg/zitadel"

// withoutUnauthenticatedSessions returns a new slice without the sessions
// that never passed a sign-in check, in their original order. The login page
// creates such a session to arm a passkey, and the identifier step creates one
// before the user picks a method, so listing them would show devices that
// never signed in.
func withoutUnauthenticatedSessions(in []zitadel.Session) []zitadel.Session {
	out := make([]zitadel.Session, 0, len(in))
	for _, s := range in {
		if !s.Unauthenticated {
			out = append(out, s)
		}
	}
	return out
}
