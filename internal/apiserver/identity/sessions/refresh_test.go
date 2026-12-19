package sessions

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
	milov1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

// fixedLookup answers Lookup from a map of session ID to (until, lastUsed).
type fixedLookup map[string][2]time.Time

func (f fixedLookup) Lookup(sessionID string, _ time.Time) (time.Time, time.Time, bool) {
	v, ok := f[sessionID]
	return v[0], v[1], ok
}

func TestWithRefresh(t *testing.T) {
	expired := testNow.Add(-time.Hour)
	changed := testNow.Add(-13 * time.Hour)
	tests := []struct {
		name       string
		lookup     RefreshLookup
		s          zitadel.Session
		wantExpiry *time.Time
		wantLast   *time.Time
	}{
		{
			name:       "refresh token extends expiry and last update",
			lookup:     fixedLookup{"s-1": {testNow.Add(14 * 24 * time.Hour), testNow.Add(-time.Minute)}},
			s:          zitadel.Session{ID: "s-1", ExpiresAt: ptr(expired), LastUpdated: ptr(changed)},
			wantExpiry: ptr(testNow.Add(14 * 24 * time.Hour)),
			wantLast:   ptr(testNow.Add(-time.Minute)),
		},
		{
			name:       "no working token keeps the expiry but records the last use",
			lookup:     fixedLookup{"s-1": {time.Time{}, testNow.Add(-2 * time.Hour)}},
			s:          zitadel.Session{ID: "s-1", ExpiresAt: ptr(expired), LastUpdated: ptr(changed)},
			wantExpiry: ptr(expired),
			wantLast:   ptr(testNow.Add(-2 * time.Hour)),
		},
		{
			name:       "never moves a date earlier",
			lookup:     fixedLookup{"s-1": {testNow.Add(time.Hour), testNow.Add(-24 * time.Hour)}},
			s:          zitadel.Session{ID: "s-1", ExpiresAt: ptr(testNow.Add(10 * time.Hour)), LastUpdated: ptr(changed)},
			wantExpiry: ptr(testNow.Add(10 * time.Hour)),
			wantLast:   ptr(changed),
		},
		{
			name:     "no expiry stays without one",
			lookup:   fixedLookup{"s-1": {testNow.Add(time.Hour), testNow.Add(-time.Minute)}},
			s:        zitadel.Session{ID: "s-1", CreatedAt: changed},
			wantLast: ptr(testNow.Add(-time.Minute)),
		},
		{
			name:       "unknown session is unchanged",
			lookup:     fixedLookup{},
			s:          zitadel.Session{ID: "s-1", ExpiresAt: ptr(expired), LastUpdated: ptr(changed)},
			wantExpiry: ptr(expired),
			wantLast:   ptr(changed),
		},
		{
			name:       "no index is unchanged",
			s:          zitadel.Session{ID: "s-1", ExpiresAt: ptr(expired), LastUpdated: ptr(changed)},
			wantExpiry: ptr(expired),
			wantLast:   ptr(changed),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &REST{Refresh: tt.lookup}
			before := tt.s
			got := r.withRefresh(tt.s, testNow)
			if !sameTime(got.ExpiresAt, tt.wantExpiry) || !sameTime(got.LastUpdated, tt.wantLast) {
				t.Fatalf("withRefresh() expiry=%v last=%v, want expiry=%v last=%v", got.ExpiresAt, got.LastUpdated, tt.wantExpiry, tt.wantLast)
			}
			if !sameTime(tt.s.ExpiresAt, before.ExpiresAt) || !sameTime(tt.s.LastUpdated, before.LastUpdated) {
				t.Fatal("withRefresh() changed its input")
			}
		})
	}
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func TestListCountsSessionsHeldByARefreshToken(t *testing.T) {
	z := &fakeZitadel{sessions: []zitadel.Session{
		{ID: "held", CreatedAt: testNow.Add(-3 * 24 * time.Hour), ExpiresAt: ptr(testNow.Add(-60 * time.Hour))},
		{ID: "ended", CreatedAt: testNow.Add(-3 * 24 * time.Hour), ExpiresAt: ptr(testNow.Add(-60 * time.Hour))},
		{ID: "live", CreatedAt: testNow.Add(-time.Hour), ExpiresAt: ptr(testNow.Add(11 * time.Hour))},
	}}
	lookup := fixedLookup{"held": {testNow.Add(10 * 24 * time.Hour), testNow.Add(-time.Hour)}}
	r := &REST{Z: z, Now: func() time.Time { return testNow }, Refresh: lookup}
	if got := strings.Join(listIDs(t, r, "status.active=true"), ","); got != "held,live" {
		t.Fatalf("active ids = %s, want held,live", got)
	}
}

func TestGetReportsTheRefreshTokensDates(t *testing.T) {
	z := &deleteFake{session: &zitadel.Session{ID: "s-1", UserID: "u-1", ExpiresAt: ptr(testNow.Add(-time.Hour))}}
	until := testNow.Add(10 * 24 * time.Hour)
	r := &REST{Z: z, Now: func() time.Time { return testNow }, Refresh: fixedLookup{"s-1": {until, testNow.Add(-time.Minute)}}}
	ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "caller", UID: "u-1"})
	obj, err := r.Get(ctx, "s-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	st := obj.(*milov1alpha1.Session).Status
	if st.ExpiresAt == nil || !st.ExpiresAt.Time.Equal(until) {
		t.Fatalf("expiresAt = %v, want %v", st.ExpiresAt, until)
	}
	if !z.session.ExpiresAt.Equal(testNow.Add(-time.Hour)) {
		t.Fatal("Get() changed the session Zitadel returned")
	}
}
