package sessions

import (
	"context"
	"sort"
	"testing"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternal "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
	milov1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

var testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ptr(t time.Time) *time.Time { return &t }

// fixtureSessions covers each branch of the active rule.
func fixtureSessions() []zitadel.Session {
	return []zitadel.Session{
		{ID: "expired", CreatedAt: testNow.Add(-48 * time.Hour), ExpiresAt: ptr(testNow.Add(-time.Hour)), LastUpdated: ptr(testNow.Add(-36 * time.Hour))},
		{ID: "live", CreatedAt: testNow.Add(-time.Hour), ExpiresAt: ptr(testNow.Add(11 * time.Hour)), LastUpdated: ptr(testNow.Add(-time.Hour))},
		{ID: "no-expiry-recent", CreatedAt: testNow.Add(-60 * 24 * time.Hour), LastUpdated: ptr(testNow.Add(-24 * time.Hour))},
		{ID: "no-expiry-idle", CreatedAt: testNow.Add(-90 * 24 * time.Hour), LastUpdated: ptr(testNow.Add(-31 * 24 * time.Hour))},
	}
}

func TestIsSessionActive(t *testing.T) {
	tests := []struct {
		name string
		s    zitadel.Session
		want bool
	}{
		{"expired", fixtureSessions()[0], false},
		{"live", fixtureSessions()[1], true},
		{"no expiry, recent change", fixtureSessions()[2], true},
		{"no expiry, idle", fixtureSessions()[3], false},
		{"expires exactly now", zitadel.Session{ExpiresAt: ptr(testNow)}, false},
		{"no expiry, no change date, recent creation", zitadel.Session{CreatedAt: testNow.Add(-time.Hour)}, true},
		{"no expiry, no change date, old creation", zitadel.Session{CreatedAt: testNow.Add(-40 * 24 * time.Hour)}, false},
		{"live expiry wins over old change date", zitadel.Session{ExpiresAt: ptr(testNow.Add(time.Hour)), LastUpdated: ptr(testNow.Add(-60 * 24 * time.Hour))}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSessionActive(tt.s, testNow, DefaultSessionIdleWindow); got != tt.want {
				t.Errorf("isSessionActive() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestActiveOnlyRequested(t *testing.T) {
	tests := []struct {
		name     string
		selector string
		want     bool
		wantErr  bool
	}{
		{"empty", "", false, false},
		{"userUID only", "status.userUID=u-2", false, false},
		{"active true", "status.active=true", true, false},
		{"active with userUID", "status.userUID=u-2,status.active=true", true, false},
		{"active false rejected", "status.active=false", false, true},
		{"active garbage rejected", "status.active=yes", false, true},
		{"double equals true", "status.active==true", true, false},
		{"not-equals true rejected", "status.active!=true", false, true},
		{"not-equals false rejected", "status.active!=false", false, true},
		{"not-equals with userUID rejected", "status.userUID=u-2,status.active!=true", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sel, err := fields.ParseSelector(tt.selector)
			if err != nil {
				t.Fatalf("parse selector: %v", err)
			}
			got, err := activeOnlyRequested(sel)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// fakeZitadel records the user ID and options ListSessions was called with.
// It returns every session regardless of the options, so list tests also
// cover the in-provider filters. Any other zitadel.API method panics via the
// embedded nil interface.
type fakeZitadel struct {
	zitadel.API
	sessions   []zitadel.Session
	listedUser string
	listedOpts zitadel.ListSessionsOptions
}

func (f *fakeZitadel) ListSessions(_ context.Context, userID string, opts zitadel.ListSessionsOptions) ([]zitadel.Session, error) {
	f.listedUser = userID
	f.listedOpts = opts
	return f.sessions, nil
}

type allowSAR struct{}

func (allowSAR) Create(_ context.Context, sar *authzv1.SubjectAccessReview, _ metav1.CreateOptions) (*authzv1.SubjectAccessReview, error) {
	out := sar.DeepCopy()
	out.Status.Allowed = true
	return out, nil
}

func listIDs(t *testing.T, r *REST, selector string) []string {
	t.Helper()
	ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "caller", UID: "u-1"})
	opts := &metainternal.ListOptions{}
	if selector != "" {
		sel, err := fields.ParseSelector(selector)
		if err != nil {
			t.Fatalf("parse selector: %v", err)
		}
		opts.FieldSelector = sel
	}
	obj, err := r.List(ctx, opts)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	list := obj.(*milov1alpha1.SessionList)
	ids := make([]string, 0, len(list.Items))
	for _, s := range list.Items {
		ids = append(ids, s.Name)
	}
	sort.Strings(ids)
	return ids
}

func TestListActiveSelector(t *testing.T) {
	tests := []struct {
		name     string
		selector string
		wantUser string
		wantIDs  []string
	}{
		{
			name:     "no selector returns every session",
			wantUser: "u-1",
			wantIDs:  []string{"expired", "live", "no-expiry-idle", "no-expiry-recent"},
		},
		{
			name:     "userUID only returns every session for that user",
			selector: "status.userUID=u-2",
			wantUser: "u-2",
			wantIDs:  []string{"expired", "live", "no-expiry-idle", "no-expiry-recent"},
		},
		{
			name:     "active only",
			selector: "status.active=true",
			wantUser: "u-1",
			wantIDs:  []string{"live", "no-expiry-recent"},
		},
		{
			name:     "active combined with userUID",
			selector: "status.userUID=u-2,status.active=true",
			wantUser: "u-2",
			wantIDs:  []string{"live", "no-expiry-recent"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			z := &fakeZitadel{sessions: fixtureSessions()}
			r := &REST{Z: z, MiloSAR: allowSAR{}, Now: func() time.Time { return testNow }}
			got := listIDs(t, r, tt.selector)
			if z.listedUser != tt.wantUser {
				t.Errorf("listed user = %q, want %q", z.listedUser, tt.wantUser)
			}
			if len(got) != len(tt.wantIDs) {
				t.Fatalf("ids = %v, want %v", got, tt.wantIDs)
			}
			for i := range got {
				if got[i] != tt.wantIDs[i] {
					t.Fatalf("ids = %v, want %v", got, tt.wantIDs)
				}
			}
		})
	}
}

func TestListActiveSelectorHonorsIdleWindow(t *testing.T) {
	z := &fakeZitadel{sessions: fixtureSessions()}
	r := &REST{Z: z, Now: func() time.Time { return testNow }, IdleWindow: 12 * time.Hour}
	got := listIDs(t, r, "status.active=true")
	if len(got) != 1 || got[0] != "live" {
		t.Fatalf("ids = %v, want [live]", got)
	}
}

func TestListRejectsUnsupportedActiveSelector(t *testing.T) {
	for _, selector := range []string{
		"status.active=false",
		"status.active!=true",
		"status.active!=false",
		"status.userUID=u-2,status.active!=true",
	} {
		t.Run(selector, func(t *testing.T) {
			z := &fakeZitadel{sessions: fixtureSessions()}
			r := &REST{Z: z, MiloSAR: allowSAR{}, Now: func() time.Time { return testNow }}
			ctx := request.WithUser(context.Background(), &user.DefaultInfo{UID: "u-1"})
			sel, err := fields.ParseSelector(selector)
			if err != nil {
				t.Fatalf("parse selector: %v", err)
			}
			_, err = r.List(ctx, &metainternal.ListOptions{FieldSelector: sel})
			if !apierrors.IsBadRequest(err) {
				t.Fatalf("err = %v, want BadRequest", err)
			}
			if z.listedUser != "" {
				t.Errorf("Zitadel was queried for %q; a rejected selector must not reach it", z.listedUser)
			}
		})
	}
}

func TestListWithoutSelectorReturnsFullAuditList(t *testing.T) {
	z := &fakeZitadel{sessions: fixtureSessions()}
	r := &REST{Z: z, Now: func() time.Time { return testNow }}
	for _, opts := range []*metainternal.ListOptions{nil, {}} {
		ctx := request.WithUser(context.Background(), &user.DefaultInfo{UID: "u-1"})
		obj, err := r.List(ctx, opts)
		if err != nil {
			t.Fatalf("List(%v) error: %v", opts, err)
		}
		if n := len(obj.(*milov1alpha1.SessionList).Items); n != len(fixtureSessions()) {
			t.Errorf("List(%v) returned %d sessions, want all %d", opts, n, len(fixtureSessions()))
		}
	}
}
