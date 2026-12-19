package sessions

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternal "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

func TestSessionAnnotations(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]string
		want map[string]string
	}{
		{
			name: "nil metadata returns nil",
			in:   nil,
			want: nil,
		},
		{
			name: "empty metadata returns nil",
			in:   map[string]string{},
			want: nil,
		},
		{
			name: "only allowlisted keys are surfaced",
			in: map[string]string{
				"maxmind/tracking-token": "tok-abc",
				"unrelated/key":          "ignored",
			},
			want: map[string]string{
				"iam.miloapis.com/maxmind-tracking-token": "tok-abc",
			},
		},
		{
			name: "reCAPTCHA score is surfaced alongside the tracking token",
			in: map[string]string{
				"maxmind/tracking-token": "tok-abc",
				"recaptcha/score":        "0.9",
			},
			want: map[string]string{
				"iam.miloapis.com/maxmind-tracking-token": "tok-abc",
				"iam.miloapis.com/recaptcha-score":        "0.9",
			},
		},
		{
			name: "a zero reCAPTCHA score is kept",
			in: map[string]string{
				"recaptcha/score": "0",
			},
			want: map[string]string{
				"iam.miloapis.com/recaptcha-score": "0",
			},
		},
		{
			name: "empty values are dropped",
			in: map[string]string{
				"maxmind/tracking-token": "",
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sessionAnnotations(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("annotation %q = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

// recentFixtureSessions are created 1, 13 and 20 days ago. The 20-day-old
// session is still live, so it separates the recent rule from the active rule.
func recentFixtureSessions() []zitadel.Session {
	day := 24 * time.Hour
	return []zitadel.Session{
		{ID: "one-day", CreatedAt: testNow.Add(-1 * day), ExpiresAt: ptr(testNow.Add(time.Hour))},
		{ID: "thirteen-days", CreatedAt: testNow.Add(-13 * day), ExpiresAt: ptr(testNow.Add(-time.Hour))},
		{ID: "twenty-days", CreatedAt: testNow.Add(-20 * day), ExpiresAt: ptr(testNow.Add(time.Hour))},
	}
}

func TestListRecentSelector(t *testing.T) {
	tests := []struct {
		name     string
		selector string
		wantIDs  []string
	}{
		{"no selector returns every session", "", []string{"one-day", "thirteen-days", "twenty-days"}},
		{"recent only", "status.recent=true", []string{"one-day", "thirteen-days"}},
		{"recent and active need both rules", "status.recent=true,status.active=true", []string{"one-day"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			z := &fakeZitadel{sessions: recentFixtureSessions()}
			r := &REST{Z: z, Now: func() time.Time { return testNow }}
			got := listIDs(t, r, tt.selector)
			if strings.Join(got, ",") != strings.Join(tt.wantIDs, ",") {
				t.Fatalf("ids = %v, want %v", got, tt.wantIDs)
			}
		})
	}
}

func TestListRecentSelectorHonorsRecentWindow(t *testing.T) {
	z := &fakeZitadel{sessions: recentFixtureSessions()}
	r := &REST{Z: z, Now: func() time.Time { return testNow }, RecentWindow: 48 * time.Hour}
	got := listIDs(t, r, "status.recent=true")
	if len(got) != 1 || got[0] != "one-day" {
		t.Fatalf("ids = %v, want [one-day]", got)
	}
}

func TestListAsksZitadelForRecentSessionsOnlyWhenRecentIsSet(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name      string
		selector  string
		window    time.Duration
		wantSince time.Time
	}{
		{name: "no selector", selector: ""},
		{name: "active only", selector: "status.active=true"},
		{name: "userUID only", selector: "status.userUID=u-2"},
		{name: "recent only", selector: "status.recent=true", wantSince: testNow.Add(-14 * day)},
		{name: "recent and active", selector: "status.recent=true,status.active=true", wantSince: testNow.Add(-14 * day)},
		{name: "recent and userUID", selector: "status.userUID=u-2,status.recent=true", wantSince: testNow.Add(-14 * day)},
		{name: "recent with a custom window", selector: "status.recent=true", window: 48 * time.Hour, wantSince: testNow.Add(-48 * time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			z := &fakeZitadel{sessions: recentFixtureSessions()}
			r := &REST{Z: z, MiloSAR: allowSAR{}, Now: func() time.Time { return testNow }, RecentWindow: tt.window}
			listIDs(t, r, tt.selector)
			if !z.listedOpts.CreatedSince.Equal(tt.wantSince) {
				t.Errorf("CreatedSince = %v, want %v", z.listedOpts.CreatedSince, tt.wantSince)
			}
		})
	}
}

func TestListRejectsUnsupportedRecentSelector(t *testing.T) {
	for _, selector := range []string{"status.recent=false", "status.recent!=true"} {
		t.Run(selector, func(t *testing.T) {
			z := &fakeZitadel{sessions: recentFixtureSessions()}
			r := &REST{Z: z, Now: func() time.Time { return testNow }}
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

// deleteFake serves GetSession and records DeleteSession calls. Any other
// method panics via the embedded nil interface.
type deleteFake struct {
	zitadel.API
	session    *zitadel.Session
	getErr     error
	deleted    []string
	deletedFor string
}

func (f *deleteFake) GetSession(_ context.Context, _ string) (*zitadel.Session, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.session, nil
}

func (f *deleteFake) DeleteSession(_ context.Context, userID, sessionID string) error {
	f.deleted = append(f.deleted, sessionID)
	f.deletedFor = userID
	return nil
}

// decisionSAR answers every review with allowed, unless onlyVerbs is set: then
// a review is allowed only for those verbs.
type decisionSAR struct {
	allowed   bool
	onlyVerbs []string
	err       error
	got       *authzv1.SubjectAccessReview
}

func (d *decisionSAR) Create(_ context.Context, sar *authzv1.SubjectAccessReview, _ metav1.CreateOptions) (*authzv1.SubjectAccessReview, error) {
	d.got = sar
	if d.err != nil {
		return nil, d.err
	}
	out := sar.DeepCopy()
	out.Status.Allowed = d.allowed
	if d.onlyVerbs != nil {
		out.Status.Allowed = slices.Contains(d.onlyVerbs, sar.Spec.ResourceAttributes.Verb)
	}
	return out, nil
}

func TestDelete(t *testing.T) {
	own := &zitadel.Session{ID: "s-1", UserID: "u-1"}
	other := &zitadel.Session{ID: "s-1", UserID: "u-2"}
	tests := []struct {
		name       string
		fake       *deleteFake
		sar        *decisionSAR // nil leaves REST.MiloSAR unset
		wantErr    func(error) bool
		wantDelete bool
		wantName   string // expected name on a Forbidden error
	}{
		{name: "own session", fake: &deleteFake{session: own}, wantDelete: true},
		{
			name:    "missing session",
			fake:    &deleteFake{getErr: status.Error(codes.NotFound, "no session")},
			wantErr: apierrors.IsNotFound,
		},
		{
			name:    "lookup failure",
			fake:    &deleteFake{getErr: status.Error(codes.Unavailable, "down")},
			wantErr: apierrors.IsServiceUnavailable,
		},
		{name: "other user, no SAR client", fake: &deleteFake{session: other}, wantErr: apierrors.IsNotFound, wantName: "s-1"},
		{name: "SAR is not asked about an empty owner", fake: &deleteFake{session: &zitadel.Session{ID: "s-1"}}, sar: &decisionSAR{allowed: true}, wantErr: apierrors.IsNotFound, wantName: "s-1"},
		{name: "other user, SAR denies", fake: &deleteFake{session: other}, sar: &decisionSAR{}, wantErr: apierrors.IsNotFound, wantName: "s-1"},
		{name: "other user, allowed to read but not delete", fake: &deleteFake{session: other}, sar: &decisionSAR{onlyVerbs: []string{"get", "list", "update"}}, wantErr: apierrors.IsNotFound, wantName: "s-1"},
		{name: "other user, SAR allows", fake: &deleteFake{session: other}, sar: &decisionSAR{allowed: true}, wantDelete: true},
		{
			name:    "other user, SAR errors",
			fake:    &deleteFake{session: other},
			sar:     &decisionSAR{err: errors.New("milo down")},
			wantErr: apierrors.IsInternalError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &REST{Z: tt.fake}
			if tt.sar != nil {
				r.MiloSAR = tt.sar
			}
			ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "caller", UID: "u-1"})
			obj, _, err := r.Delete(ctx, "s-1", nil, nil)
			switch {
			case tt.wantErr != nil:
				if err == nil || !tt.wantErr(err) {
					t.Fatalf("err = %v, wrong error kind", err)
				}
				if tt.wantName != "" {
					var se *apierrors.StatusError
					if !errors.As(err, &se) || se.ErrStatus.Details == nil || se.ErrStatus.Details.Name != tt.wantName {
						t.Errorf("err = %v, want details name %q", err, tt.wantName)
					}
				}
			case err != nil:
				t.Fatalf("Delete() error: %v", err)
			default:
				if st, ok := obj.(*metav1.Status); !ok || st.Status != metav1.StatusSuccess || st.Code != http.StatusOK {
					t.Errorf("result = %#v, want Success status", obj)
				}
			}
			if got := len(tt.fake.deleted) == 1; got != tt.wantDelete {
				t.Errorf("DeleteSession called = %v (%v), want %v", got, tt.fake.deleted, tt.wantDelete)
			}
			if tt.wantDelete && tt.fake.deleted[0] != "s-1" {
				t.Errorf("deleted %q, want s-1", tt.fake.deleted[0])
			}
			if tt.name == "SAR is not asked about an empty owner" && tt.sar.got != nil {
				t.Errorf("SAR was asked about %#v for a session with no owner", tt.sar.got.Spec.ResourceAttributes)
			}
		})
	}
}

func TestGetAnswersNotFoundForAnotherUsersSession(t *testing.T) {
	tests := []struct {
		name    string
		session *zitadel.Session
		wantErr func(error) bool
	}{
		{name: "own session", session: &zitadel.Session{ID: "s-1", UserID: "u-1"}},
		{name: "other user's session", session: &zitadel.Session{ID: "s-1", UserID: "u-2"}, wantErr: apierrors.IsNotFound},
		{name: "session with no owner", session: &zitadel.Session{ID: "s-1"}, wantErr: apierrors.IsNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &REST{Z: &deleteFake{session: tt.session}}
			ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "caller", UID: "u-1"})
			_, err := r.Get(ctx, "s-1", nil)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Get() error: %v", err)
				}
				return
			}
			if err == nil || !tt.wantErr(err) {
				t.Fatalf("err = %v, want NotFound", err)
			}
		})
	}
}

func TestDeleteAsksMiloAboutTheOwnersSession(t *testing.T) {
	f := &deleteFake{session: &zitadel.Session{ID: "s-1", UserID: "u-2"}}
	sar := &decisionSAR{allowed: true}
	r := &REST{Z: f, MiloSAR: sar}
	caller := &user.DefaultInfo{Name: "staff", UID: "u-1", Extra: map[string][]string{
		"iam.miloapis.com/parent-api-group": {"iam.miloapis.com"},
		"iam.miloapis.com/parent-type":      {"User"},
		"iam.miloapis.com/parent-name":      {"u-1"},
	}}
	ctx := request.WithUser(context.Background(), caller)
	if _, _, err := r.Delete(ctx, "s-1", nil, nil); err != nil {
		t.Fatalf("Delete() error: %v", err)
	}
	if sar.got == nil {
		t.Fatal("no SubjectAccessReview was issued")
	}
	ra := sar.got.Spec.ResourceAttributes
	if ra.Verb != "delete" || ra.Group != "identity.miloapis.com" || ra.Resource != "sessions" || ra.Name != "s-1" {
		t.Fatalf("SAR attributes = %#v, want delete sessions/s-1 in identity.miloapis.com", ra)
	}
	if got := sar.got.Spec.Extra["iam.miloapis.com/parent-name"]; len(got) != 1 || got[0] != "u-2" {
		t.Fatalf("SAR parent name = %v, want the owner u-2", got)
	}
}

func TestListLeavesOutSessionsThatPassedNoCheck(t *testing.T) {
	z := &fakeZitadel{sessions: []zitadel.Session{
		{ID: "signed-in", CreatedAt: testNow.Add(-time.Minute), ExpiresAt: ptr(testNow.Add(time.Hour))},
		{ID: "armed", CreatedAt: testNow.Add(-2 * time.Minute), ExpiresAt: ptr(testNow.Add(time.Hour)), Unauthenticated: true},
	}}
	r := &REST{Z: z, Now: func() time.Time { return testNow }}
	for _, selector := range []string{"", "status.active=true", "status.recent=true"} {
		got := listIDs(t, r, selector)
		if strings.Join(got, ",") != "signed-in" {
			t.Fatalf("selector %q: ids = %v, want [signed-in]", selector, got)
		}
	}
}
