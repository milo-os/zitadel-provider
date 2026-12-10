package sessions

import (
	"context"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternal "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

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
