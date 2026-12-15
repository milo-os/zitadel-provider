package sessions

import (
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/fields"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const testRecentWindow = 336 * time.Hour

func TestRecentOnlyRequested(t *testing.T) {
	tests := []struct {
		name       string
		selector   string
		want       bool
		wantErrSub string
	}{
		{"empty", "", false, ""},
		{"userUID only", "status.userUID=u1", false, ""},
		{"recent true", "status.recent=true", true, ""},
		{"double equals true", "status.recent==true", true, ""},
		{"recent with active", "status.recent=true,status.active=true", true, ""},
		{"recent false rejected", "status.recent=false", false, `only "true" is supported`},
		{"not-equals rejected", "status.recent!=true", false, `only "=" is supported`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sel, err := fields.ParseSelector(tt.selector)
			if err != nil {
				t.Fatalf("parse selector: %v", err)
			}
			got, err := recentOnlyRequested(sel)
			if tt.wantErrSub == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErrSub)) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErrSub)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}

	if got, err := recentOnlyRequested(nil); got || err != nil {
		t.Errorf("nil selector: got (%v, %v), want (false, nil)", got, err)
	}
}

func TestIsSessionRecent(t *testing.T) {
	tests := []struct {
		name string
		s    zitadel.Session
		want bool
	}{
		{"created an hour ago", zitadel.Session{CreatedAt: testNow.Add(-time.Hour)}, true},
		{"created exactly at the window edge", zitadel.Session{CreatedAt: testNow.Add(-testRecentWindow)}, true},
		{"created just past the window", zitadel.Session{CreatedAt: testNow.Add(-testRecentWindow - time.Second)}, false},
		{"zero creation time", zitadel.Session{}, false},
		{"expiry and last change are ignored", zitadel.Session{
			CreatedAt:   testNow.Add(-testRecentWindow - time.Hour),
			ExpiresAt:   ptr(testNow.Add(time.Hour)),
			LastUpdated: ptr(testNow),
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSessionRecent(tt.s, testNow, testRecentWindow); got != tt.want {
				t.Errorf("isSessionRecent() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFilterRecentSessionsKeepsOrderAndReturnsNewSlice(t *testing.T) {
	in := []zitadel.Session{
		{ID: "a", CreatedAt: testNow.Add(-time.Hour)},
		{ID: "old", CreatedAt: testNow.Add(-400 * time.Hour)},
		{ID: "b", CreatedAt: testNow.Add(-24 * time.Hour)},
	}
	out := filterRecentSessions(in, testNow, testRecentWindow)
	if len(out) != 2 || out[0].ID != "a" || out[1].ID != "b" {
		t.Fatalf("out = %+v, want [a b]", out)
	}
	out[0].ID = "changed"
	if in[0].ID != "a" {
		t.Error("filterRecentSessions shared its backing array with the input")
	}
}
