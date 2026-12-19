package sessions

import (
	"context"
	"testing"
	"time"

	metainternal "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

	milov1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

func expiresFixtureSessions() []zitadel.Session {
	return []zitadel.Session{
		{ID: "with-expiry", UserID: "u-1", CreatedAt: testNow.Add(-time.Hour), ExpiresAt: ptr(testNow.Add(11 * time.Hour))},
		{ID: "no-expiry", UserID: "u-1", CreatedAt: testNow.Add(-time.Hour)},
	}
}

func checkExpiresAt(t *testing.T, got *metav1.Time, want *time.Time) {
	t.Helper()
	switch {
	case want == nil && got != nil:
		t.Errorf("expiresAt = %v, want unset", got)
	case want != nil && got == nil:
		t.Errorf("expiresAt unset, want %v", *want)
	case want != nil && !got.Time.Equal(*want):
		t.Errorf("expiresAt = %v, want %v", got.Time, *want)
	}
}

func TestListSetsExpiresAt(t *testing.T) {
	fixtures := expiresFixtureSessions()
	r := &REST{Z: &fakeZitadel{sessions: fixtures}, Now: func() time.Time { return testNow }}
	ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "caller", UID: "u-1"})

	obj, err := r.List(ctx, &metainternal.ListOptions{})
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	list := obj.(*milov1alpha1.SessionList)
	if len(list.Items) != len(fixtures) {
		t.Fatalf("got %d sessions, want %d", len(list.Items), len(fixtures))
	}
	for i, s := range list.Items {
		t.Run(s.Name, func(t *testing.T) {
			checkExpiresAt(t, s.Status.ExpiresAt, fixtures[i].ExpiresAt)
		})
	}
}

func TestGetSetsExpiresAt(t *testing.T) {
	for _, fixture := range expiresFixtureSessions() {
		t.Run(fixture.ID, func(t *testing.T) {
			r := &REST{Z: &deleteFake{session: &fixture}}
			ctx := request.WithUser(context.Background(), &user.DefaultInfo{Name: "caller", UID: "u-1"})
			obj, err := r.Get(ctx, fixture.ID, nil)
			if err != nil {
				t.Fatalf("Get() error: %v", err)
			}
			checkExpiresAt(t, obj.(*milov1alpha1.Session).Status.ExpiresAt, fixture.ExpiresAt)
		})
	}
}
