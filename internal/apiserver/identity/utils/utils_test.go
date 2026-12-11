package utils

import (
	"context"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"
)

type recordingSAR struct {
	got     *authzv1.SubjectAccessReview
	allowed bool
}

func (r *recordingSAR) Create(_ context.Context, sar *authzv1.SubjectAccessReview, _ metav1.CreateOptions) (*authzv1.SubjectAccessReview, error) {
	r.got = sar
	out := sar.DeepCopy()
	out.Status.Allowed = r.allowed
	return out, nil
}

func extraValue(t *testing.T, sar *authzv1.SubjectAccessReview, key string) string {
	t.Helper()
	v := sar.Spec.Extra[key]
	if len(v) != 1 {
		t.Fatalf("extra[%q] = %v, want exactly one value", key, v)
	}
	return v[0]
}

func TestCanDeleteUserSessionAsksAboutTheOwner(t *testing.T) {
	callerExtra := map[string][]string{
		parentAPIGroupExtraKey: {"iam.miloapis.com"},
		parentKindExtraKey:     {"User"},
		parentNameExtraKey:     {"u-1"},
		"other":                {"kept"},
	}
	caller := &user.DefaultInfo{Name: "staff", UID: "u-1", Groups: []string{"staff-users"}, Extra: callerExtra}
	sar := &recordingSAR{allowed: true}

	allowed, err := CanDeleteUserSession(context.Background(), sar, caller, "s-1", "u-2")
	if err != nil || !allowed {
		t.Fatalf("allowed = %v, err = %v, want allowed", allowed, err)
	}

	ra := sar.got.Spec.ResourceAttributes
	if ra.Verb != "delete" || ra.Group != "identity.miloapis.com" || ra.Resource != "sessions" || ra.Name != "s-1" {
		t.Errorf("attributes = %#v, want delete sessions/s-1 in identity.miloapis.com", ra)
	}
	if sar.got.Spec.UID != "u-1" || sar.got.Spec.User != "staff" {
		t.Errorf("caller = %q/%q, want staff/u-1", sar.got.Spec.User, sar.got.Spec.UID)
	}
	if got := extraValue(t, sar.got, parentAPIGroupExtraKey); got != "iam.miloapis.com" {
		t.Errorf("parent api group = %q, want iam.miloapis.com", got)
	}
	if got := extraValue(t, sar.got, parentKindExtraKey); got != "User" {
		t.Errorf("parent kind = %q, want User", got)
	}
	if got := extraValue(t, sar.got, parentNameExtraKey); got != "u-2" {
		t.Errorf("parent name = %q, want the owner u-2", got)
	}
	if got := extraValue(t, sar.got, "other"); got != "kept" {
		t.Errorf("other extra = %q, want kept", got)
	}
	if got := callerExtra[parentNameExtraKey][0]; got != "u-1" {
		t.Errorf("caller's own extras were changed: parent name = %q", got)
	}
}

func TestCanDeleteUserSessionSetsTheParentForAnUnscopedCaller(t *testing.T) {
	caller := &user.DefaultInfo{Name: "staff", UID: "u-1"}
	sar := &recordingSAR{}

	allowed, err := CanDeleteUserSession(context.Background(), sar, caller, "s-1", "u-2")
	if err != nil || allowed {
		t.Fatalf("allowed = %v, err = %v, want a clean refusal", allowed, err)
	}
	if got := extraValue(t, sar.got, parentNameExtraKey); got != "u-2" {
		t.Errorf("parent name = %q, want u-2", got)
	}
}

func TestCanDeleteUserSessionRejectsMissingInputs(t *testing.T) {
	ctx := context.Background()
	caller := &user.DefaultInfo{UID: "u-1"}
	if _, err := CanDeleteUserSession(ctx, nil, caller, "s-1", "u-2"); err == nil {
		t.Error("nil reviewer: want error")
	}
	if _, err := CanDeleteUserSession(ctx, &recordingSAR{}, nil, "s-1", "u-2"); err == nil {
		t.Error("nil caller: want error")
	}
	sar := &recordingSAR{allowed: true}
	if _, err := CanDeleteUserSession(ctx, sar, caller, "s-1", ""); err == nil {
		t.Error("empty owner: want error")
	}
	if sar.got != nil {
		t.Error("milo was asked about a session with no owner")
	}
}
