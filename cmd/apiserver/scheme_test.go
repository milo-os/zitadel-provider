package zitadelapiserver

import (
	"testing"

	identityv1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

// Field label conversion funcs replace one another per kind, so these checks
// run against the scheme the server actually builds, with both installs in it.
func TestNewSchemeFieldLabels(t *testing.T) {
	s := newScheme()

	// Labels the pinned Milo Install accepts for each kind. The provider's
	// funcs must keep accepting all of them.
	userScoped := []string{"status.userUID", "metadata.name", "metadata.namespace"}
	miloLabels := map[string][]string{
		"ServiceAccountKey": {"spec.serviceAccountUserName", "metadata.name", "metadata.namespace"},
		"Session":           userScoped,
		"UserIdentity":      userScoped,
		"Passkey":           userScoped,
	}

	for kind, labels := range miloLabels {
		gvk := identityv1alpha1.SchemeGroupVersion.WithKind(kind)
		for _, label := range labels {
			got, value, err := s.ConvertFieldLabel(gvk, label, "v")
			if err != nil || got != label || value != "v" {
				t.Errorf("%s %s: got (%q, %q, %v), want passthrough", kind, label, got, value, err)
			}
		}
	}

	session := identityv1alpha1.SchemeGroupVersion.WithKind("Session")
	if got, value, err := s.ConvertFieldLabel(session, "status.active", "true"); err != nil || got != "status.active" || value != "true" {
		t.Errorf("Session status.active: got (%q, %q, %v), want passthrough", got, value, err)
	}

	for _, kind := range []string{"UserIdentity", "Passkey"} {
		gvk := identityv1alpha1.SchemeGroupVersion.WithKind(kind)
		if got, _, _ := s.ConvertFieldLabel(gvk, "status.active", "true"); got != "" {
			t.Errorf("%s status.active should be dropped, got %q", kind, got)
		}
	}
}
