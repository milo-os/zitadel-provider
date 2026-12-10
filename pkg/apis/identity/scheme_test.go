package install

import (
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	milov1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

// Unregistered labels are dropped silently by the apiserver, so the handler
// would never see them. These checks pin the selectors Session accepts.
func TestSessionFieldLabels(t *testing.T) {
	s := runtime.NewScheme()
	Install(s)
	gvk := func(kind string) schema.GroupVersionKind { return milov1alpha1.SchemeGroupVersion.WithKind(kind) }

	for _, label := range []string{"status.userUID", "status.active", "status.recent", "metadata.name"} {
		got, _, err := s.ConvertFieldLabel(gvk("Session"), label, "v")
		if err != nil || got != label {
			t.Errorf("Session %s: got (%q, %v), want passthrough", label, got, err)
		}
	}
	if got, _, _ := s.ConvertFieldLabel(gvk("Session"), "status.other", "v"); got != "" {
		t.Errorf("Session status.other should be dropped, got %q", got)
	}
	if got, _, _ := s.ConvertFieldLabel(gvk("UserIdentity"), "status.active", "true"); got != "" {
		t.Errorf("UserIdentity status.active should be dropped, got %q", got)
	}
}
