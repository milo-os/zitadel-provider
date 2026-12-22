package networkrule

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

func lagIssuer(name, uid string, generation, observed int64) iamv1alpha1.WorkloadIdentityIssuer {
	iss := iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid), Generation: generation}}
	iss.Status.ObservedGeneration = observed
	return iss
}

func TestIssuerLag(t *testing.T) {
	start := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return start.Add(d) }
	l := newIssuerLag()
	want := func(now time.Time, count int, longest time.Duration) {
		t.Helper()
		if c, d := l.summary(now); c != count || d != longest {
			t.Fatalf("summary at %v: %d behind, longest %v; want %d, %v", now.Sub(start), c, d, count, longest)
		}
	}

	// Two projects whose issuers share a name: each is its own issuer.
	l.observe("project-a", []iamv1alpha1.WorkloadIdentityIssuer{lagIssuer("sandboxes", "uid-a", 2, 1), lagIssuer("other", "uid-o", 1, 1)}, at(0))
	l.observe("project-b", []iamv1alpha1.WorkloadIdentityIssuer{lagIssuer("sandboxes", "uid-b", 3, 2)}, at(30*time.Second))
	want(at(90*time.Second), 2, 90*time.Second)

	// Read again while still behind: first sight is kept.
	l.observe("project-a", []iamv1alpha1.WorkloadIdentityIssuer{lagIssuer("sandboxes", "uid-a", 2, 1)}, at(time.Minute))
	want(at(2*time.Minute), 2, 2*time.Minute)

	// Project a's issuer catches up; project b's is being deleted.
	l.observe("project-a", []iamv1alpha1.WorkloadIdentityIssuer{lagIssuer("sandboxes", "uid-a", 2, 2)}, at(3*time.Minute))
	deleting := lagIssuer("sandboxes", "uid-b", 3, 2)
	deleting.DeletionTimestamp = &metav1.Time{Time: at(3 * time.Minute)}
	l.observe("project-b", []iamv1alpha1.WorkloadIdentityIssuer{deleting}, at(3*time.Minute))
	want(at(4*time.Minute), 0, 0)

	// A project no longer read (its last rule gone) ages out with its lagging issuer.
	l.observe("project-c", []iamv1alpha1.WorkloadIdentityIssuer{lagIssuer("sandboxes", "uid-c", 5, 4)}, at(5*time.Minute))
	want(at(6*time.Minute), 1, time.Minute)
	want(at(5*time.Minute+lagObservationTTL+time.Second), 0, 0)
}

func TestIssuerLagGaugesAreRegistered(t *testing.T) {
	families, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range families {
		found[f.GetName()] = true
	}
	for _, name := range []string{"zitadel_provider_workload_identity_issuers_status_behind",
		"zitadel_provider_workload_identity_issuer_status_behind_seconds"} {
		if !found[name] {
			t.Fatalf("gauge %s isn't registered", name)
		}
	}
}

// TestReconcileRecordsAnIssuerBehindItsSpec: each pass reads the project's issuers into the lag tracker.
func TestReconcileRecordsAnIssuerBehindItsSpec(t *testing.T) {
	lagging := readyIssuer()
	lagging.Generation = 2
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).WithObjects(lagging, aNetwork(), aRule()).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	c := &Controller{
		clientFor: func(context.Context, multicluster.ClusterName) (ctrl.Client, error) { return cl, nil },
		now:       func() time.Time { return now },
		lag:       newIssuerLag(),
	}
	req := mcreconcile.Request{ClusterName: "project-a", Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "cust-0042-join"}}}
	if _, err := c.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if count, longest := c.lag.summary(now.Add(time.Minute)); count != 1 || longest != time.Minute {
		t.Fatalf("lag after a pass: %d behind, longest %v; want 1, 1m", count, longest)
	}
}
