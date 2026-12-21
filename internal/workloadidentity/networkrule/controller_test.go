package networkrule

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

var networkKind = networkList.GroupVersion().WithKind("Network")

func testScheme(t *testing.T, servesNetworks bool) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if servesNetworks {
		s.AddKnownTypeWithName(networkKind, &unstructured.Unstructured{})
		s.AddKnownTypeWithName(networkList, &unstructured.UnstructuredList{})
	}
	return s
}

func readyIssuer() *iamv1alpha1.WorkloadIdentityIssuer {
	iss := &iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Name: "sandboxes", UID: "uid-iss", Generation: 1}}
	iss.Spec.OIDC = &iamv1alpha1.OIDCIssuer{IssuerURI: "https://auth.sandboxly.example/realms/sandboxes"}
	iss.Status.Issuer = iss.Spec.OIDC.IssuerURI
	iss.Status.ObservedGeneration = 1
	iss.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityIssuerReadyCondition, Status: metav1.ConditionTrue,
		Reason: iamv1alpha1.WorkloadIdentityIssuerKeySetVerifiedReason, LastTransitionTime: metav1.Now()}}
	return iss
}

func aNetwork() *unstructured.Unstructured {
	n := &unstructured.Unstructured{}
	n.SetGroupVersionKind(networkKind)
	n.SetNamespace("default")
	n.SetName("cust-0042")
	n.SetUID(types.UID("uid-net"))
	return n
}

func aRule() *iamv1alpha1.WorkloadIdentityNetworkRule {
	r := &iamv1alpha1.WorkloadIdentityNetworkRule{ObjectMeta: metav1.ObjectMeta{Name: "cust-0042-join", Generation: 1}}
	r.Spec.IssuerRef.Name = "sandboxes"
	r.Spec.NetworkRef = iamv1alpha1.WorkloadIdentityNetworkReference{
		APIGroup: "networking.datumapis.com", Kind: "Network", Namespace: "default", Name: "cust-0042"}
	r.Spec.Subject.Claims = []iamv1alpha1.ClaimCondition{{Path: "/tenant_id", Operator: iamv1alpha1.ClaimOperatorIn, Values: []string{"cust-0042"}}}
	return r
}

func reconcileRule(t *testing.T, cl ctrl.Client) *iamv1alpha1.WorkloadIdentityNetworkRule {
	t.Helper()
	return reconcileNamed(t, cl, "cust-0042-join")
}

func reconcileNamed(t *testing.T, cl ctrl.Client, name string) *iamv1alpha1.WorkloadIdentityNetworkRule {
	t.Helper()
	c := &Controller{
		clientFor: func(context.Context, multicluster.ClusterName) (ctrl.Client, error) { return cl, nil },
		now:       func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) },
	}
	req := mcreconcile.Request{ClusterName: "project-a", Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: name}}}
	res, err := c.Reconcile(context.Background(), req)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if res.RequeueAfter != recheckInterval {
		t.Fatalf("requeue after %v, want %v", res.RequeueAfter, recheckInterval)
	}
	got := &iamv1alpha1.WorkloadIdentityNetworkRule{}
	if err := cl.Get(context.Background(), types.NamespacedName{Name: name}, got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestReconcileAcceptsAndRecordsUIDs(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).
		WithObjects(readyIssuer(), aNetwork(), aRule()).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	got := reconcileRule(t, cl)
	ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason {
		t.Fatalf("Ready = %+v, want True Accepted", ready)
	}
	if got.Status.IssuerUID != "uid-iss" || got.Status.NetworkUID != "uid-net" || got.Status.Issuer != "https://auth.sandboxly.example/realms/sandboxes" {
		t.Fatalf("status = %+v, want the issuer's iss and both uids recorded", got.Status)
	}
	if got.Status.ObservedGeneration != 1 || ready.ObservedGeneration != 1 {
		t.Fatalf("observed generation %d and %d, want 1", got.Status.ObservedGeneration, ready.ObservedGeneration)
	}

	// The issuer is recreated under the same name: the recorded uid stays, and the rule no longer applies.
	if err := cl.Delete(context.Background(), readyIssuer()); err != nil {
		t.Fatal(err)
	}
	recreated := readyIssuer()
	recreated.UID = "uid-iss-new"
	if err := cl.Create(context.Background(), recreated); err != nil {
		t.Fatal(err)
	}
	got = reconcileRule(t, cl)
	ready = meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready.Status != metav1.ConditionFalse || ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleReferenceReplacedReason {
		t.Fatalf("Ready = %+v, want False ReferenceReplaced", ready)
	}
	if got.Status.IssuerUID != "uid-iss" {
		t.Fatalf("recorded issuer uid %q, want the original uid-iss kept", got.Status.IssuerUID)
	}
}

// TestAnEditedRuleWaitsForItsIssuersStatus walks an issuer edit and a rule edit through Reconcile, which stamps each
// judgement with the rule's generation: the rule accepted with the issuer requiring env=staging; the issuer edited to
// env=prod, its status lagging; the rule edited from one tenant to another; then the issuer's status catching up. The
// rule is never Ready at its edited generation while the issuer's status still says staging, and an unchanged rule
// keeps the issuer's last verified status meanwhile. With an older rule waiting for the same issuer and network, the
// edited rule, no longer in use while it waits, loses the pair to it.
func TestAnEditedRuleWaitsForItsIssuersStatus(t *testing.T) {
	for _, tt := range []struct {
		name       string
		competitor bool
		wantReady  metav1.ConditionStatus
		wantReason string
		// wantRecorded is the issuer generation status records at the end: the caught-up one once accepted, the
		// previous one if the rule loses.
		wantRecorded int64
	}{
		{"alone", false, metav1.ConditionTrue, iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason, 2},
		{"beside an older waiting rule", true, metav1.ConditionFalse, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			issuer := readyIssuer()
			issuer.Spec.RequiredClaims = claimValues(map[string]string{"env": "staging"})
			issuer.Status.RequiredClaims = claimValues(map[string]string{"env": "staging"})
			var others []ctrl.Object
			if tt.competitor {
				older := aRule()
				older.Name = "cust-0042-older"
				older.CreationTimestamp = metav1.NewTime(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
				older.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
					Status: metav1.ConditionFalse, Reason: iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason,
					ObservedGeneration: 1, LastTransitionTime: metav1.Now()}}
				others = append(others, older)
			}
			rule := aRule()
			rule.CreationTimestamp = metav1.NewTime(time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC))
			if tt.competitor {
				// In use before the older rule was re-enabled, so it holds the pair until its edit.
				rule.Status.IssuerUID, rule.Status.NetworkUID, rule.Status.ObservedGeneration = "uid-iss", "uid-net", 1
				rule.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
					Status: metav1.ConditionTrue, Reason: iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason,
					ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(time.Date(2026, 12, 19, 0, 0, 5, 0, time.UTC))}}
			}
			step := func(want metav1.ConditionStatus, wantReason string, wantObserved, wantRecorded int64) {
				t.Helper()
				current := rule.DeepCopy()
				current.ResourceVersion = ""
				objects := append([]ctrl.Object{issuer.DeepCopy(), aNetwork(), current}, others...)
				cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).WithObjects(objects...).
					WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
				rule = reconcileRule(t, cl)
				ready := meta.FindStatusCondition(rule.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
				if ready == nil || ready.Status != want || ready.Reason != wantReason || ready.ObservedGeneration != wantObserved {
					t.Fatalf("Ready = %+v, want %s %s at generation %d", ready, want, wantReason, wantObserved)
				}
				if rule.Status.IssuerObservedGeneration != wantRecorded {
					t.Fatalf("recorded issuer generation %d, want %d", rule.Status.IssuerObservedGeneration, wantRecorded)
				}
				if rule.Status.IssuerUID != "uid-iss" || rule.Status.NetworkUID != "uid-net" {
					t.Fatalf("recorded uids %q %q, want uid-iss uid-net", rule.Status.IssuerUID, rule.Status.NetworkUID)
				}
			}

			step(metav1.ConditionTrue, iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason, 1, 1)

			// The issuer is edited; its status still describes the previous generation.
			issuer.Generation = 2
			issuer.Spec.RequiredClaims = claimValues(map[string]string{"env": "prod"})
			step(metav1.ConditionTrue, iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason, 1, 1)

			// The rule is edited meanwhile: it waits, on this pass and the next.
			rule.Generation = 2
			rule.Spec.Subject.Claims[0].Values = []string{"cust-0043"}
			step(metav1.ConditionFalse, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotReadyReason, 2, 1)
			step(metav1.ConditionFalse, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotReadyReason, 2, 1)

			// The issuer's status catches up.
			issuer.Status.ObservedGeneration = 2
			issuer.Status.RequiredClaims = claimValues(map[string]string{"env": "prod"})
			step(tt.wantReady, tt.wantReason, 2, tt.wantRecorded)
		})
	}
}

// TestAWaitingRuleIsBoundToTheNetworkItFirstSaw: a rule waiting behind the rule in use records the network's uid
// at first sight, so when the network is recreated under the same name, the waiting rule doesn't take it over: both
// rules end ReferenceReplaced.
func TestAWaitingRuleIsBoundToTheNetworkItFirstSaw(t *testing.T) {
	inUse := aRule()
	inUse.Name = "cust-0042-first"
	inUse.Status.IssuerUID, inUse.Status.NetworkUID, inUse.Status.ObservedGeneration = "uid-iss", "uid-net", 1
	inUse.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
		Status: metav1.ConditionTrue, Reason: iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason,
		ObservedGeneration: 1, LastTransitionTime: metav1.Now()}}
	waiting := aRule()
	waiting.Spec.Subject.Claims[0].Values = []string{"cust-0043"}
	build := func(network *unstructured.Unstructured, rules ...*iamv1alpha1.WorkloadIdentityNetworkRule) ctrl.Client {
		objects := make([]ctrl.Object, 0, 2+len(rules))
		objects = append(objects, readyIssuer(), network)
		for _, r := range rules {
			current := r.DeepCopy()
			current.ResourceVersion = ""
			objects = append(objects, current)
		}
		return fake.NewClientBuilder().WithScheme(testScheme(t, true)).WithObjects(objects...).
			WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	}
	waiting = reconcileNamed(t, build(aNetwork(), inUse, waiting), "cust-0042-join")
	ready := meta.FindStatusCondition(waiting.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason ||
		waiting.Status.IssuerUID != "uid-iss" || waiting.Status.NetworkUID != "uid-net" {
		t.Fatalf("the waiting rule: %s, uids %q %q; want IssuerJoinedByAnotherRule with uid-iss and uid-net recorded",
			ready.Reason, waiting.Status.IssuerUID, waiting.Status.NetworkUID)
	}
	if !strings.Contains(ready.Message, `"cust-0042-first"`) {
		t.Fatalf("the waiting rule's message %q doesn't name the rule in use", ready.Message)
	}

	// The network is deleted and recreated under the same name: a new uid.
	recreated := aNetwork()
	recreated.SetUID(types.UID("uid-net-new"))
	cl := build(recreated, inUse, waiting)
	for _, name := range []string{"cust-0042-first", "cust-0042-join"} {
		got := reconcileNamed(t, cl, name)
		ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
		if ready.Status != metav1.ConditionFalse || ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleReferenceReplacedReason {
			t.Fatalf("%s: Ready %s %s, want False ReferenceReplaced", name, ready.Status, ready.Reason)
		}
	}
}

// unservedNetworks answers a list of networks as a control plane that doesn't serve the kind does.
var unservedNetworks = interceptor.Funcs{List: func(ctx context.Context, c ctrl.WithWatch, list ctrl.ObjectList, opts ...ctrl.ListOption) error {
	if u, ok := list.(*unstructured.UnstructuredList); ok && u.GroupVersionKind() == networkList {
		return &meta.NoKindMatchError{GroupKind: networkKind.GroupKind(), SearchedVersions: []string{networkKind.Version}}
	}
	return c.List(ctx, list, opts...)
}}

func TestReconcileWithoutTheNetworkKind(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).
		WithObjects(readyIssuer(), aRule()).WithInterceptorFuncs(unservedNetworks).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	got := reconcileRule(t, cl)
	ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready == nil || ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleNetworkNotFoundReason {
		t.Fatalf("Ready = %+v, want False NetworkNotFound", ready)
	}
	// The issuer is present, so its uid is recorded at first sight; no network is, so none is recorded.
	if got.Status.IssuerUID != "uid-iss" || got.Status.NetworkUID != "" {
		t.Fatalf("recorded uids %q %q, want the issuer's uid-iss and no network's", got.Status.IssuerUID, got.Status.NetworkUID)
	}
}

// TestAnAcceptedRuleKeepsItsStatusWhileTheNetworkKindIsUnserved: a project between versions of the network kind
// must not end every session; the pass fails and is retried, and the status stays as it was.
// acceptedRule is aRule as the controller left it once accepted: Ready at its generation, with the uids recorded.
func acceptedRule() *iamv1alpha1.WorkloadIdentityNetworkRule {
	r := aRule()
	r.Status.IssuerUID, r.Status.NetworkUID = "uid-iss", "uid-net"
	r.Status.ObservedGeneration, r.Status.IssuerObservedGeneration = r.Generation, 1
	r.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
		Status: metav1.ConditionTrue, Reason: iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason,
		ObservedGeneration: r.Generation, LastTransitionTime: metav1.Now()}}
	return r
}

func TestAnAcceptedRuleKeepsItsStatusWhileTheNetworkKindIsUnserved(t *testing.T) {
	accepted := acceptedRule()
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).
		WithObjects(readyIssuer(), accepted).WithInterceptorFuncs(unservedNetworks).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	c := &Controller{clientFor: func(context.Context, multicluster.ClusterName) (ctrl.Client, error) { return cl, nil }}
	req := mcreconcile.Request{ClusterName: "project-a", Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "cust-0042-join"}}}
	if _, err := c.Reconcile(context.Background(), req); err == nil {
		t.Fatal("Reconcile succeeded with the network kind unserved; want an error, so the pass is retried")
	}
	got := &iamv1alpha1.WorkloadIdentityNetworkRule{}
	if err := cl.Get(context.Background(), types.NamespacedName{Name: "cust-0042-join"}, got); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition) {
		t.Fatalf("an accepted rule lost Ready while the network kind was unserved: %+v", got.Status.Conditions)
	}
}

// TestAnIssuerWithdrawalReachesARuleWhileTheNetworkKindIsUnserved: only the network side is held while the kind is
// unserved. Disabling, deleting or losing the issuer, which doesn't change the rule's generation, still takes the rule
// out of use, and the pass then succeeds.
func TestAnIssuerWithdrawalReachesARuleWhileTheNetworkKindIsUnserved(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issuer func() []ctrl.Object
		reason string
	}{
		{"disabled", func() []ctrl.Object {
			iss := readyIssuer()
			iss.Spec.Disabled = true
			return []ctrl.Object{iss}
		}, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotReadyReason},
		{"not Ready", func() []ctrl.Object {
			iss := readyIssuer()
			iss.Status.Conditions[0].Status, iss.Status.Conditions[0].Reason = metav1.ConditionFalse, "KeySetStale"
			return []ctrl.Object{iss}
		}, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotReadyReason},
		{"being deleted", func() []ctrl.Object {
			iss := readyIssuer()
			iss.Finalizers = []string{"test.miloapis.com/hold"}
			iss.DeletionTimestamp = &metav1.Time{Time: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
			return []ctrl.Object{iss}
		}, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotFoundReason},
		{"deleted", func() []ctrl.Object { return nil }, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotFoundReason},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).
				WithObjects(append(tc.issuer(), acceptedRule())...).WithInterceptorFuncs(unservedNetworks).
				WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
			got := reconcileRule(t, cl)
			ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
			if ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason || got.Status.NetworkUID != "uid-net" {
				t.Fatalf("Ready %s %s, network uid %q; want False %s with uid-net kept", ready.Status, ready.Reason,
					got.Status.NetworkUID, tc.reason)
			}
		})
	}
}

// TestAnEditedRuleIsNotHeldWhileTheNetworkKindIsUnserved: a rule edited since it was accepted isn't in use, so its
// network isn't held: it waits with NetworkNotFound, and nothing is accepted on a held network.
func TestAnEditedRuleIsNotHeldWhileTheNetworkKindIsUnserved(t *testing.T) {
	edited := acceptedRule()
	edited.Generation = 2
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).
		WithObjects(readyIssuer(), edited).WithInterceptorFuncs(unservedNetworks).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	got := reconcileRule(t, cl)
	ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleNetworkNotFoundReason || ready.ObservedGeneration != 2 {
		t.Fatalf("Ready %+v; want False NetworkNotFound at generation 2", ready)
	}
}

// TestReconcileLeavesATerminatingRuleAsItIs: a rule being deleted keeps its status (consumers read its deletion), and
// isn't requeued.
func TestReconcileLeavesATerminatingRuleAsItIs(t *testing.T) {
	terminating := aRule()
	terminating.Finalizers = []string{"test.miloapis.com/hold"}
	terminating.DeletionTimestamp = &metav1.Time{Time: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	terminating.Status.IssuerUID, terminating.Status.NetworkUID = "uid-iss", "uid-net"
	terminating.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
		Status: metav1.ConditionTrue, Reason: iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason, LastTransitionTime: metav1.Now()}}
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).WithObjects(readyIssuer(), aNetwork(), terminating).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	c := &Controller{clientFor: func(context.Context, multicluster.ClusterName) (ctrl.Client, error) { return cl, nil }}
	req := mcreconcile.Request{ClusterName: "project-a", Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "cust-0042-join"}}}
	res, err := c.Reconcile(context.Background(), req)
	if err != nil || res.RequeueAfter != 0 {
		t.Fatalf("Reconcile = %+v, %v; want no requeue and no error", res, err)
	}
	got := &iamv1alpha1.WorkloadIdentityNetworkRule{}
	if err := cl.Get(context.Background(), types.NamespacedName{Name: "cust-0042-join"}, got); err != nil {
		t.Fatal(err)
	}
	ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready == nil || ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason || got.Status.ObservedGeneration != 0 {
		t.Fatalf("the terminating rule's status changed: %+v", got.Status)
	}
}

// TestAWaitingRuleWhileTheNetworkKindIsUnserved: only a rule in use fails static; a waiting rule with recorded uids
// is judged as usual (NetworkNotFound, its uids kept), so a project between versions of the kind isn't retried forever
// on its account.
func TestAWaitingRuleWhileTheNetworkKindIsUnserved(t *testing.T) {
	waiting := aRule()
	waiting.Status.IssuerUID, waiting.Status.NetworkUID = "uid-iss", "uid-net"
	waiting.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
		Status: metav1.ConditionFalse, Reason: iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason,
		LastTransitionTime: metav1.Now()}}
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).
		WithObjects(readyIssuer(), waiting).WithInterceptorFuncs(unservedNetworks).
		WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).Build()
	got := reconcileRule(t, cl)
	ready := meta.FindStatusCondition(got.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleNetworkNotFoundReason ||
		got.Status.IssuerUID != "uid-iss" || got.Status.NetworkUID != "uid-net" {
		t.Fatalf("Ready %s, uids %q %q; want NetworkNotFound with uid-iss and uid-net kept", ready.Reason,
			got.Status.IssuerUID, got.Status.NetworkUID)
	}
}

func TestReconcileOfADeletedRule(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(testScheme(t, true)).Build()
	c := &Controller{clientFor: func(context.Context, multicluster.ClusterName) (ctrl.Client, error) { return cl, nil }}
	req := mcreconcile.Request{ClusterName: "project-a", Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "gone"}}}
	if _, err := c.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile of a deleted rule: %v", err)
	}
}

// countable is what a consumer counts: a rule whose Ready condition is True at the rule's own current generation, read
// from the condition itself.
func countable(r *iamv1alpha1.WorkloadIdentityNetworkRule) bool {
	ready := meta.FindStatusCondition(r.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	return ready != nil && ready.Status == metav1.ConditionTrue && ready.ObservedGeneration == r.Generation
}

// TestAnEditedReadyRuleIsNotCountedUntilJudged: an edit to an accepted rule, here to an Exists condition, leaves Ready
// from the previous generation, which no consumer counts. The controller then judges the edit and writes Ready and
// status.observedGeneration, both at the new generation, in one status update.
func TestAnEditedReadyRuleIsNotCountedUntilJudged(t *testing.T) {
	rule := aRule()
	// writes records each status update the controller sends, as sent.
	var writes []iamv1alpha1.WorkloadIdentityNetworkRule
	build := func() ctrl.Client {
		current := rule.DeepCopy()
		current.ResourceVersion = ""
		return fake.NewClientBuilder().WithScheme(testScheme(t, true)).WithObjects(readyIssuer(), aNetwork(), current).
			WithStatusSubresource(&iamv1alpha1.WorkloadIdentityNetworkRule{}).
			WithInterceptorFuncs(interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, c ctrl.Client, sub string, obj ctrl.Object, opts ...ctrl.SubResourceUpdateOption) error {
					if r, ok := obj.(*iamv1alpha1.WorkloadIdentityNetworkRule); ok && sub == "status" {
						writes = append(writes, *r.DeepCopy())
					}
					return c.SubResource(sub).Update(ctx, obj, opts...)
				},
			}).Build()
	}
	rule = reconcileRule(t, build())
	if !countable(rule) || rule.Status.ObservedGeneration != 1 {
		t.Fatalf("the rule as created: countable %v, status.observedGeneration %d", countable(rule), rule.Status.ObservedGeneration)
	}

	// The edit, as the API server stores it: a new generation, with status still describing the previous one.
	rule.Generation = 2
	rule.Spec.Subject.Claims = []iamv1alpha1.ClaimCondition{{Path: "/sub", Operator: iamv1alpha1.ClaimOperatorExists}}
	if countable(rule) {
		t.Fatal("a consumer would count the edited rule on its previous acceptance")
	}

	writes = nil
	rule = reconcileRule(t, build())
	if len(writes) != 1 {
		t.Fatalf("%d status updates for the edit, want 1", len(writes))
	}
	written := meta.FindStatusCondition(writes[0].Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if written == nil || written.ObservedGeneration != 2 || writes[0].Status.ObservedGeneration != 2 {
		t.Fatalf("the update carried Ready %+v and status.observedGeneration %d; want both at 2", written, writes[0].Status.ObservedGeneration)
	}
	ready := meta.FindStatusCondition(rule.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleAwaitsClaimRulesReason {
		t.Fatalf("Ready after the edit = %+v, want False AwaitsClaimRules", ready)
	}
	if ready.ObservedGeneration != 2 || rule.Status.ObservedGeneration != 2 {
		t.Fatalf("Ready at generation %d, status at %d; want both 2", ready.ObservedGeneration, rule.Status.ObservedGeneration)
	}
	if countable(rule) {
		t.Fatal("a consumer would count the edited rule")
	}
}

// TestAnEmptyValueOnAnOrdinaryIssuerRequiresTheClaimEmpty: on an issuer the catalog doesn't list, In with one empty
// value is accepted, and compiles to the claim present with the empty string, which the gateways check exactly, so a
// token without the claim doesn't match. On a shared issuer an empty value pins no customer (the shared cases).
func TestAnEmptyValueOnAnOrdinaryIssuerRequiresTheClaimEmpty(t *testing.T) {
	rule := aRule()
	rule.Spec.Subject.Claims = []iamv1alpha1.ClaimCondition{{Path: "/team", Operator: iamv1alpha1.ClaimOperatorIn, Values: []string{""}}}
	got := Evaluate(rule, Inputs{
		Issuers:  []iamv1alpha1.WorkloadIdentityIssuer{*readyIssuer()},
		Networks: []Network{{Namespace: "default", Name: "cust-0042", UID: "uid-net"}},
		Rules:    []iamv1alpha1.WorkloadIdentityNetworkRule{*rule},
	})
	if !got.Ready || got.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason {
		t.Fatalf("got %s: %s; want Accepted", got.Reason, got.Message)
	}
	if value, ok := got.RequiredClaims["team"]; !ok || value != "" || len(got.RequiredClaims) != 1 {
		t.Fatalf("required claims %v, want exactly team=\"\"", got.RequiredClaims)
	}
}
