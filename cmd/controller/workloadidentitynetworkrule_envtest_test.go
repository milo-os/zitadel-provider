package controller

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	mcsingle "sigs.k8s.io/multicluster-runtime/providers/single"

	"go.miloapis.com/auth-provider-zitadel/internal/config"
	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// These tests run the network-rule controller as single mode runs it, against a real API server: its gate on the
// kind being served, and its watches and requeues, which the unit tests of its judgement can't reach.

func TestNetworkRuleControllerIsOffByDefault(t *testing.T) {
	if config.NewControllerConfig().EnableWorkloadIdentityNetworkRules {
		t.Fatal("--enable-workload-identity-network-rules defaults to true; it must default to false")
	}
}

func TestNetworkRuleControllerWithoutTheCRD(t *testing.T) {
	mgr, mapper, _ := newSingleModeManager(t, startTestAPIServer(t, nil))
	registered, err := setupWorkloadIdentityNetworkRuleController(true, mgr, mapper)
	if err != nil {
		t.Fatal(err)
	}
	if registered {
		t.Fatal("the WorkloadIdentityNetworkRule controller was set up although the kind is not served")
	}
}

// TestNetworkRuleControllerEndToEnd: a rule is accepted; a second rule for the same issuer and network waits;
// disabling the first lets the second in, through the watch on rules; re-enabling the first leaves the second, which
// is in use, where it is.
func TestNetworkRuleControllerEndToEnd(t *testing.T) {
	// The issuer and network-rule CRDs come from the Milo module this module requires, as the issuer's envtest takes
	// its CRD; the Network kind is a stand-in (testdata/networkcrd).
	issuerCRD := miloWorkloadIdentityIssuerCRD(t)
	crds := []string{issuerCRD, filepath.Join(filepath.Dir(issuerCRD), "iam.miloapis.com_workloadidentitynetworkrules.yaml"),
		filepath.Join("testdata", "networkcrd")}
	mgr, mapper, cfg := newSingleModeManager(t, startTestAPIServer(t, crds))
	registered, err := setupWorkloadIdentityNetworkRuleController(true, mgr, mapper)
	if err != nil || !registered {
		t.Fatalf("the controller wasn't set up although the kind is served: registered %v, %v", registered, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()

	c, err := client.New(cfg, client.Options{Scheme: mgr.GetLocalManager().GetScheme()})
	if err != nil {
		t.Fatal(err)
	}
	readyIssuer(t, ctx, c)
	network := &unstructured.Unstructured{}
	network.SetAPIVersion("networking.datumapis.com/v1alpha")
	network.SetKind("Network")
	network.SetNamespace("default")
	network.SetName("wi-demo")
	if err := c.Create(ctx, network); err != nil {
		t.Fatal(err)
	}

	first := networkRule("first", "demo-tenant")
	if err := c.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	waitForReason(t, ctx, c, stopped, "first", iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason)
	second := networkRule("second", "demo-tenant")
	if err := c.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	waitForReason(t, ctx, c, stopped, "second", iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason)

	setDisabled(t, ctx, c, "first", true)
	waitForReason(t, ctx, c, stopped, "second", iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason)
	setDisabled(t, ctx, c, "first", false)
	waitForReason(t, ctx, c, stopped, "first", iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason)
	waitForReason(t, ctx, c, stopped, "second", iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason)

	// The rule in use starts terminating, held by a finalizer: the waiting rule takes over at once, and the
	// terminating rule's own status is left as it was.
	held := &iamv1alpha1.WorkloadIdentityNetworkRule{}
	if err := c.Get(ctx, client.ObjectKey{Name: "second"}, held); err != nil {
		t.Fatal(err)
	}
	held.Finalizers = append(held.Finalizers, "test.miloapis.com/hold")
	if err := c.Update(ctx, held); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, held); err != nil {
		t.Fatal(err)
	}
	waitForReason(t, ctx, c, stopped, "first", iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason)
	if err := c.Get(ctx, client.ObjectKey{Name: "second"}, held); err != nil || held.DeletionTimestamp == nil {
		t.Fatalf("rule second should still be terminating (err %v)", err)
	}
	if !meta.IsStatusConditionTrue(held.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition) {
		t.Fatalf("the terminating rule's status changed: %+v", held.Status.Conditions)
	}
	held.Finalizers = nil
	if err := c.Update(ctx, held); err != nil {
		t.Fatal(err)
	}
}

func newSingleModeManager(t *testing.T, cfg *rest.Config) (mcmanager.Manager, meta.RESTMapper, *rest.Config) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	deploymentCluster, err := cluster.New(cfg, func(o *cluster.Options) { o.Scheme = scheme })
	if err != nil {
		t.Fatal(err)
	}
	provider := &wrappedSingleClusterProvider{Provider: mcsingle.New("single", deploymentCluster), cluster: deploymentCluster}
	// Several tests in this package register the same controllers; their names need be unique only per process.
	mgr, err := mcmanager.New(cfg, provider, ctrl.Options{
		Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		Controller: ctrlconfig.Controller{SkipNameValidation: ptr.To(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = deploymentCluster.Start(ctx) }()
	return mgr, deploymentCluster.GetRESTMapper(), cfg
}

// readyIssuer creates issuer demo-idp and marks it Ready, as its own controller would.
func readyIssuer(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	iss := &iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Name: "demo-idp"}}
	iss.Spec.OIDC = &iamv1alpha1.OIDCIssuer{IssuerURI: "https://idp.example.com",
		JWKS: iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}}
	if err := c.Create(ctx, iss); err != nil {
		t.Fatal(err)
	}
	iss.Status.Issuer = iss.Spec.OIDC.IssuerURI
	iss.Status.ObservedGeneration = iss.Generation
	iss.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityIssuerReadyCondition,
		Status: metav1.ConditionTrue, Reason: iamv1alpha1.WorkloadIdentityIssuerKeySetVerifiedReason,
		Message: "the key set is verified", LastTransitionTime: metav1.Now()}}
	if err := c.Status().Update(ctx, iss); err != nil {
		t.Fatal(err)
	}
}

func networkRule(name, tenant string) *iamv1alpha1.WorkloadIdentityNetworkRule {
	r := &iamv1alpha1.WorkloadIdentityNetworkRule{ObjectMeta: metav1.ObjectMeta{Name: name}}
	r.Spec.IssuerRef.Name = "demo-idp"
	r.Spec.NetworkRef = iamv1alpha1.WorkloadIdentityNetworkReference{Namespace: "default", Name: "wi-demo"}
	r.Spec.Subject.Claims = []iamv1alpha1.ClaimCondition{{Path: "/tenant_id", Operator: iamv1alpha1.ClaimOperatorIn,
		Values: []string{tenant}}}
	return r
}

func setDisabled(t *testing.T, ctx context.Context, c client.Client, name string, disabled bool) {
	t.Helper()
	r := &iamv1alpha1.WorkloadIdentityNetworkRule{}
	if err := c.Get(ctx, client.ObjectKey{Name: name}, r); err != nil {
		t.Fatal(err)
	}
	r.Spec.Disabled = disabled
	if err := c.Update(ctx, r); err != nil {
		t.Fatal(err)
	}
}

// waitForReason waits until rule name's Ready reason is reason at its current generation, or fails.
func waitForReason(t *testing.T, ctx context.Context, c client.Client, stopped <-chan error, name, reason string) {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for {
		r := &iamv1alpha1.WorkloadIdentityNetworkRule{}
		if err := c.Get(ctx, client.ObjectKey{Name: name}, r); err == nil {
			ready := meta.FindStatusCondition(r.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
			// Both generations: consumers read the condition's own, so it must be current too.
			if ready != nil && ready.Reason == reason && r.Status.ObservedGeneration == r.Generation && ready.ObservedGeneration == r.Generation {
				return
			}
		}
		select {
		case err := <-stopped:
			t.Fatalf("the manager stopped while waiting for %s to be %s: %v", name, reason, err)
		case <-deadline:
			t.Fatalf("rule %s never reached %s", name, reason)
		case <-time.After(200 * time.Millisecond):
		}
	}
}
