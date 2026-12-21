package keyset

import (
	"context"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

func TestSetDomainVerifiedMatchesTheExactHost(t *testing.T) {
	verified := map[string]bool{"idp.example.com": true, "example.org": true}
	cases := []struct {
		name      string
		issuerURI string
		want      metav1.ConditionStatus
		reason    string
	}{
		{"the issuer's host is verified", "https://idp.example.com", metav1.ConditionTrue, "DomainVerified"},
		{"the host of an issuer with a path", "https://idp.example.com/tenant/v2.0", metav1.ConditionTrue, "DomainVerified"},
		{"an explicit port 443", "https://idp.example.com:443", metav1.ConditionTrue, "DomainVerified"},
		{"a host in upper case", "https://IDP.example.com", metav1.ConditionTrue, "DomainVerified"},
		{"another host", "https://login.example.com", metav1.ConditionFalse, "NoVerifiedDomain"},
		{"a subdomain of a verified domain", "https://idp.example.org", metav1.ConditionFalse, "NoVerifiedDomain"},
		{"the parent of a verified domain", "https://example.com", metav1.ConditionFalse, "NoVerifiedDomain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
			issuer.Spec.OIDC.IssuerURI = tc.issuerURI
			SetDomainVerified(issuer, verified)
			if c := condition(t, issuer, "DomainVerified"); c.Status != tc.want || c.Reason != tc.reason || c.ObservedGeneration != 3 {
				t.Fatalf("DomainVerified = %+v; want %s %s", c, tc.want, tc.reason)
			}
		})
	}
	t.Run("no verified Domain at all", func(t *testing.T) {
		issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
		SetDomainVerified(issuer, map[string]bool{})
		if c := condition(t, issuer, "DomainVerified"); c.Status != metav1.ConditionFalse {
			t.Fatalf("DomainVerified = %+v; want False", c)
		}
	})
}

func domain(name, domainName string, conditions ...map[string]any) *unstructured.Unstructured {
	list := make([]any, 0, len(conditions))
	for _, c := range conditions {
		list = append(list, c)
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.datumapis.com/v1alpha",
		"kind":       "Domain",
		"metadata":   map[string]any{"name": name, "namespace": "default"},
		"spec":       map[string]any{"domainName": domainName},
		"status":     map[string]any{"conditions": list},
	}}
}

func TestVerifiedDomainHostsReadsVerifiedDomainsOnly(t *testing.T) {
	domainKind := domainList.GroupVersion().WithKind("Domain")
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(domainKind, meta.RESTScopeNamespace)
	cl := fake.NewClientBuilder().WithScheme(runtime.NewScheme()).WithRESTMapper(mapper).WithObjects(
		domain("verified", "IDP.example.com", map[string]any{"type": "Verified", "status": "True"}),
		domain("pending", "pending.example.com", map[string]any{"type": "Verified", "status": "False"}),
		domain("dns-only", "dns.example.com", map[string]any{"type": "VerifiedDNS", "status": "True"}),
		domain("no-status", "none.example.com"),
	).Build()
	hosts, err := verifiedDomainHosts(context.Background(), cl)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || !hosts["idp.example.com"] {
		t.Fatalf("verified hosts = %v; want only idp.example.com, in lower case", hosts)
	}

	// Where the Domain kind is not served, no host is verified, and that is not an error.
	cl = fake.NewClientBuilder().WithScheme(runtime.NewScheme()).WithRESTMapper(meta.NewDefaultRESTMapper(nil)).Build()
	hosts, err = verifiedDomainHosts(context.Background(), cl)
	if err != nil || len(hosts) != 0 {
		t.Fatalf("without the Domain kind: hosts %v, err %v; want none and no error", hosts, err)
	}
}

// oneCluster is a manager with one cluster, whose client the test chooses. Reconcile calls nothing else on it.
type oneCluster struct {
	mcmanager.Manager
	cl client.Client
}

func (m oneCluster) GetCluster(context.Context, multicluster.ClusterName) (cluster.Cluster, error) {
	return clusterWithClient{cl: m.cl}, nil
}

type clusterWithClient struct {
	cluster.Cluster
	cl client.Client
}

func (c clusterWithClient) GetClient() client.Client { return c.cl }

// TestReconcileWritesStatusWhenDomainsCannotBeListed refuses the Domain list, as Milo would while the controller's
// role lacks the domains rule. Disabling the issuer must still reach its status, DomainVerified must stay as it
// was, and the error must come back so the request is retried.
func TestReconcileWritesStatusWhenDomainsCannotBeListed(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
	Evaluate(issuer, metav1.Now())
	SetDomainVerified(issuer, map[string]bool{"idp.example.com": true})
	issuer.Spec.Disabled = true
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(issuer).WithStatusSubresource(issuer).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if u, ok := list.(*unstructured.UnstructuredList); ok && u.GroupVersionKind().Kind == "DomainList" {
					return apierrors.NewForbidden(schema.GroupResource{Group: "networking.datumapis.com", Resource: "domains"},
						"", errors.New("no rule allows it"))
				}
				return c.List(ctx, list, opts...)
			},
		}).Build()

	c := &Controller{mgr: oneCluster{cl: cl}}
	_, err := c.Reconcile(context.Background(), mcreconcile.Request{Request: reconcile.Request{NamespacedName: client.ObjectKey{Name: issuer.Name}}})
	if err == nil || !strings.Contains(err.Error(), "Domains") {
		t.Fatalf("Reconcile returned %v; want the Domain list's error, so the request is retried", err)
	}
	got := &iamv1alpha1.WorkloadIdentityIssuer{}
	if err := cl.Get(context.Background(), client.ObjectKey{Name: issuer.Name}, got); err != nil {
		t.Fatal(err)
	}
	if r := meta.FindStatusCondition(got.Status.Conditions, "Ready"); r == nil || r.Status != metav1.ConditionFalse || r.Reason != "Disabled" {
		t.Fatalf("Ready = %+v; want False, Disabled, though Domains could not be listed", r)
	}
	if d := meta.FindStatusCondition(got.Status.Conditions, "DomainVerified"); d == nil || d.Status != metav1.ConditionTrue {
		t.Fatalf("DomainVerified = %+v; want it left True, as it was", d)
	}
}

// An issuer deleted between its read and its status update is done, not an error: retrying it only logs a failure.
func TestReconcileIgnoresAnIssuerDeletedBeforeItsStatusUpdate(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(issuer).WithStatusSubresource(issuer).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				return apierrors.NewNotFound(schema.GroupResource{Group: "iam.miloapis.com", Resource: "workloadidentityissuers"}, obj.GetName())
			},
		}).Build()
	c := &Controller{mgr: oneCluster{cl: cl}}
	if _, err := c.Reconcile(context.Background(), mcreconcile.Request{Request: reconcile.Request{NamespacedName: client.ObjectKey{Name: issuer.Name}}}); err != nil {
		t.Fatalf("Reconcile returned %v; want nil for an issuer deleted mid-reconcile", err)
	}
}
