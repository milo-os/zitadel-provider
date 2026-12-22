package controller

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"go.miloapis.com/auth-provider-zitadel/internal/config"
	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

func TestWorkloadIdentityIssuerControllersAreOffByDefault(t *testing.T) {
	// The --enable-workload-identity-issuers flag takes its default from here.
	if config.NewControllerConfig().EnableWorkloadIdentityIssuers {
		t.Fatal("the WorkloadIdentityIssuer controllers are enabled by default; they must be opted into")
	}
}

// servedKinds returns a REST mapper that maps the given kinds only.
func servedKinds(kinds ...schema.GroupVersionKind) meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper(nil)
	for _, kind := range kinds {
		mapper.Add(kind, meta.RESTScopeRoot)
	}
	return mapper
}

// failingMapper fails every lookup with an error other than a missing kind.
type failingMapper struct{ meta.RESTMapper }

func (failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, errors.New("discovery is unavailable")
}

func TestWorkloadIdentityIssuerControllersAreSetUpOnlyWhenEnabledAndServed(t *testing.T) {
	issuerKind := iamv1alpha1.SchemeGroupVersion.WithKind("WorkloadIdentityIssuer")

	// Disabled: nothing is set up, so neither the manager nor the kinds are used, even nil ones.
	registered, err := setupWorkloadIdentityIssuerControllers(false, nil, nil, nil)
	if err != nil || registered {
		t.Fatalf("disabled: registered %v, err %v; want nothing set up", registered, err)
	}

	// Enabled, but the kind is not served: left out without an error, so the other controllers keep running.
	registered, err = setupWorkloadIdentityIssuerControllers(true, nil, servedKinds(), nil)
	if err != nil || registered {
		t.Fatalf("not served: registered %v, err %v; want nothing set up and no error", registered, err)
	}

	// Enabled, and the lookup itself fails: an error, like any other failure to set a controller up.
	registered, err = setupWorkloadIdentityIssuerControllers(true, nil, failingMapper{}, nil)
	if err == nil || !strings.Contains(err.Error(), "discovery is unavailable") || registered {
		t.Fatalf("lookup failed: registered %v, err %v; want the lookup's error", registered, err)
	}

	// Enabled and served: the controllers are built against the manager given. With no manager the builder
	// refuses them, which shows the cases above never reached the builder.
	registered, err = setupWorkloadIdentityIssuerControllers(true, nil, servedKinds(issuerKind), nil)
	if err == nil || !strings.Contains(err.Error(), "must provide a non-nil Manager") || registered {
		t.Fatalf("served: registered %v, err %v; want the builder to refuse a nil manager", registered, err)
	}
}

func TestTheControllerSchemeRecognizesWorkloadIdentityIssuers(t *testing.T) {
	// The controllers read and write the kind through the binary's scheme, which takes it from Milo's
	// iam.miloapis.com/v1alpha1 package. A Milo version that declares the type without registering it would
	// compile and then fail at the first reconcile.
	for _, kind := range []string{"WorkloadIdentityIssuer", "WorkloadIdentityIssuerList"} {
		gvk := iamv1alpha1.SchemeGroupVersion.WithKind(kind)
		if !scheme.Recognizes(gvk) {
			t.Errorf("the controller's scheme does not recognize %s", gvk)
		}
	}
}

// The flags narrow the fetch's address checks for a test environment, and never switch them off.
func TestWorkloadIdentityIssuerControllerFlags(t *testing.T) {
	c, err := workloadIdentityIssuerController(false, []string{"10.0.0.53/32"}, time.Hour)
	if err != nil || c.Keys == nil || c.Grace != time.Hour {
		t.Fatalf("an allowed /32: %+v, %v", c, err)
	}
	if _, err := workloadIdentityIssuerController(false, []string{"10.1.0.0/16", "2001:db8:1::/64"}, time.Hour); err != nil {
		t.Fatalf("a /16 and a /64: %v", err)
	}
	for _, prefixes := range [][]string{{"0.0.0.0/0"}, {"::/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"10.0.0.0/7"},
		{"10.0.0.0/15"}, {"2001:db8::/63"}, {"127.0.0.1/32"}, {"169.254.169.254/32"}, {"0.0.0.1/32"}, {"::1/128"},
		{"fe80::1/128"}, {"::ffff:10.0.0.1/128"}, {"not-a-prefix"}} {
		if _, err := workloadIdentityIssuerController(false, prefixes, time.Hour); err == nil {
			t.Errorf("%v accepted", prefixes)
		}
	}
	if _, err := workloadIdentityIssuerController(false, nil, 0); err == nil {
		t.Error("a zero grace accepted")
	}
}

// Key fetching is its own switch, off by default, so the issuer controllers can run with pasted key sets only.
func TestWorkloadIdentityIssuerKeyFetchingIsItsOwnSwitch(t *testing.T) {
	if config.NewControllerConfig().EnableWorkloadIdentityIssuerKeyFetching {
		t.Error("key fetching is on by default")
	}
	for _, fetching := range []bool{false, true} {
		c, err := workloadIdentityIssuerController(fetching, nil, time.Hour)
		if err != nil || c.Fetch != fetching {
			t.Errorf("fetching %v: %+v, %v", fetching, c, err)
		}
	}
}

// With no allowed prefixes, the fetch's policy is public addresses only.
func TestFetchAllowWithoutPrefixesIsPublicOnly(t *testing.T) {
	allow, err := fetchAllow(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.0.53", "127.0.0.1", "169.254.169.254", "192.168.1.1", "fd00::1", "::1"} {
		if allow.Permits(netip.MustParseAddr(addr)) {
			t.Errorf("%s permitted with no prefixes", addr)
		}
	}
	if !allow.Permits(netip.MustParseAddr("1.1.1.1")) {
		t.Error("a public address refused")
	}
	narrowed, err := fetchAllow([]string{"10.0.0.53/32"})
	if err != nil || !narrowed.Permits(netip.MustParseAddr("10.0.0.53")) ||
		narrowed.Permits(netip.MustParseAddr("10.0.0.54")) {
		t.Fatalf("an allowed /32: %v", err)
	}
}
