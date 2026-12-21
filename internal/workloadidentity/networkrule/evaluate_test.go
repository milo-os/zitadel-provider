package networkrule

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// The shared cases are the contract every consumer of network rules runs: this controller for status, and the
// renderer for the required claims it compiles. testdata/network-rule-cases.json is a copy of the shared file.

type casesFile struct {
	Schema             string              `json:"schema"`
	MaxRulesPerNetwork int                 `json:"maxRulesPerNetwork"`
	MaxRequiredClaims  int                 `json:"maxRequiredClaims"`
	Catalog            map[string][]string `json:"catalog"`
	Defaults           caseWorld           `json:"defaults"`
	Cases              []ruleCase          `json:"cases"`
}

type caseWorld struct {
	Issuers    []caseIssuer  `json:"issuers"`
	Networks   []caseNetwork `json:"networks"`
	OtherRules []caseRule    `json:"otherRules"`
}

type ruleCase struct {
	Name       string         `json:"name"`
	Issuers    []caseIssuer   `json:"issuers"`
	Networks   []caseNetwork  `json:"networks"`
	OtherRules []caseRule     `json:"otherRules"`
	Rule       caseRule       `json:"rule"`
	Expect     caseExpectancy `json:"expect"`
}

type caseIssuer struct {
	Name              string     `json:"name"`
	UID               string     `json:"uid"`
	Generation        int64      `json:"generation"`
	DeletionTimestamp *time.Time `json:"deletionTimestamp"`
	Spec              struct {
		IssuerURI      string            `json:"issuerUri"`
		Disabled       bool              `json:"disabled"`
		RequiredClaims map[string]string `json:"requiredClaims"`
	} `json:"spec"`
	Status struct {
		Issuer             string            `json:"issuer"`
		ObservedGeneration int64             `json:"observedGeneration"`
		Ready              bool              `json:"ready"`
		RequiredClaims     map[string]string `json:"requiredClaims"`
	} `json:"status"`
}

type caseNetwork struct {
	Namespace         string     `json:"namespace"`
	Name              string     `json:"name"`
	UID               string     `json:"uid"`
	DeletionTimestamp *time.Time `json:"deletionTimestamp"`
}

type caseRule struct {
	Name              string                                      `json:"name"`
	UID               string                                      `json:"uid"`
	CreationTimestamp time.Time                                   `json:"creationTimestamp"`
	DeletionTimestamp *time.Time                                  `json:"deletionTimestamp"`
	Generation        int64                                       `json:"generation"`
	Spec              iamv1alpha1.WorkloadIdentityNetworkRuleSpec `json:"spec"`
	Status            struct {
		Ready                    bool       `json:"ready"`
		ObservedGeneration       int64      `json:"observedGeneration"`
		ReadySince               *time.Time `json:"readySince"`
		IssuerUID                string     `json:"issuerUID"`
		NetworkUID               string     `json:"networkUID"`
		IssuerObservedGeneration int64      `json:"issuerObservedGeneration"`
	} `json:"status"`
}

type caseExpectancy struct {
	Ready                    bool              `json:"ready"`
	Reason                   string            `json:"reason"`
	IssuerUID                string            `json:"issuerUID"`
	NetworkUID               string            `json:"networkUID"`
	IssuerObservedGeneration int64             `json:"issuerObservedGeneration"`
	RequiredClaims           map[string]string `json:"requiredClaims"`
	// Renderer, when given, is a renderer's verdict where it differs from this controller's; the controller ignores it.
	Renderer json.RawMessage `json:"renderer"`
}

func loadCases(t *testing.T) casesFile {
	t.Helper()
	data, err := os.ReadFile("testdata/network-rule-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f casesFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Schema != "network-rule-cases/v1" {
		t.Fatalf("schema %q, want network-rule-cases/v1", f.Schema)
	}
	return f
}

func (c caseIssuer) object() iamv1alpha1.WorkloadIdentityIssuer {
	iss := iamv1alpha1.WorkloadIdentityIssuer{
		ObjectMeta: metav1.ObjectMeta{Name: c.Name, UID: types.UID(c.UID), Generation: c.Generation,
			DeletionTimestamp: deletion(c.DeletionTimestamp)},
	}
	iss.Spec.OIDC = &iamv1alpha1.OIDCIssuer{IssuerURI: c.Spec.IssuerURI}
	iss.Spec.Disabled = c.Spec.Disabled
	iss.Spec.RequiredClaims = claimValues(c.Spec.RequiredClaims)
	iss.Status.Issuer = c.Status.Issuer
	iss.Status.ObservedGeneration = c.Status.ObservedGeneration
	iss.Status.RequiredClaims = claimValues(c.Status.RequiredClaims)
	ready := metav1.ConditionFalse
	if c.Status.Ready {
		ready = metav1.ConditionTrue
	}
	iss.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityIssuerReadyCondition, Status: ready}}
	return iss
}

// deletion is a case object's deletionTimestamp as metadata: nil unless the case gives one.
func deletion(at *time.Time) *metav1.Time {
	if at == nil {
		return nil
	}
	return &metav1.Time{Time: *at}
}

func claimValues(m map[string]string) map[string]iamv1alpha1.ClaimValue {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]iamv1alpha1.ClaimValue, len(m))
	for k, v := range m {
		out[k] = iamv1alpha1.ClaimValue(v)
	}
	return out
}

func (c caseRule) object() iamv1alpha1.WorkloadIdentityNetworkRule {
	r := iamv1alpha1.WorkloadIdentityNetworkRule{
		ObjectMeta: metav1.ObjectMeta{Name: c.Name, UID: types.UID(c.UID), Generation: c.Generation,
			CreationTimestamp: metav1.NewTime(c.CreationTimestamp), DeletionTimestamp: deletion(c.DeletionTimestamp)},
		Spec: c.Spec,
	}
	r.Status.IssuerUID, r.Status.NetworkUID = c.Status.IssuerUID, c.Status.NetworkUID
	r.Status.ObservedGeneration = c.Status.ObservedGeneration
	r.Status.IssuerObservedGeneration = c.Status.IssuerObservedGeneration
	if c.Status.Ready {
		ready := metav1.Condition{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition, Status: metav1.ConditionTrue,
			ObservedGeneration: c.Status.ObservedGeneration}
		if c.Status.ReadySince != nil {
			ready.LastTransitionTime = metav1.NewTime(*c.Status.ReadySince)
		}
		r.Status.Conditions = []metav1.Condition{ready}
	}
	return r
}

func (f casesFile) inputs(c ruleCase) Inputs {
	issuers, networks, others := f.Defaults.Issuers, f.Defaults.Networks, f.Defaults.OtherRules
	if c.Issuers != nil {
		issuers = c.Issuers
	}
	if c.Networks != nil {
		networks = c.Networks
	}
	if c.OtherRules != nil {
		others = c.OtherRules
	}
	var in Inputs
	for _, i := range issuers {
		in.Issuers = append(in.Issuers, i.object())
	}
	for _, n := range networks {
		in.Networks = append(in.Networks, Network{Namespace: n.Namespace, Name: n.Name, UID: n.UID,
			Deleting: n.DeletionTimestamp != nil})
	}
	for _, r := range others {
		in.Rules = append(in.Rules, r.object())
	}
	return in
}

func TestSharedCases(t *testing.T) {
	f := loadCases(t)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			rule := c.Rule.object()
			got := Evaluate(&rule, f.inputs(c))
			want := c.Expect
			if got.Ready != want.Ready || got.Reason != want.Reason {
				t.Fatalf("Ready %v %s (%s), want %v %s", got.Ready, got.Reason, got.Message, want.Ready, want.Reason)
			}
			if got.IssuerUID != want.IssuerUID || got.NetworkUID != want.NetworkUID {
				t.Fatalf("recorded uids %q %q, want %q %q", got.IssuerUID, got.NetworkUID, want.IssuerUID, want.NetworkUID)
			}
			if got.IssuerObservedGeneration != want.IssuerObservedGeneration {
				t.Fatalf("recorded issuer generation %d, want %d", got.IssuerObservedGeneration, want.IssuerObservedGeneration)
			}
			if want.Ready && !maps.Equal(got.RequiredClaims, want.RequiredClaims) {
				t.Fatalf("required claims %v, want %v", got.RequiredClaims, want.RequiredClaims)
			}
		})
	}
}

func TestBoundsAndCatalogMatchTheSharedFile(t *testing.T) {
	f := loadCases(t)
	if f.MaxRulesPerNetwork != MaxRulesPerNetwork || f.MaxRequiredClaims != MaxRequiredClaims {
		t.Fatalf("the file's bounds %d and %d, the controller's %d and %d",
			f.MaxRulesPerNetwork, f.MaxRequiredClaims, MaxRulesPerNetwork, MaxRequiredClaims)
	}
	if len(f.Catalog) != len(sharedIssuers) {
		t.Fatalf("the file catalogs %d issuers, the controller %d", len(f.Catalog), len(sharedIssuers))
	}
	for address, paths := range f.Catalog {
		if fmt.Sprint(sharedIssuers[address]) != fmt.Sprint(paths) {
			t.Fatalf("%s: the file's tenant claims %v, the controller's %v", address, paths, sharedIssuers[address])
		}
	}
}

// TestLimitPerNetwork: the shared file leaves the limit to the controller. Each rule joins its own issuer to one
// network; the oldest MaxRulesPerNetwork are accepted, and the next is not.
func TestLimitPerNetwork(t *testing.T) {
	var in Inputs
	in.Networks = []Network{{Namespace: "default", Name: "busy", UID: "uid-net-busy"}}
	start := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	for i := 0; i <= MaxRulesPerNetwork; i++ {
		iss := iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("iss-%02d", i), UID: types.UID(fmt.Sprintf("uid-iss-%02d", i)), Generation: 1}}
		iss.Spec.OIDC = &iamv1alpha1.OIDCIssuer{IssuerURI: fmt.Sprintf("https://idp-%02d.example/", i)}
		iss.Status.ObservedGeneration = 1
		iss.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityIssuerReadyCondition, Status: metav1.ConditionTrue}}
		in.Issuers = append(in.Issuers, iss)
		r := iamv1alpha1.WorkloadIdentityNetworkRule{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("rule-%02d", i), CreationTimestamp: metav1.NewTime(start.Add(time.Duration(i) * time.Minute))}}
		r.Spec.IssuerRef.Name = iss.Name
		r.Spec.NetworkRef = iamv1alpha1.WorkloadIdentityNetworkReference{Namespace: "default", Name: "busy"}
		r.Spec.Subject.Claims = []iamv1alpha1.ClaimCondition{{Path: "/sub", Operator: iamv1alpha1.ClaimOperatorIn, Values: []string{"x"}}}
		in.Rules = append(in.Rules, r)
	}
	for i := range in.Rules {
		got := Evaluate(&in.Rules[i], in)
		wantReady := i < MaxRulesPerNetwork
		if got.Ready != wantReady {
			t.Fatalf("rule %d: Ready %v (%s), want %v", i, got.Ready, got.Reason, wantReady)
		}
		if !wantReady && got.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleLimitExceededReason {
			t.Fatalf("rule %d: reason %s, want LimitExceeded", i, got.Reason)
		}
	}
}

// TestAStaleReadyNeverDisplacesTheRuleInUse: rule a, the older, was in use, then disabled, and b took the pair. a is
// enabled again before the controller wrote its Disabled status (a quick toggle, a conflict, a restart), so a still
// carries Ready True from its first generation, from before b's. Only a Ready at the rule's current generation is in
// use, so b keeps the pair and a waits.
func TestAStaleReadyNeverDisplacesTheRuleInUse(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	iss := iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Name: "sandboxes", UID: "uid-iss", Generation: 1}}
	iss.Spec.OIDC = &iamv1alpha1.OIDCIssuer{IssuerURI: "https://auth.sandboxly.example/realms/sandboxes"}
	iss.Status.ObservedGeneration = 1
	iss.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityIssuerReadyCondition, Status: metav1.ConditionTrue}}
	rule := func(name string, created time.Time, generation, readyGeneration int64, readySince time.Time) iamv1alpha1.WorkloadIdentityNetworkRule {
		r := iamv1alpha1.WorkloadIdentityNetworkRule{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: generation,
			CreationTimestamp: metav1.NewTime(created)}}
		r.Spec.IssuerRef.Name = "sandboxes"
		r.Spec.NetworkRef = iamv1alpha1.WorkloadIdentityNetworkReference{Namespace: "default", Name: "cust-0042"}
		r.Spec.Subject.Claims = []iamv1alpha1.ClaimCondition{{Path: "/sub", Operator: iamv1alpha1.ClaimOperatorIn, Values: []string{name}}}
		r.Status.IssuerUID, r.Status.NetworkUID, r.Status.IssuerObservedGeneration = "uid-iss", "uid-net", 1
		r.Status.ObservedGeneration = readyGeneration
		r.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition,
			Status: metav1.ConditionTrue, ObservedGeneration: readyGeneration, LastTransitionTime: metav1.NewTime(readySince)}}
		return r
	}
	in := Inputs{
		Issuers:  []iamv1alpha1.WorkloadIdentityIssuer{iss},
		Networks: []Network{{Namespace: "default", Name: "cust-0042", UID: "uid-net"}},
		Rules: []iamv1alpha1.WorkloadIdentityNetworkRule{
			rule("a", t0, 3, 1, t0.Add(time.Minute)),
			rule("b", t0.Add(time.Hour), 1, 1, t0.Add(2*time.Hour)),
		},
	}
	if got := Evaluate(&in.Rules[1], in); !got.Ready {
		t.Fatalf("b, in use: %s %q; want it to keep the pair", got.Reason, got.Message)
	}
	got := Evaluate(&in.Rules[0], in)
	if got.Ready || got.Reason != iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason ||
		!strings.Contains(got.Message, `rule "b"`) {
		t.Fatalf("a, with a stale Ready: %v %s %q; want IssuerJoinedByAnotherRule naming b", got.Ready, got.Reason, got.Message)
	}
}

// The datumctl iam plugin's network-rule show reads these phrases from the messages to choose a next step: the rule in
// use's name, the claims that pin a shared issuer's customer, an issuer's lag, a disabled issuer, a duplicate address,
// and an issuer or network being deleted. Reword a message only with the
// plugin.
func TestMessagesTheCLIReads(t *testing.T) {
	f := loadCases(t)
	inUse := regexp.MustCompile(`rule "[^"]+"`)
	seen := map[string]bool{}
	for _, c := range f.Cases {
		rule := c.Rule.object()
		got := Evaluate(&rule, f.inputs(c))
		seen[got.Reason] = true
		switch got.Reason {
		case iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason:
			if !inUse.MatchString(got.Message) {
				t.Errorf("%s: %q names no rule as rule \"NAME\"", c.Name, got.Message)
			}
		case iamv1alpha1.WorkloadIdentityNetworkRuleSharedIssuerNeedsPinReason:
			if !strings.Contains(got.Message, "repository_owner_id, repository_id or enterprise_id") && !strings.HasSuffix(got.Message, "in sub") {
				t.Errorf("%s: %q doesn't name the claims to pin", c.Name, got.Message)
			}
		}
	}
	for _, reason := range []string{iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason,
		iamv1alpha1.WorkloadIdentityNetworkRuleSharedIssuerNeedsPinReason} {
		if !seen[reason] {
			t.Errorf("no shared case gives %s, so its message goes unchecked", reason)
		}
	}
	behind := iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Generation: 2}}
	behind.Status.ObservedGeneration = 1
	if _, why := issuerUsable(&behind, nil, false, 0); !strings.Contains(why, "behind its spec") {
		t.Errorf("lag reads %q", why)
	}
	if _, why := issuerUsable(&behind, nil, true, 2); !strings.Contains(why, "older than") {
		t.Errorf("an older status reads %q", why)
	}
	disabled := iamv1alpha1.WorkloadIdentityIssuer{Spec: iamv1alpha1.WorkloadIdentityIssuerSpec{Disabled: true}}
	if _, why := issuerUsable(&disabled, nil, false, 0); !strings.Contains(why, "is disabled") {
		t.Errorf("a disabled issuer reads %q", why)
	}
	oidc := &iamv1alpha1.OIDCIssuer{IssuerURI: "https://idp.example.com"}
	mine := iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Name: "a"}, Spec: iamv1alpha1.WorkloadIdentityIssuerSpec{OIDC: oidc}}
	other := iamv1alpha1.WorkloadIdentityIssuer{ObjectMeta: metav1.ObjectMeta{Name: "b"}, Spec: iamv1alpha1.WorkloadIdentityIssuerSpec{OIDC: oidc}}
	other.Status.Conditions = []metav1.Condition{{Type: iamv1alpha1.WorkloadIdentityIssuerReadyCondition, Status: metav1.ConditionTrue}}
	if _, why := issuerUsable(&mine, []iamv1alpha1.WorkloadIdentityIssuer{mine, other}, false, 0); !strings.Contains(why, "same address") {
		t.Errorf("a duplicate address reads %q", why)
	}
	gone := metav1.NewTime(time.Now())
	deleting := mine
	deleting.DeletionTimestamp = &gone
	rule := iamv1alpha1.WorkloadIdentityNetworkRule{Spec: iamv1alpha1.WorkloadIdentityNetworkRuleSpec{
		IssuerRef:  iamv1alpha1.WorkloadIdentityObjectReference{Name: "a"},
		NetworkRef: iamv1alpha1.WorkloadIdentityNetworkReference{Namespace: "default", Name: "n"},
	}}
	if got := judge(&rule, Inputs{Issuers: []iamv1alpha1.WorkloadIdentityIssuer{deleting}}); !strings.Contains(got.Message, "being deleted") {
		t.Errorf("an issuer being deleted reads %q", got.Message)
	}
	if got := judge(&rule, Inputs{Issuers: []iamv1alpha1.WorkloadIdentityIssuer{mine},
		Networks: []Network{{Namespace: "default", Name: "n", Deleting: true}}}); !strings.Contains(got.Message, "being deleted") {
		t.Errorf("a network being deleted reads %q", got.Message)
	}
}
