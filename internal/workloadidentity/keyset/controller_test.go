package keyset

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

func inlineIssuer(keys string) *iamv1alpha1.WorkloadIdentityIssuer {
	return &iamv1alpha1.WorkloadIdentityIssuer{
		ObjectMeta: metav1.ObjectMeta{Name: "idp", Generation: 3},
		Spec: iamv1alpha1.WorkloadIdentityIssuerSpec{OIDC: &iamv1alpha1.OIDCIssuer{
			IssuerURI: "https://idp.example.com",
			JWKS:      iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceInline, Inline: keys},
		}},
	}
}

func condition(t *testing.T, issuer *iamv1alpha1.WorkloadIdentityIssuer, conditionType string) metav1.Condition {
	t.Helper()
	c := meta.FindStatusCondition(issuer.Status.Conditions, conditionType)
	if c == nil {
		t.Fatalf("no %s condition", conditionType)
	}
	return *c
}

var (
	edKey = fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","kid":"k1","x":%q}`, edX)
	ecKey = fmt.Sprintf(`{"kty":"EC","crv":"P-256","kid":"k2","x":%q,"y":%q}`, ecX, ecY)
)

func TestEvaluateAVerifiedInlineIssuer(t *testing.T) {
	issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
	now := metav1.NewTime(time.Unix(1_800_000_000, 0))
	Evaluate(issuer, now)
	s := issuer.Status
	if s.Issuer != "https://idp.example.com" || s.KeySet != `{"keys":[`+edKey+`]}` || s.KeySetGeneration != 1 ||
		s.ObservedGeneration != 3 || s.MaxTokenLifetime.Duration != time.Hour || !s.LastFetchTime.Equal(&now) {
		t.Fatalf("status = %+v", s)
	}
	if c := condition(t, issuer, "Ready"); c.Status != metav1.ConditionTrue || c.Reason != "KeySetVerified" {
		t.Fatalf("Ready = %+v", c)
	}
	if c := condition(t, issuer, "Disabled"); c.Status != metav1.ConditionFalse {
		t.Fatalf("Disabled = %+v", c)
	}

	later := metav1.NewTime(now.Add(time.Minute))
	Evaluate(issuer, later)
	if issuer.Status.KeySetGeneration != 1 || !issuer.Status.LastFetchTime.Equal(&now) {
		t.Fatalf("an unchanged key set moved the generation or fetch time: %+v", issuer.Status)
	}
	issuer.Spec.OIDC.JWKS.Inline = `{"keys":[` + edKey + `,` + ecKey + `]}`
	Evaluate(issuer, later)
	if issuer.Status.KeySetGeneration != 2 || !issuer.Status.LastFetchTime.Equal(&later) {
		t.Fatalf("a rotated key set did not move the generation: %+v", issuer.Status)
	}
}

func TestEvaluateRefusals(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*iamv1alpha1.WorkloadIdentityIssuer)
		ready  metav1.ConditionStatus
		reason string
	}{
		{"a disabled issuer is not ready", func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.Spec.Disabled = true }, metav1.ConditionFalse, "Disabled"},
		{"an unusable key is left out", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS.Inline = `{"keys":[` + edKey + `,{"kty":"OKP","crv":"Ed448","kid":"k3","x":"AA"}]}`
		}, metav1.ConditionTrue, "KeysDropped"},
		{"no usable key", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS.Inline = `{"keys":[{"kty":"OKP","crv":"Ed448","kid":"k3","x":"AA"}]}`
		}, metav1.ConditionFalse, "NoUsableKeys"},
		{"a key with private key material is left out", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS.Inline = `{"keys":[` + edKey + `,{"kty":"EC","crv":"P-256","kid":"k3","x":"AA","y":"AA","d":"AA"}]}`
		}, metav1.ConditionTrue, "KeysDropped"},
		{"a document that is not a key set", func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.Spec.OIDC.JWKS.Inline = `[]` }, metav1.ConditionFalse, "NoUsableKeys"},
		{"a key set to fetch, with fetching off", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}
		}, metav1.ConditionFalse, "KeySourceNotSupported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
			tc.edit(issuer)
			Evaluate(issuer, metav1.Now())
			if c := condition(t, issuer, "Ready"); c.Status != tc.ready || c.Reason != tc.reason {
				t.Fatalf("Ready = %s %s (%s); want %s %s", c.Status, c.Reason, c.Message, tc.ready, tc.reason)
			}
		})
	}
}

func TestEvaluateBoundsReadysMessage(t *testing.T) {
	many := strings.TrimSuffix(strings.Repeat(`{},`, 1500), ",")
	longKid := fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","kid":%q,"use":"enc","x":%q}`, strings.Repeat("k", 20000), edX)
	cases := []struct{ name, keys, reason string }{
		{"1,500 keys, none usable", many, "NoUsableKeys"},
		{"a usable key, then 1,500 that aren't", edKey + "," + many, "KeysDropped"},
		{"a kid of 20,000 characters", edKey + "," + longKid, "KeysDropped"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer := inlineIssuer(`{"keys":[` + tc.keys + `]}`)
			Evaluate(issuer, metav1.Now())
			if c := condition(t, issuer, "Ready"); c.Reason != tc.reason || len(c.Message) > 2048 {
				t.Fatalf("Ready = %s with a message of %d bytes; want %s, and at most 2048 bytes", c.Reason, len(c.Message), tc.reason)
			}
		})
	}
	issuer := inlineIssuer(`{"keys":[` + many + `]}`)
	Evaluate(issuer, metav1.Now())
	if m := condition(t, issuer, "Ready").Message; !strings.HasPrefix(m, `no usable key: key 0 (kid ""): no kid; key 1`) ||
		!strings.HasSuffix(m, " more") {
		t.Fatalf("Ready's message %q should list the first keys left out, then count the rest", m)
	}
}

func TestEvaluateClearsTheKeySetWithoutAVerifiedOne(t *testing.T) {
	now := metav1.NewTime(time.Unix(1_800_000_000, 0))
	later := metav1.NewTime(now.Add(time.Minute))
	good := `{"keys":[` + edKey + `]}`
	// fetched says the key set is now fetched: lastFetchTime then records the last successful fetch, so clearing
	// the inline keys leaves it as it was.
	cases := []struct {
		name    string
		edit    func(*iamv1alpha1.WorkloadIdentityIssuer)
		fetched bool
	}{
		{"a document that stops parsing", func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.Spec.OIDC.JWKS.Inline = "not json" }, false},
		{"a key source to fetch", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}
		}, true},
		{"no OIDC settings", func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.Spec.OIDC = nil }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer := inlineIssuer(good)
			Evaluate(issuer, now)
			tc.edit(issuer)
			Evaluate(issuer, later)
			fetchedAt := later
			if tc.fetched {
				fetchedAt = now
			}
			if s := issuer.Status; s.KeySet != "" || s.KeySetGeneration != 2 || !s.LastFetchTime.Equal(&fetchedAt) {
				t.Fatalf("status kept keys that are no longer verified: %+v", s)
			}
			if c := condition(t, issuer, "Ready"); c.Status != metav1.ConditionFalse {
				t.Fatalf("Ready = %+v; want False", c)
			}
		})
	}

	issuer := inlineIssuer(good)
	Evaluate(issuer, now)
	issuer.Spec.OIDC.JWKS.Inline = "not json"
	Evaluate(issuer, later)
	issuer.Spec.OIDC.JWKS.Inline = good
	Evaluate(issuer, later)
	if s := issuer.Status; s.KeySet != good || s.KeySetGeneration != 3 {
		t.Fatalf("a key set fixed again was not published again: %+v", s)
	}
	if c := condition(t, issuer, "Ready"); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready = %+v; want True", c)
	}
	// A disabled issuer keeps its verified keys, with Ready false.
	issuer.Spec.Disabled = true
	Evaluate(issuer, later)
	if s := issuer.Status; s.KeySet != good || s.KeySetGeneration != 3 {
		t.Fatalf("disabling the issuer changed its key set: %+v", s)
	}
}

func TestEvaluateNamesAKeyWithPrivateKeyMaterial(t *testing.T) {
	// The private member is a placeholder, not key material.
	issuer := inlineIssuer(`{"keys":[` + edKey + `,{"kty":"OKP","crv":"Ed25519","kid":"k3","x":"AA","d":"c2VjcmV0"}]}`)
	Evaluate(issuer, metav1.Now())
	c := condition(t, issuer, "Ready")
	if !strings.Contains(c.Message, "key 1: ") || !strings.Contains(c.Message, "rotate the key") ||
		strings.Contains(c.Message, "k3") || strings.Contains(c.Message, "c2VjcmV0") {
		t.Fatalf("Ready's message %q should say to rotate key 1, by its position and with nothing of its own", c.Message)
	}
	if strings.Contains(issuer.Status.KeySet, "k3") {
		t.Fatalf("status.keySet %s publishes the key with private key material", issuer.Status.KeySet)
	}
}

func TestEvaluatePublishesRequiredClaims(t *testing.T) {
	issuer := inlineIssuer(`{"keys":[` + edKey + `]}`)
	Evaluate(issuer, metav1.Now())
	if issuer.Status.RequiredClaims != nil {
		t.Fatalf("status.requiredClaims = %v; want none when the spec has none", issuer.Status.RequiredClaims)
	}
	issuer.Spec.RequiredClaims = map[string]iamv1alpha1.ClaimValue{"env": "prod"}
	Evaluate(issuer, metav1.Now())
	if got := issuer.Status.RequiredClaims; len(got) != 1 || got["env"] != "prod" {
		t.Fatalf("status.requiredClaims = %v; want env=prod", got)
	}
	issuer.Spec.RequiredClaims["env"] = "dev"
	if issuer.Status.RequiredClaims["env"] != "prod" {
		t.Fatal("status.requiredClaims shares its map with the spec")
	}
}
