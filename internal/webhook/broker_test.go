package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	iammiloapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	authenticationv1 "k8s.io/api/authentication/v1"

	"go.miloapis.com/auth-provider-zitadel/internal/webhook/brokertoken"
)

// brokerVector is the broker's own token (brokertoken/testdata), so the
// webhook is checked against bytes the broker produced.
func brokerVector(t *testing.T) (*brokertoken.Verifier, string) {
	t.Helper()
	data, err := os.ReadFile("brokertoken/testdata/broker-token-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Keys     json.RawMessage `json:"keys"`
		Token    string          `json:"token"`
		Issuer   string          `json:"issuer"`
		Audience string          `json:"audience"`
		Now      time.Time       `json:"now"`
	}
	if err := json.Unmarshal(data, &vec); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(keys, vec.Keys, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := brokertoken.New(brokertoken.Config{Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: keys,
		MaxLifetime: 10 * time.Minute, Now: func() time.Time { return vec.Now.Add(time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	return v, vec.Token
}

func review(h Handler, token string) Response {
	return h.Handle(context.Background(), Request{TokenReview: authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token}}})
}

func TestABrokerTokenMapsToTheServiceAccountAsToday(t *testing.T) {
	broker, token := brokerVector(t)
	// No introspector: a broker token must never reach introspection.
	h := NewAuthenticationWebhookV1WithBroker(nil, newUserReader(t), broker).Handler
	got := review(h, token).Status
	if !got.Authenticated || got.User.Username != "client-deployer" || got.User.UID != "uid-sa-deployer" {
		t.Fatalf("got %+v", got)
	}
	if len(got.User.Groups) != 0 {
		t.Fatalf("groups: %v", got.User.Groups)
	}
	want := map[string]string{
		registrationApprovalExtraKey: string(iammiloapiscomv1alpha1.PlatformAccessStateApproved), // a machine, as today
		TokenSourceExtraKey:          TokenSourceBroker,
		WorkloadIssuerExtraKey:       "https://ci.example",
		WorkloadSubjectExtraKey:      "repo:acme/infra:environment:production",
		WorkloadRuleExtraKey:         "deploy-from-ci",
	}
	for k, v := range want {
		if e := got.User.Extra[k]; len(e) != 1 || e[0] != v {
			t.Errorf("extra %s = %v, want %q", k, e, v)
		}
	}
	if e := got.User.Extra[BrokerTokenIDExtraKey]; len(e) != 1 || e[0] == "" {
		t.Errorf("no token ID: %v", e)
	}
	if _, ok := got.User.Extra[emailVerifiedExtraKey]; ok {
		t.Error("a machine got an email key")
	}
	for k := range got.User.Extra {
		if strings.HasPrefix(k, "iam.miloapis.com/parent-") {
			t.Errorf("a project-context key: %s", k)
		}
	}
}

func TestARefusedBrokerTokenNeverFallsThrough(t *testing.T) {
	broker, token := brokerVector(t)
	for name, v := range map[string]BrokerVerifier{
		"a failing check":        failing{issuer: broker.Issuer()},
		"a misconfigured broker": RefuseBrokerTokens(broker.Issuer()),
	} {
		t.Run(name, func(t *testing.T) {
			// A nil introspector would panic if the token fell through.
			got := review(NewAuthenticationWebhookV1WithBroker(nil, newUserReader(t), v).Handler, token).Status
			if got.Authenticated {
				t.Fatal("authenticated")
			}
		})
	}
}

func TestOtherTokensTakeTodaysPath(t *testing.T) {
	broker, _ := brokerVector(t)
	spy := &spying{BrokerVerifier: broker}
	h := NewAuthenticationWebhookV1WithBroker(nil, newUserReader(t), spy).Handler
	for _, token := range []string{"an-opaque-token", "eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL290aGVyLmV4YW1wbGUifQ.x"} {
		reached := func() (introspected bool) {
			defer func() { introspected = recover() != nil }() // the nil introspector panics: today's path
			review(h, token)
			return false
		}()
		if !reached || spy.calls != 0 {
			t.Fatalf("%q: introspected %v, broker calls %d", token, reached, spy.calls)
		}
	}
}

type failing struct{ issuer string }

func (f failing) Issuer() string { return f.issuer }
func (failing) Verify(string) (brokertoken.Identity, error) {
	return brokertoken.Identity{}, errors.New("refused")
}

type spying struct {
	BrokerVerifier
	calls int
}

func (s *spying) Verify(raw string) (brokertoken.Identity, error) {
	s.calls++
	return s.BrokerVerifier.Verify(raw)
}

// A broker token naming a person (a uid with a User) is refused: broker
// tokens name ServiceAccounts only.
func TestABrokerTokenNamingAPersonIsRefused(t *testing.T) {
	broker, token := brokerVector(t)
	person := newUser("uid-sa-deployer", iammiloapiscomv1alpha1.PlatformAccessStateApproved)
	got := review(NewAuthenticationWebhookV1WithBroker(nil, newUserReader(t, person), broker).Handler, token).Status
	if got.Authenticated {
		t.Fatalf("authenticated as %q", got.User.Username)
	}
}
