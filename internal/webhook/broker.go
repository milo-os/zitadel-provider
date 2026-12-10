package webhook

import (
	"context"
	"errors"

	authenticationv1 "k8s.io/api/authentication/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.miloapis.com/auth-provider-zitadel/internal/webhook/brokertoken"
)

// Keys stamped into TokenReview's status.user.extra for an identity that came
// from the workload token broker. TokenSourceExtraKey's constant value is the
// marker an authorization-side check keys on; it never comes from a claim.
const (
	TokenSourceExtraKey     = "iam.miloapis.com/token-source"
	TokenSourceBroker       = "workload-federation"
	BrokerTokenIDExtraKey   = "iam.miloapis.com/broker-token-id"
	WorkloadIssuerExtraKey  = "iam.miloapis.com/workload-issuer"
	WorkloadSubjectExtraKey = "iam.miloapis.com/workload-subject"
	WorkloadRuleExtraKey    = "iam.miloapis.com/workload-rule"
)

// BrokerVerifier verifies a workload token broker's tokens.
type BrokerVerifier interface {
	Issuer() string
	Verify(raw string) (brokertoken.Identity, error)
}

// RefuseBrokerTokens returns a BrokerVerifier that refuses every token with
// issuer, for a misconfigured verifier: its tokens must still never be
// introspected.
func RefuseBrokerTokens(issuer string) BrokerVerifier { return refuseAll(issuer) }

type refuseAll string

func (r refuseAll) Issuer() string { return string(r) }
func (refuseAll) Verify(string) (brokertoken.Identity, error) {
	return brokertoken.Identity{}, errors.New("the broker token verifier is misconfigured")
}

// authenticateBrokerToken maps a verified broker token to the ServiceAccount's
// identity exactly as introspection maps that account's own token: the same
// username and uid, the same platform-access lookup, no email key (a
// machine), and no groups. Then it adds the marker and the audit extras.
func authenticateBrokerToken(ctx context.Context, broker BrokerVerifier, users client.Reader, raw string) Response {
	log := logf.Log.WithName("authentication-webhook").WithValues("path", "broker")
	id, err := broker.Verify(raw)
	if err != nil {
		log.Info("Authentication failed: broker token refused", "reason", err.Error())
		return Denied("broker token refused: " + err.Error())
	}
	user, err := lookupUser(ctx, users, id.UID)
	if err != nil {
		log.Error(err, "Failed to read the user's platform access state", "sub", id.UID)
		return Denied("failed to read the user's platform access state")
	}
	if user != nil {
		// Broker tokens name ServiceAccounts only, which have no User: a token
		// naming a person is refused here, before any authorization.
		log.Info("Authentication failed: a broker token names a person", "sub", id.UID)
		return Denied("broker tokens name ServiceAccounts only")
	}
	resp := Allowed(id.Username, id.UID, platformAccessOf(nil), nil)
	extra := resp.Status.User.Extra
	extra[TokenSourceExtraKey] = authenticationv1.ExtraValue{TokenSourceBroker}
	extra[BrokerTokenIDExtraKey] = authenticationv1.ExtraValue{id.TokenID}
	extra[WorkloadIssuerExtraKey] = authenticationv1.ExtraValue{id.WorkloadIssuer}
	extra[WorkloadSubjectExtraKey] = authenticationv1.ExtraValue{id.WorkloadSubject}
	if id.Rule != "" {
		extra[WorkloadRuleExtraKey] = authenticationv1.ExtraValue{id.Rule}
	}
	log.Info("Authenticated a broker token", "uid", id.UID, "jti", id.TokenID, "workloadIssuer", id.WorkloadIssuer)
	return resp
}
