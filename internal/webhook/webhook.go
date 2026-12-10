package webhook

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.miloapis.com/auth-provider-zitadel/internal/webhook/brokertoken"
	"go.miloapis.com/auth-provider-zitadel/pkg/token"
)

type Webhook struct {
	Handler  Handler
	Endpoint string
}

// NewAuthenticationWebhookV1 returns the TokenReview webhook.
func NewAuthenticationWebhookV1(introspector *token.Introspector, users client.Reader) *Webhook {
	return NewAuthenticationWebhookV1WithBroker(introspector, users, nil)
}

// NewAuthenticationWebhookV1WithBroker returns the TokenReview webhook, which
// also verifies a workload token broker's tokens locally when broker is set.
// A token whose unverified "iss" is the broker's takes that path alone: if it
// fails any check it is refused, and never introspected.
func NewAuthenticationWebhookV1WithBroker(introspector *token.Introspector, users client.Reader, broker BrokerVerifier) *Webhook {
	return &Webhook{
		Handler: HandlerFunc(func(ctx context.Context, request Request) Response {
			log := logf.Log.WithName("authentication-webhook").WithValues()

			token := request.Spec.Token
			if token == "" {
				// If the token is empty we cannot authenticate the request.
				log.Info("Authentication failed: empty token provided")
				return Denied("empty token provided")
			}

			if broker != nil {
				if iss, ok := brokertoken.UnverifiedIssuer(token); ok && iss == broker.Issuer() {
					return authenticateBrokerToken(ctx, broker, users, token)
				}
			}

			claims, err := introspector.Introspect(ctx, token)
			if err != nil {
				log.Error(err, "Token introspection failed")
				return Denied(fmt.Sprintf("token introspection failed: %v", err))
			}

			// Evaluate the "active" claim.
			if !claims.Active {
				// Token is valid syntactically but *inactive* (revoked or expired).
				log.Info("Authentication failed: JWT token is not active (revoked or expired)")
				return Denied("jwt token is not active")
			}

			// At this point the token is active – determine the username.
			username, err := claims.EffectiveUsername()
			if err != nil {
				log.Info("Authentication failed: " + err.Error())
				return Denied("token introspection failed: " + err.Error())
			}
			sub := claims.Sub

			// Fail closed: if the User cannot be read, the identity is not authenticated
			user, err := lookupUser(ctx, users, sub)
			if err != nil {
				log.Error(err, "Failed to read the user's platform access state", "sub", sub)
				return Denied("failed to read the user's platform access state")
			}

			// Email presence is the human/machine discriminator, matching
			// EffectiveUsername. nil leaves the key off for machine identities;
			// see Allowed for why absence and false are not interchangeable.
			var emailVerified *bool
			if claims.Email != "" {
				verified := claims.EmailVerified
				emailVerified = &verified
			}

			platformAccess := platformAccessOf(user)

			return Allowed(username, sub, platformAccess, emailVerified)
		}),
		Endpoint: "/apis/authentication.k8s.io/v1/tokenreviews",
	}
}
