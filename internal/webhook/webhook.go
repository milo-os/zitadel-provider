package webhook

import (
	"context"
	"fmt"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.miloapis.com/auth-provider-zitadel/pkg/token"
)

type Webhook struct {
	Handler  Handler
	Endpoint string
}

// NewAuthenticationWebhookV1 returns the TokenReview webhook.
// serviceAccountEmailSuffix is the domain suffix the ServiceAccount controller
// gives machine users' email addresses (--email-address-suffix there).
// machines confirms such a subject with Zitadel; nil confirms none.
// sessions refuses tokens whose sign-in session was deleted; nil refuses none.
func NewAuthenticationWebhookV1(introspector *token.Introspector, users client.Reader, serviceAccountEmailSuffix string, machines *MachineConfirmer, sessions *EndedSessionGuard) *Webhook {
	return &Webhook{
		Handler: HandlerFunc(func(ctx context.Context, request Request) Response {
			log := logf.Log.WithName("authentication-webhook").WithValues()

			rawToken := request.Spec.Token
			if rawToken == "" {
				// If the token is empty we cannot authenticate the request.
				log.Info("Authentication failed: empty token provided")
				return Denied("empty token provided")
			}

			// Describe the presented token up front so every denial below can
			// say which token was refused. Introspection answers only
			// active/inactive (RFC 7662 §2.2), so without this a rejection is
			// indistinguishable from any other rejection in the logs.
			diag := token.Inspect(rawToken)

			claims, err := introspector.Introspect(ctx, rawToken)
			if err != nil {
				log.Error(err, "Token introspection failed", diag.LogValues()...)
				return Denied(fmt.Sprintf("token introspection failed: %v", err))
			}

			// Evaluate the "active" claim.
			if !claims.Active {
				// Token is valid syntactically but *inactive* (revoked or expired).
				// token_expired_by separates a clock-edge refresh race from a
				// long-dead session; its absence points at revocation or a
				// wrong-audience token instead.
				log.Info("Authentication failed: JWT token is not active (revoked or expired)", diag.LogValues()...)
				return Denied("jwt token is not active")
			}

			// Zitadel keeps refreshing tokens of a deleted session, and introspection
			// accepts the new ones, so refuse them here.
			if sessions.Ended(ctx, claims.JTI) {
				log.Info("Authentication failed: the token's session has ended", "sub", claims.Sub)
				return Denied("the token's session has ended")
			}

			// At this point the token is active – determine the username.
			username, err := claims.EffectiveUsername()
			if err != nil {
				log.Info("Authentication failed: "+err.Error(), diag.LogValues()...)
				return Denied("token introspection failed: " + err.Error())
			}
			sub := claims.Sub

			// Fail closed: if the User cannot be read, the identity is not authenticated
			user, err := lookupUser(ctx, users, sub)
			if err != nil {
				log.Error(err, "Failed to read the user's platform access state", "sub", sub)
				return Denied("failed to read the user's platform access state")
			}

			// nil leaves the key off for machine identities; see Allowed for why
			// absence and false are not interchangeable. ServiceAccounts carry a
			// generated email, so an email alone does not make a human. A token
			// with one is a machine only when Zitadel confirms the account type;
			// the address and the missing Milo User just decide whether to ask.
			isMachine := claims.Email == "" ||
				(user == nil && isServiceAccountEmail(claims.Email, serviceAccountEmailSuffix) && machines.IsMachine(ctx, sub))
			var emailVerified *bool
			if !isMachine {
				verified := claims.EmailVerified
				emailVerified = &verified
			}

			platformAccess := platformAccessOf(user)

			return Allowed(username, sub, platformAccess, emailVerified)
		}),
		Endpoint: "/apis/authentication.k8s.io/v1/tokenreviews",
	}
}

// isServiceAccountEmail reports whether email is in a ServiceAccount's
// generated form, {name}@{project}.{suffix}.
func isServiceAccountEmail(email, suffix string) bool {
	if suffix == "" {
		return false
	}
	_, domain, ok := strings.Cut(strings.ToLower(email), "@")
	return ok && strings.HasSuffix(domain, "."+strings.ToLower(suffix))
}
