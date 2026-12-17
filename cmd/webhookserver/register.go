package webhookserver

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.miloapis.com/auth-provider-zitadel/internal/config"
	webhook "go.miloapis.com/auth-provider-zitadel/internal/webhook"
	token "go.miloapis.com/auth-provider-zitadel/pkg/token"
	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

// tokenReviewEndpoint is the path the Kubernetes apiserver posts TokenReviews to.
const tokenReviewEndpoint = "/apis/authentication.k8s.io/v1/tokenreviews"

// endpointRegistrar is the part of controller-runtime's webhook server that
// registerEndpoints uses.
type endpointRegistrar interface {
	Register(path string, hook http.Handler)
}

// requestTimeout bounds each request, because the shutdown does not cancel it
// (see detachFromShutdown). Milo's API server stops waiting for a token check
// after 30 s.
const requestTimeout = 10 * time.Second

// shutdownSafeRegistrar registers each handler behind detachFromShutdown.
type shutdownSafeRegistrar struct {
	endpointRegistrar
}

func (r shutdownSafeRegistrar) Register(path string, hook http.Handler) {
	r.endpointRegistrar.Register(path, detachFromShutdown(hook))
}

// detachFromShutdown serves each request on a context that the shutdown does not
// cancel, bounded by requestTimeout. controller-runtime cancels the base context of
// every request when the manager stops. Without this, a token check in flight then
// fails with "context canceled", and the caller gets a 401, not a retry.
func detachFromShutdown(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), requestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// passkeyCodeMinter is the one Zitadel call the recovery endpoint makes.
type passkeyCodeMinter interface {
	CreatePasskeyRegistrationLink(ctx context.Context, userID string) (codeID, code string, err error)
}

// webhookDeps are the collaborators the endpoints are built from.
type webhookDeps struct {
	introspector *token.Introspector
	users        client.Reader

	serviceAccountEmailSuffix string
	machines                  *webhook.MachineConfirmer
	sessions                  *webhook.EndedSessionGuard
	directClient              client.Client
	allowedClients            []string
	newMinter                 func(context.Context, *config.WebhookServerConfig) (passkeyCodeMinter, error)
}

// newRecoveryMinter builds the recovery endpoint's Zitadel client from the service
// account key; the application key in --zitadel-private-key cannot mint its JWT.
func newRecoveryMinter(ctx context.Context, cfg *config.WebhookServerConfig) (passkeyCodeMinter, error) {
	if cfg.ZitadelServiceAccountKey == "" {
		return nil, fmt.Errorf("--zitadel-service-account-key is empty but --account-recovery-template is set: " +
			"the recovery endpoint calls the Zitadel API as a service user, which --zitadel-private-key " +
			"(the application key used for token introspection) cannot do. " +
			"Set --zitadel-service-account-key to a mounted Zitadel service account key JSON, " +
			"or clear --account-recovery-template to turn recovery off deliberately")
	}
	if err := validateServiceAccountKey(cfg.ZitadelServiceAccountKey); err != nil {
		return nil, err
	}
	// NewSDK strips the scheme off Domain.
	return zitadel.NewSDK(ctx, zitadel.SDKConfig{
		Domain:  cfg.ZitadelDomain,
		Issuer:  cfg.ZitadelDomain,
		KeyPath: cfg.ZitadelServiceAccountKey,
	})
}

// newZitadelLookups builds the Zitadel client TokenReview reads from: the
// machine confirmer, which confirms that a ServiceAccount-shaped subject is a
// machine, and the guard that refuses tokens of deleted sessions. Without a
// client nothing is confirmed, those tokens keep the human email verdict, and
// no token is refused for its session.
func newZitadelLookups(ctx context.Context, log logr.Logger, cfg *config.WebhookServerConfig) (*webhook.MachineConfirmer, *webhook.EndedSessionGuard) {
	if cfg.ZitadelServiceAccountKey == "" {
		log.Info("No --zitadel-service-account-key; ServiceAccount tokens keep the human email verdict and tokens are not checked against their session")
		return nil, nil
	}
	if err := validateServiceAccountKey(cfg.ZitadelServiceAccountKey); err != nil {
		log.Error(err, "ServiceAccount tokens keep the human email verdict and tokens are not checked against their session")
		return nil, nil
	}
	sdk, err := zitadel.NewSDK(ctx, zitadel.SDKConfig{
		Domain:  cfg.ZitadelDomain,
		Issuer:  cfg.ZitadelDomain,
		KeyPath: cfg.ZitadelServiceAccountKey,
	})
	if err != nil {
		log.Error(err, "Could not build the Zitadel client; ServiceAccount tokens keep the human email verdict and tokens are not checked against their session")
		return nil, nil
	}
	return webhook.NewMachineConfirmer(sdk), webhook.NewEndedSessionGuard(sdk, sdk)
}

// registerEndpoints wires up every route. It must not fail: a recovery endpoint that
// cannot be built is logged and left unregistered so TokenReview keeps serving.
func registerEndpoints(
	ctx context.Context,
	reg endpointRegistrar,
	log logr.Logger,
	cfg *config.WebhookServerConfig,
	deps webhookDeps,
) {
	reg = shutdownSafeRegistrar{reg}

	webhookv1 := webhook.NewAuthenticationWebhookV1(deps.introspector, deps.users, deps.serviceAccountEmailSuffix, deps.machines, deps.sessions)
	reg.Register(webhookv1.Endpoint, webhookv1)

	if cfg.EmailVerificationTemplate != "" {
		verify := webhook.NewEmailVerificationHandler(deps.directClient, webhook.EmailVerificationConfig{
			TemplateName:          cfg.EmailVerificationTemplate,
			NotificationNamespace: cfg.NotificationNamespace,
			AllowedOrigins:        cfg.EmailVerificationAllowedOrigins,
			AllowedClientNames:    deps.allowedClients,
			ExpiryMinutes:         cfg.EmailVerificationExpiryMinutes,
			UserLookupAttempts:    cfg.EmailVerificationUserLookupAttempts,
			UserLookupBaseWait:    cfg.EmailVerificationUserLookupBaseWait,
		})
		reg.Register(verify.Endpoint, verify)
		log.Info("Registered email verification endpoint",
			"endpoint", verify.Endpoint,
			"allowedOrigins", cfg.EmailVerificationAllowedOrigins,
			"allowedClientNames", deps.allowedClients)
	} else {
		log.Info("Email verification endpoint disabled; no template configured")
	}

	if cfg.AccountRecoveryTemplate == "" {
		log.Info("Account recovery endpoint disabled; no template configured")
		return
	}

	minter, err := deps.newMinter(ctx, cfg)
	if err != nil {
		log.Error(err, "Account recovery endpoint disabled; its Zitadel client could not be built. "+
			"TokenReview and email verification are unaffected and the server is still serving; "+
			"fix the flag named in the error and restart to enable recovery")
		return
	}

	recovery := webhook.NewAccountRecoveryHandler(deps.directClient, minter, webhook.AccountRecoveryConfig{
		TemplateName:          cfg.AccountRecoveryTemplate,
		NotificationNamespace: cfg.NotificationNamespace,
		AllowedOrigins:        cfg.AccountRecoveryAllowedOrigins,
		AllowedClientNames:    deps.allowedClients,
		ExpiryMinutes:         cfg.AccountRecoveryExpiryMinutes,
		Cooldown:              cfg.AccountRecoveryCooldown,
		MaxPerHour:            cfg.AccountRecoveryMaxPerHour,
		// Shared with verification: both race the same provisioning path.
		UserLookupAttempts: cfg.EmailVerificationUserLookupAttempts,
		UserLookupBaseWait: cfg.EmailVerificationUserLookupBaseWait,
	})
	reg.Register(recovery.Endpoint, recovery)
	log.Info("Registered account recovery endpoint",
		"endpoint", recovery.Endpoint,
		"allowedOrigins", cfg.AccountRecoveryAllowedOrigins,
		"allowedClientNames", deps.allowedClients)
}
