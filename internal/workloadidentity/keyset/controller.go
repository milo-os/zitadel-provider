package keyset

import (
	"context"
	"crypto/tls"
	stderrors "errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mccontroller "sigs.k8s.io/multicluster-runtime/pkg/controller"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"

	"go.miloapis.com/auth-provider-zitadel/internal/workloadidentity/fetch"
)

// defaultOIDCMaxTokenLifetime bounds an OIDC issuer's tokens when spec.maxTokenLifetime is unset.
const defaultOIDCMaxTokenLifetime = time.Hour

// recheckInterval re-evaluates every issuer, so a Domain verified or deleted later is noticed.
const recheckInterval = 5 * time.Minute

// domainList is the networking.datumapis.com Domain kind, read without importing its module.
var domainList = schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "DomainList"}

// DefaultGrace is how long a fetched key set is kept, with Ready true, while its fetches fail.
const DefaultGrace = 24 * time.Hour

// UserAgent names the controller in its fetches.
const UserAgent = "datum-workload-identity-issuer-controller (zitadel-provider)"

// maxConcurrentReconciles is twice the fetch slots, so reconciles that fetch nothing (a disable, a Domain change,
// an inline issuer) still run while every slot is taken.
const maxConcurrentReconciles = 2 * DefaultFetchSlots

// emptyKeySet is the key set UsableKeys returns when no key is usable.
const emptyKeySet = `{"keys":[]}`

// Controller verifies each WorkloadIdentityIssuer's signing keys and publishes the usable ones, with the
// issuer's exact iss value and its conditions, in status. While Fetch is set, it fetches keys from an issuer's
// discovery document or explicit URL. It runs in every project control plane.
type Controller struct {
	mgr mcmanager.Manager
	// Fetch turns key fetching on: every enabled issuer whose keys come from a URL is fetched. Off, such an issuer
	// keeps keys fetched before only for Grace, and one never fetched gets none.
	Fetch bool
	// Keys fetches key sets for every project. Nil means a cache over a fetch.Fetcher that dials public
	// addresses only.
	Keys *Cache
	// Grace is how long a fetched key set is kept while its fetches fail. Zero means DefaultGrace.
	Grace time.Duration
	// Now returns the time. Nil means time.Now.
	Now func() time.Time
}

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// +kubebuilder:rbac:groups=iam.miloapis.com,resources=workloadidentityissuers,verbs=get;list;watch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=workloadidentityissuers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=networking.datumapis.com,resources=domains,verbs=get;list;watch

// Reconcile publishes one issuer's verified key set and conditions.
func (c *Controller) Reconcile(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx).WithName("workloadidentityissuer-keyset")
	cluster, err := c.mgr.GetCluster(ctx, req.ClusterName)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to get cluster %s from manager: %w", req.ClusterName, err)
	}
	cl := cluster.GetClient()

	issuer := &iamv1alpha1.WorkloadIdentityIssuer{}
	if err := cl.Get(ctx, req.NamespacedName, issuer); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	before := issuer.Status.DeepCopy()
	// A failure to list Domains leaves DomainVerified as it was, never flipping it, while the rest of status is still
	// written: disabling an issuer or changing its keys must not wait on Domains. The error is returned once status
	// is written, so the request is retried.
	verifiedHosts, listErr := verifiedDomainHosts(ctx, cl)
	if listErr == nil {
		SetDomainVerified(issuer, verifiedHosts)
	}
	requeue := recheckInterval
	var outcome *Outcome
	if FetchPermitted(issuer, c.Fetch) {
		src, _ := fetchSource(issuer)
		src.HeldJWKSURI = heldJWKSURI(issuer)
		o := c.Keys.Obtain(ctx, string(req.ClusterName), src)
		outcome = &o
		requeue = min(requeue, o.Next)
	}
	evaluate(issuer, metav1.NewTime(c.now()), outcome, c.Grace, c.Fetch)
	if !equality.Semantic.DeepEqual(before, &issuer.Status) {
		if err := cl.Status().Update(ctx, issuer); err != nil {
			if errors.IsNotFound(err) {
				// Deleted since it was read: nothing is left to describe, and its deletion is reconciled on its own.
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, fmt.Errorf("failed to update the issuer's status: %w", err)
		}
		ready, reason := false, ""
		if c := meta.FindStatusCondition(issuer.Status.Conditions, iamv1alpha1.WorkloadIdentityIssuerReadyCondition); c != nil {
			ready, reason = c.Status == metav1.ConditionTrue, c.Reason
		}
		log.Info("issuer status updated", "cluster", req.ClusterName, "issuer", issuer.Name,
			"ready", ready, "reason", reason, "keySetGeneration", issuer.Status.KeySetGeneration)
	}
	if listErr != nil {
		return ctrl.Result{}, fmt.Errorf("failed to list Domains: %w", listErr)
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// FetchPermitted is the one place that decides whether the controller fetches an issuer's keys: while fetching is
// on, every enabled issuer not being deleted whose keys come from its discovery document or an explicit URL, whether
// or not its host is a verified Domain. DomainVerified is information for consumers, not a gate. The fetch's address checks keep every
// request off private addresses, and the per-host limit bounds how hard the controller presses any one server.
func FetchPermitted(issuer *iamv1alpha1.WorkloadIdentityIssuer, fetching bool) bool {
	_, fromURL := fetchSource(issuer)
	return fetching && fromURL && !issuer.Spec.Disabled && issuer.DeletionTimestamp == nil
}

// notFetchingMessage is Ready's message for keys from a URL while fetching is off.
const notFetchingMessage = "key fetching is turned off on this controller; use an inline key set"

// fetchSource says where an issuer's keys are fetched from, and false for an inline key set or no spec.oidc.
func fetchSource(issuer *iamv1alpha1.WorkloadIdentityIssuer) (Source, bool) {
	oidc := issuer.Spec.OIDC
	if oidc == nil || oidc.JWKS.Source == iamv1alpha1.JWKSSourceInline {
		return Source{}, false
	}
	src := Source{IssuerURI: oidc.IssuerURI}
	if oidc.JWKS.Source == iamv1alpha1.JWKSSourceExplicitURL {
		src.ExplicitURL = oidc.JWKS.ExplicitURL
	}
	return src, true
}

// fromSameSource says the issuer's status describes a key set fetched from the source its spec names now: discovery,
// or the same explicit URL.
func fromSameSource(issuer *iamv1alpha1.WorkloadIdentityIssuer) bool {
	status, oidc := &issuer.Status, issuer.Spec.OIDC
	return oidc != nil && status.JWKSURI != "" && status.KeySetSource == oidc.JWKS.Source &&
		(oidc.JWKS.Source != iamv1alpha1.JWKSSourceExplicitURL || status.JWKSURI == oidc.JWKS.ExplicitURL)
}

// heldJWKSURI is the key set URL the issuer's status has usable keys from, when they came from the source its spec
// names now, or "". It's read from status, not from the cache, so an entry the cache drops doesn't lose it.
func heldJWKSURI(issuer *iamv1alpha1.WorkloadIdentityIssuer) string {
	if !fromSameSource(issuer) || issuer.Status.KeySet == "" || issuer.Status.KeySet == emptyKeySet {
		return ""
	}
	return issuer.Status.JWKSURI
}

// verifiedDomainHosts returns the domain names of the project's Domains whose ownership is verified.
func verifiedDomainHosts(ctx context.Context, cl client.Client) (map[string]bool, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(domainList)
	if err := cl.List(ctx, list); err != nil {
		if meta.IsNoMatchError(err) || errors.IsNotFound(err) {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	hosts := map[string]bool{}
	for _, item := range list.Items {
		name, _, _ := unstructured.NestedString(item.Object, "spec", "domainName")
		conditions, _, _ := unstructured.NestedSlice(item.Object, "status", "conditions")
		for _, raw := range conditions {
			condition, _ := raw.(map[string]any)
			if condition["type"] == "Verified" && condition["status"] == string(metav1.ConditionTrue) && name != "" {
				hosts[strings.ToLower(name)] = true
			}
		}
	}
	return hosts, nil
}

// SetDomainVerified sets the issuer's DomainVerified condition: true when the project's verified domain
// hosts include the issuer's host exactly.
func SetDomainVerified(issuer *iamv1alpha1.WorkloadIdentityIssuer, verifiedHosts map[string]bool) {
	host := ""
	if issuer.Spec.OIDC != nil {
		if parsed, err := url.Parse(issuer.Spec.OIDC.IssuerURI); err == nil {
			host = strings.ToLower(parsed.Hostname())
		}
	}
	if host != "" && verifiedHosts[host] {
		setCondition(issuer, iamv1alpha1.WorkloadIdentityIssuerDomainVerifiedCondition, true, iamv1alpha1.WorkloadIdentityIssuerDomainVerifiedReason,
			fmt.Sprintf("Domain %s is verified in this project", host))
		return
	}
	setCondition(issuer, iamv1alpha1.WorkloadIdentityIssuerDomainVerifiedCondition, false, iamv1alpha1.WorkloadIdentityIssuerNoVerifiedDomainReason,
		fmt.Sprintf("no verified Domain in this project is %s", host))
}

// Evaluate sets the issuer's status from its spec and the time, with fetching off. It changes the key set's
// generation and fetch time only when the published key set changes. Status carries spec.requiredClaims too, so a
// consumer reads the whole issuer from status.
func Evaluate(issuer *iamv1alpha1.WorkloadIdentityIssuer, now metav1.Time) {
	evaluate(issuer, now, nil, DefaultGrace, false)
}

// EvaluateFetched is Evaluate with fetching on, and what the cache knows of a fetched key set: outcome is nil when
// nothing is known yet, and grace is how long a fetched key set is kept while its fetches fail.
func EvaluateFetched(issuer *iamv1alpha1.WorkloadIdentityIssuer, now metav1.Time, outcome *Outcome, grace time.Duration) {
	evaluate(issuer, now, outcome, grace, true)
}

func evaluate(issuer *iamv1alpha1.WorkloadIdentityIssuer, now metav1.Time, outcome *Outcome, grace time.Duration,
	fetching bool) {
	if grace <= 0 {
		grace = DefaultGrace
	}
	status := &issuer.Status
	previous := status.DeepCopy()
	specChanged := previous.ObservedGeneration != issuer.Generation
	status.ObservedGeneration = issuer.Generation
	status.RequiredClaims = nil
	if len(issuer.Spec.RequiredClaims) > 0 {
		status.RequiredClaims = maps.Clone(issuer.Spec.RequiredClaims)
	}
	if issuer.Spec.Disabled {
		setCondition(issuer, iamv1alpha1.WorkloadIdentityIssuerDisabledCondition, true, iamv1alpha1.WorkloadIdentityIssuerDisabledReason, "spec.disabled is set")
	} else {
		setCondition(issuer, iamv1alpha1.WorkloadIdentityIssuerDisabledCondition, false, iamv1alpha1.WorkloadIdentityIssuerEnabledReason, "the issuer is enabled")
	}

	// publish sets an inline key set in status, moving its generation and fetch time only when it changes. Without
	// a verified key set it is cleared, so status never holds keys the spec no longer verifies. A disabled issuer
	// keeps its keys, with Ready false.
	publish := func(keySet string) {
		if keySet != status.KeySet {
			setKeySet(status, keySet)
			status.LastFetchTime = &now
		}
	}

	ready, reason, message, setReady := false, "", "", true
	switch {
	case issuer.Spec.OIDC != nil:
		oidc := issuer.Spec.OIDC
		status.Issuer = oidc.IssuerURI
		lifetime := defaultOIDCMaxTokenLifetime
		if issuer.Spec.MaxTokenLifetime != nil {
			lifetime = issuer.Spec.MaxTokenLifetime.Duration
		}
		status.MaxTokenLifetime = &metav1.Duration{Duration: lifetime}

		if oidc.JWKS.Source != iamv1alpha1.JWKSSourceInline {
			ready, reason, message, setReady = evaluateFetched(issuer, now.Time, outcome, grace, specChanged, fetching)
			break
		}
		status.JWKSURI, status.KeySetSource, status.LastAttemptTime = "", "", nil
		published, dropped, err := UsableKeys(oidc.JWKS.Inline)
		if err != nil {
			publish("")
			ready, reason, message = false, iamv1alpha1.WorkloadIdentityIssuerNoUsableKeysReason, err.Error()
			break
		}
		publish(published)
		ready, reason, message = judge(published, dropped)
	default:
		publish("")
		ready, reason, message = false, iamv1alpha1.WorkloadIdentityIssuerNoUsableKeysReason, "spec.oidc is not set"
	}
	if issuer.Spec.Disabled {
		ready, reason, message, setReady = false, iamv1alpha1.WorkloadIdentityIssuerDisabledReason, "spec.disabled is set", true
	}
	if setReady {
		setCondition(issuer, iamv1alpha1.WorkloadIdentityIssuerReadyCondition, ready, reason, message)
	} else if specChanged {
		// Nothing was known yet for a changed spec, so status is left wholly as it was: it describes the old spec, its
		// observedGeneration says so, and the next pass still sees the change. Otherwise a failing fetch then would
		// keep the old source's keys, beside the new spec's claims. The old key set still expires on such a pass, so a
		// change that waits can't keep a fetched key set past its grace.
		issuer.Status = *previous
		if since, ok := expired(&issuer.Status, now.Time, grace); ok {
			setKeySet(&issuer.Status, "")
			setCondition(issuer, iamv1alpha1.WorkloadIdentityIssuerReadyCondition, false, iamv1alpha1.WorkloadIdentityIssuerKeySetStaleReason,
				fmt.Sprintf("no key set fetched since %s, longer than %s", since.UTC().Format(time.RFC3339), grace))
		}
	}
}

// expired reports whether status publishes a fetched key set (not pasted keys) older than grace, and when it was fetched.
func expired(status *iamv1alpha1.WorkloadIdentityIssuerStatus, now time.Time, grace time.Duration) (time.Time, bool) {
	if status.JWKSURI == "" || status.KeySet == "" || status.LastFetchTime == nil || now.Sub(status.LastFetchTime.Time) <= grace {
		return time.Time{}, false
	}
	return status.LastFetchTime.Time, true
}

// evaluateFetched sets a fetched key set in status and returns Ready, or false for setReady to leave Ready as it
// is. Fetched keys are published when a fetch succeeded. When fetches fail, or fetching is turned off, the last key
// set is kept with Ready true for grace after its last successful fetch, but only while it came from the same source:
// a spec change since status was written, or another explicit URL, clears it at once. Past grace it is cleared with
// KeySetStale, which stays while JWKSURI names the source that went stale. With fetching off, an issuer that never
// had a fetched key set gets KeySourceNotSupported, as before fetching existed.
func evaluateFetched(issuer *iamv1alpha1.WorkloadIdentityIssuer, now time.Time, outcome *Outcome, grace time.Duration,
	specChanged, fetching bool) (bool, string, string, bool) {
	status := &issuer.Status
	if issuer.Spec.Disabled {
		// A disabled issuer isn't fetched and keeps its key set as it was; its caller sets Ready.
		return false, "", "", true
	}
	if !fetching {
		// Turning fetching off is never a hard stop for keys already fetched: they run out like a failing fetch's.
		return keepFetched(issuer, now, grace, iamv1alpha1.WorkloadIdentityIssuerKeySetFetchFailedReason,
			notFetchingMessage, iamv1alpha1.WorkloadIdentityIssuerKeySourceNotSupportedReason)
	}
	if outcome == nil || outcome.Busy {
		// Nothing is known yet: status stays as it is until a fetch reports, within the key set's grace.
		return deferred(status, now, grace, specChanged)
	}
	if !outcome.AttemptAt.IsZero() {
		at := metav1.NewTime(outcome.AttemptAt)
		status.LastAttemptTime = &at
	}
	failure, reason := outcome.Err, outcome.Reason
	message := ""
	if failure == nil && !outcome.FetchedAt.IsZero() && now.Sub(outcome.FetchedAt) > grace {
		// The cache couldn't refresh (every slot taken, or the host's limit reached) and answered with what it fetched
		// before: past the grace, that is a key set no fetch has confirmed for too long.
		failure, reason = errNoFetchRan, iamv1alpha1.WorkloadIdentityIssuerKeySetFetchFailedReason
	}
	if failure == nil {
		published, dropped, err := UsableKeys(outcome.Document)
		if err == nil {
			status.JWKSURI, status.KeySetSource = outcome.JWKSURI, issuer.Spec.OIDC.JWKS.Source
			setKeySet(status, published)
			fetched := metav1.NewTime(outcome.FetchedAt)
			status.LastFetchTime = &fetched
			ready, why, message := judge(published, dropped)
			return ready, why, message, true
		}
		// UsableKeys' error can quote the document, which here a server sent: only its fixed one is passed on.
		reason, message = iamv1alpha1.WorkloadIdentityIssuerKeySetFetchFailedReason, notAKeySetMessage
		if stderrors.Is(err, errKeysMemberCase) {
			message = errKeysMemberCase.Error()
		}
	} else {
		_, message = describeFailure(failure)
	}
	return keepFetched(issuer, now, grace, reason, message, reason)
}

// keepFetched keeps the last fetched key set while it came from the issuer's current source and its last successful
// fetch is within grace (Ready true, reason, and message with until when); past grace it clears it with KeySetStale;
// with no such key set it clears what is there, with clearReason. The source is what status recorded with the key
// set: its kind, and for an explicit URL the URL (issuerUri, a discovery source's other half, can't change). So an
// edit that leaves the source alone, such as a new maxTokenLifetime, keeps the keys.
func keepFetched(issuer *iamv1alpha1.WorkloadIdentityIssuer, now time.Time, grace time.Duration,
	reason, message, clearReason string) (bool, string, string, bool) {
	status := &issuer.Status
	sameSource := fromSameSource(issuer)
	var since time.Time
	if status.LastFetchTime != nil {
		since = status.LastFetchTime.Time
	}
	switch {
	case sameSource && !since.IsZero() && now.Sub(since) > grace:
		setKeySet(status, "")
		return false, iamv1alpha1.WorkloadIdentityIssuerKeySetStaleReason, fmt.Sprintf("no key set fetched since %s, longer than %s: %s",
			since.UTC().Format(time.RFC3339), grace, message), true
	case sameSource && !since.IsZero() && status.KeySet != "" && status.KeySet != emptyKeySet:
		return true, reason, fmt.Sprintf("%s; keeping the key set fetched at %s until %s", message,
			since.UTC().Format(time.RFC3339), since.Add(grace).UTC().Format(time.RFC3339)), true
	default:
		setKeySet(status, "")
		status.JWKSURI, status.KeySetSource = "", ""
		return false, clearReason, message, true
	}
}

// deferred is evaluateFetched's answer for a pass that learned nothing new about the key set (every fetch slot taken,
// or the host's limit reached): status stays as it is, unless the published key set is older than grace, when it is
// cleared with KeySetStale, as a failing fetch's would be. So a message from an earlier failure, or from an earlier
// version, stays until a fetch of this issuer's reports or fetching is turned off, however long that takes.
func deferred(status *iamv1alpha1.WorkloadIdentityIssuerStatus, now time.Time, grace time.Duration,
	specChanged bool) (bool, string, string, bool) {
	if specChanged || status.LastFetchTime == nil || status.KeySet == "" || now.Sub(status.LastFetchTime.Time) <= grace {
		return false, "", "", false
	}
	since := status.LastFetchTime.Time
	setKeySet(status, "")
	return false, iamv1alpha1.WorkloadIdentityIssuerKeySetStaleReason, fmt.Sprintf("no key set fetched since %s, longer than %s",
		since.UTC().Format(time.RFC3339), grace), true
}

// judge is Ready for a verified key set: published keys, and the reasons others were left out.
func judge(published string, dropped []string) (bool, string, string) {
	switch {
	case published == emptyKeySet:
		return false, iamv1alpha1.WorkloadIdentityIssuerNoUsableKeysReason, droppedMessage("no usable key: ", dropped)
	case len(dropped) > 0:
		return true, iamv1alpha1.WorkloadIdentityIssuerKeysDroppedReason, droppedMessage("left out: ", dropped)
	default:
		return true, iamv1alpha1.WorkloadIdentityIssuerKeySetVerifiedReason, "the key set is verified"
	}
}

// setKeySet sets the published key set, moving its generation only when it changes.
func setKeySet(status *iamv1alpha1.WorkloadIdentityIssuerStatus, keySet string) {
	if keySet != status.KeySet {
		status.KeySet = keySet
		status.KeySetGeneration++
	}
}

// The fixed phrases Ready's message gives for a failure below HTTP. The issuer's owner reads status, so it never carries
// what a resolver or a dial said: those name internal addresses, the cluster's DNS server and the pod's own address, and
// whether an internal name exists. A name that doesn't resolve and one that resolves only to private addresses get the
// same phrase; the controller's log tells them apart by category.
const (
	unreachableMessage = "could not connect: the host has no public address that accepted a connection"
	timeoutMessage     = "the request timed out"
	certificateMessage = "the server's TLS certificate was not accepted for its host"
	tlsMessage         = "the TLS handshake with the server failed"
	noFetchRanMessage  = "no fetch could run: every fetch slot, or this host's share of them, was in use"
	unreadableMessage  = "the response could not be read"
	notAKeySetMessage  = "the document is not a JSON Web Key Set"
)

// errNoFetchRan stands for a pass whose cache couldn't refresh and answered with a key set older than the grace.
var errNoFetchRan = stderrors.New("no fetch could run")

// describeFailure sorts a failed fetch into a category, for the controller's log, and a message, for Ready and the log
// both. Neither ever comes from err's text, which can hold the URL, an address or what a server sent. Only the fetch
// package's own refusals and statuses keep their words, taken from the typed error itself, never from what wraps it.
func describeFailure(err error) (category, message string) {
	var refusal *fetch.Failure
	var status *fetch.StatusError
	var certificate *tls.CertificateVerificationError
	var netErr net.Error
	var alert tls.AlertError
	var record tls.RecordHeaderError
	switch {
	case stderrors.Is(err, errNoFetchRan):
		return "no_fetch_ran", noFetchRanMessage
	case stderrors.Is(err, errReadPanicked):
		return "panic", unreadableMessage
	case stderrors.As(err, &status):
		return "http_status", status.Error()
	case stderrors.As(err, &refusal):
		return refusalCategory(refusal.Kind), refusal.Error()
	case stderrors.As(err, &certificate):
		return "certificate", certificateMessage
	case stderrors.Is(err, context.DeadlineExceeded), stderrors.As(err, &netErr) && netErr.Timeout():
		return "timeout", timeoutMessage
	case stderrors.As(err, &alert), stderrors.As(err, &record), strings.Contains(err.Error(), "tls: "):
		// Some handshake failures, such as a protocol version the server refuses, have no type of their own; the
		// phrase is fixed, so matching their text shows nothing of it.
		return "tls", tlsMessage
	default:
		return connectionCategory(err), unreachableMessage
	}
}

func refusalCategory(kind error) string {
	switch kind {
	case fetch.ErrURL:
		return "url_refused"
	case fetch.ErrRedirect:
		return "redirect"
	case fetch.ErrTooLarge:
		return "too_large"
	case fetch.ErrJSON:
		return "not_json"
	case fetch.ErrIssuerMismatch:
		return "issuer_mismatch"
	default:
		return "refused"
	}
}

// connectionCategory tells apart, for the log, the failures Ready's message gives one phrase.
func connectionCategory(err error) string {
	var refused *fetch.RefusedAddressError
	var dns *net.DNSError
	switch {
	case stderrors.As(err, &refused):
		return "address_refused"
	case stderrors.As(err, &dns):
		return "dns"
	case stderrors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case stderrors.Is(err, syscall.ECONNRESET), stderrors.Is(err, io.EOF), stderrors.Is(err, io.ErrUnexpectedEOF):
		return "connection_closed"
	case stderrors.Is(err, syscall.EHOSTUNREACH), stderrors.Is(err, syscall.ENETUNREACH):
		return "no_route"
	default:
		return "other"
	}
}

// readyMessageBudget bounds Ready's message, well under the API's limit of 32,768 characters on a condition's
// message, however many keys are left out.
const readyMessageBudget = 2048

// droppedMessage is prefix and the reasons keys were left out, as many as fit within readyMessageBudget, then a
// count of the rest.
func droppedMessage(prefix string, dropped []string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for i, reason := range dropped {
		sep := ""
		if i > 0 {
			sep = "; "
		}
		// Keep room for the count of the keys after this one.
		if b.Len()+len(sep)+len(reason)+len(fmt.Sprintf("; and %d more", len(dropped)-i-1)) > readyMessageBudget {
			if i == 0 {
				fmt.Fprintf(&b, "%d keys", len(dropped))
			} else {
				fmt.Fprintf(&b, "; and %d more", len(dropped)-i)
			}
			return b.String()
		}
		b.WriteString(sep)
		b.WriteString(reason)
	}
	return b.String()
}

// setCondition sets one of the issuer's conditions for its current generation.
func setCondition(issuer *iamv1alpha1.WorkloadIdentityIssuer, conditionType string, ok bool, reason, message string) {
	value := metav1.ConditionFalse
	if ok {
		value = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&issuer.Status.Conditions, metav1.Condition{Type: conditionType, Status: value,
		Reason: reason, Message: message, ObservedGeneration: issuer.Generation})
}

// SetupWithManager registers the controller on the multicluster manager.
func (c *Controller) SetupWithManager(mgr mcmanager.Manager) error {
	c.mgr = mgr
	if c.Keys == nil {
		c.Keys = NewCache(&fetch.Fetcher{UserAgent: UserAgent}, DefaultFetchSlots)
	}
	if c.Grace <= 0 {
		c.Grace = DefaultGrace
	}
	return mcbuilder.ControllerManagedBy(mgr).
		For(&iamv1alpha1.WorkloadIdentityIssuer{}).
		Named("workloadidentityissuer-keyset").
		WithOptions(mccontroller.Options{MaxConcurrentReconciles: maxConcurrentReconciles}).
		Complete(c)
}
