package sessions

import (
	"context"
	"fmt"
	"net/http"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternal "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/klog/v2"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.miloapis.com/auth-provider-zitadel/internal/apiserver/identity/utils"
	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
	milov1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

// REST serves identity.miloapis.com/v1alpha1.Session backed by Zitadel.
//
// MiloSAR, when set, is consulted on List requests that include a
// `status.userUID=<uid>` field selector targeting a user other than the
// caller. The handler asks milo via SubjectAccessReview whether the caller
// can `get iam.miloapis.com/users/<uid>` and proceeds iff allowed.
//
// If MiloSAR is nil, cross-user lookups are rejected with a clear error;
// self-only behavior is unaffected. This lets deployments roll the binary
// without the milo kubeconfig wired up and degrade gracefully.
//
// A `status.active=true` field selector limits the list to active sessions
// (see isSessionActive). A `status.recent=true` field selector limits it to
// sessions created within RecentWindow (see isSessionRecent). Both selectors
// together apply both rules. IdleWindow defaults to DefaultSessionIdleWindow,
// RecentWindow to DefaultSessionRecentWindow and Now to time.Now when unset.
//
// Refresh, when set, extends each session with what its refresh tokens allow
// (see withRefresh) before any filter runs, so a session a refresh token
// still holds counts as active.
type REST struct {
	Z            zitadel.API
	MiloSAR      utils.SubjectAccessReviewer
	IdleWindow   time.Duration
	RecentWindow time.Duration
	Now          func() time.Time
	Refresh      RefreshLookup
}

func (r *REST) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *REST) idleWindow() time.Duration {
	if r.IdleWindow > 0 {
		return r.IdleWindow
	}
	return DefaultSessionIdleWindow
}

func (r *REST) recentWindow() time.Duration {
	if r.RecentWindow > 0 {
		return r.RecentWindow
	}
	return DefaultSessionRecentWindow
}

var _ rest.Scoper = &REST{}
var _ rest.Lister = &REST{}
var _ rest.Getter = &REST{}
var _ rest.GracefulDeleter = &REST{}
var _ rest.TableConvertor = &REST{}
var _ rest.Storage = &REST{}
var _ rest.SingularNameProvider = &REST{}

var sessionsGR = schema.GroupResource{Group: milov1alpha1.SchemeGroupVersion.Group, Resource: "sessions"}

// metadataAnnotationKeys lists the Zitadel session metadata keys that are
// exposed on the milo Session via ObjectMeta.Annotations along with the
// destination annotation key. Add new entries here when a metadata key needs
// to be visible to platform consumers (e.g. the fraud service).
var metadataAnnotationKeys = map[string]string{
	"maxmind/tracking-token": "iam.miloapis.com/maxmind-tracking-token",
	// recaptcha/score is the reCAPTCHA v3 score auth-ui verified when the
	// user signed up, as a decimal string ("0" for a missing or invalid
	// token). The fraud service reads it as a risk signal.
	"recaptcha/score": "iam.miloapis.com/recaptcha-score",
}

// sessionAnnotations builds the ObjectMeta.Annotations for a milo Session
// from the Zitadel session metadata, filtered through the metadataAnnotationKeys
// allowlist. Returns nil when no recognised entries are present so we don't
// stamp empty annotations onto every response.
func sessionAnnotations(metadata map[string]string) map[string]string {
	if len(metadata) == 0 {
		return nil
	}
	var out map[string]string
	for src, dst := range metadataAnnotationKeys {
		if v, ok := metadata[src]; ok && v != "" {
			if out == nil {
				out = make(map[string]string, len(metadataAnnotationKeys))
			}
			out[dst] = v
		}
	}
	return out
}

func (r *REST) NamespaceScoped() bool   { return false }
func (r *REST) New() runtime.Object     { return &milov1alpha1.Session{} }
func (r *REST) NewList() runtime.Object { return &milov1alpha1.SessionList{} }
func (r *REST) GetSingularName() string { return "session" }

func (r *REST) List(ctx context.Context, options *metainternal.ListOptions) (runtime.Object, error) {
	u, ok := request.UserFrom(ctx)
	if !ok {
		klog.ErrorS(nil, "No user in context for List")
		return nil, apierrors.NewUnauthorized("no user in context")
	}

	// Default: list the caller's own sessions. If the caller passes a
	// status.userUID field selector targeting a different user UID, ask
	// milo (via SAR) whether the caller can `get` that user; proceed iff
	// allowed.
	var activeOnly, recentOnly bool
	if options != nil {
		var err error
		if activeOnly, err = activeOnlyRequested(options.FieldSelector); err != nil {
			return nil, apierrors.NewBadRequest(err.Error())
		}
		if recentOnly, err = recentOnlyRequested(options.FieldSelector); err != nil {
			return nil, apierrors.NewBadRequest(err.Error())
		}
	}

	uid := u.GetUID()
	if options != nil && options.FieldSelector != nil {
		if targetUID, err := utils.ExtractUserUIDFromFieldSelector(options.FieldSelector); err == nil && targetUID != "" && targetUID != u.GetUID() {
			if r.MiloSAR == nil {
				klog.V(2).InfoS("Cross-user session lookup rejected: no milo SAR client configured",
					"requestor", u.GetUID(), "targetUID", targetUID)
				return nil, apierrors.NewForbidden(
					sessionsGR,
					"",
					fmt.Errorf("cross-user session lookup requires the apiserver to be configured with a milo kubeconfig"))
			}
			allowed, err := utils.CanGetUser(ctx, r.MiloSAR, u, targetUID)
			if err != nil {
				klog.ErrorS(err, "SubjectAccessReview against milo failed",
					"requestor", u.GetUID(), "targetUID", targetUID)
				return nil, apierrors.NewInternalError(err)
			}
			if !allowed {
				klog.V(2).InfoS("Unauthorized: caller cannot get target user in milo",
					"requestor", u.GetUID(), "targetUID", targetUID)
				return nil, apierrors.NewForbidden(
					sessionsGR,
					"",
					fmt.Errorf("not authorized to query sessions for user %q (requires get on iam.miloapis.com/users)", targetUID))
			}
			klog.V(2).InfoS("Cross-user session lookup authorized by milo",
				"requestor", u.GetUID(), "targetUID", targetUID)
			uid = targetUID
		}
	}
	klog.V(2).InfoS("Listing sessions", "uid", uid, "activeOnly", activeOnly, "recentOnly", recentOnly)

	// With status.recent, Zitadel returns only the sessions created inside
	// the recent window, so users with many old sessions don't pay for them.
	// filterRecentSessions below still applies the same rule to whatever
	// comes back.
	now := r.now()
	var listOpts zitadel.ListSessionsOptions
	if recentOnly {
		listOpts.CreatedSince = now.Add(-r.recentWindow())
	}
	zs, err := r.Z.ListSessions(ctx, uid, listOpts)
	if err != nil {
		klog.ErrorS(err, "Failed to list sessions", "uid", uid)
		return nil, translateErr(err, "")
	}

	// A session that passed no sign-in check is not a signed-in device; the
	// login page creates one before the user finishes signing in.
	zs = withoutUnauthenticatedSessions(zs)
	zs = r.withRefreshAll(zs, now)
	if activeOnly {
		zs = filterActiveSessions(zs, now, r.idleWindow())
	}
	if recentOnly {
		zs = filterRecentSessions(zs, now, r.recentWindow())
	}

	out := &milov1alpha1.SessionList{
		TypeMeta: metav1.TypeMeta{Kind: "SessionList", APIVersion: milov1alpha1.SchemeGroupVersion.String()},
	}
	for _, s := range zs {
		out.Items = append(out.Items, milov1alpha1.Session{
			TypeMeta: metav1.TypeMeta{Kind: "Session", APIVersion: milov1alpha1.SchemeGroupVersion.String()},
			ObjectMeta: metav1.ObjectMeta{
				Name:              s.ID,
				CreationTimestamp: metav1.NewTime(now),
				Annotations:       sessionAnnotations(s.Metadata),
			},
			Status: milov1alpha1.SessionStatus{
				UserUID:       uid,
				Provider:      "zitadel",
				IP:            s.IP,
				FingerprintID: s.FingerprintID,
				CreatedAt:     metav1.NewTime(s.CreatedAt),
				LastUpdatedAt: timeToMeta(s.LastUpdated),
				ExpiresAt:     timeToMeta(s.ExpiresAt),
				UserAgent:     s.UserAgent,
			},
		})
	}
	klog.V(3).InfoS("Listed sessions", "uid", uid, "activeOnly", activeOnly, "recentOnly", recentOnly, "count", len(out.Items))
	return out, nil
}

func (r *REST) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	u, ok := request.UserFrom(ctx)
	if !ok {
		klog.ErrorS(nil, "No user in context for Get", "name", name)
		return nil, apierrors.NewUnauthorized("no user in context")
	}
	uid := u.GetUID()
	klog.V(2).InfoS("Getting session", "name", name, "requestor", uid)
	s, err := r.Z.GetSession(ctx, name)
	if err != nil {
		klog.ErrorS(err, "Failed to get session", "name", name)
		return nil, translateErr(err, name)
	}
	if s.UserID != uid {
		klog.V(1).InfoS("Session not owned by user", "name", name, "owner", s.UserID, "requestor", uid)
		return nil, apierrors.NewNotFound(sessionsGR, name)
	}
	refreshed := r.withRefresh(*s, r.now())
	s = &refreshed
	klog.V(3).InfoS("Got session", "name", name, "owner", s.UserID)
	return &milov1alpha1.Session{
		TypeMeta: metav1.TypeMeta{Kind: "Session", APIVersion: milov1alpha1.SchemeGroupVersion.String()},
		ObjectMeta: metav1.ObjectMeta{
			Name:        s.ID,
			Annotations: sessionAnnotations(s.Metadata),
		},
		Status: milov1alpha1.SessionStatus{
			UserUID:       s.UserID,
			Provider:      "zitadel",
			IP:            s.IP,
			FingerprintID: s.FingerprintID,
			CreatedAt:     metav1.NewTime(s.CreatedAt),
			LastUpdatedAt: timeToMeta(s.LastUpdated),
			ExpiresAt:     timeToMeta(s.ExpiresAt),
			UserAgent:     s.UserAgent,
		},
	}, nil
}

func (r *REST) Delete(ctx context.Context, name string, _ rest.ValidateObjectFunc, _ *metav1.DeleteOptions) (runtime.Object, bool, error) {
	u, ok := request.UserFrom(ctx)
	if !ok {
		klog.ErrorS(nil, "No user in context for Delete", "name", name)
		return nil, false, apierrors.NewUnauthorized("no user in context")
	}
	klog.V(2).InfoS("Deleting session", "name", name, "requestor", u.GetUID())
	s, err := r.Z.GetSession(ctx, name)
	if err != nil {
		klog.ErrorS(err, "Failed to get session before delete", "name", name)
		return nil, false, translateErr(err, name)
	}
	if s.UserID == "" {
		klog.V(1).InfoS("Session has no owner", "name", name, "requestor", u.GetUID())
		return nil, false, apierrors.NewNotFound(sessionsGR, name)
	}
	if s.UserID != u.GetUID() {
		if err := r.authorizeCrossUser(ctx, u, name, s.UserID); err != nil {
			if apierrors.IsNotFound(err) {
				klog.V(1).InfoS("Session not owned by user", "name", name, "owner", s.UserID, "requestor", u.GetUID())
			}
			return nil, false, err
		}
	}
	if err := r.Z.DeleteSession(ctx, s.UserID, name); err != nil {
		klog.ErrorS(err, "Failed to delete session", "name", name)
		return nil, false, translateErr(err, name)
	}
	klog.V(1).InfoS("Deleted session", "name", name)
	return &metav1.Status{Status: metav1.StatusSuccess, Code: http.StatusOK}, true, nil
}

// authorizeCrossUser lets a non-owner delete a session only when milo says the
// caller may `delete identity.miloapis.com/sessions` for the owner. Deleting
// changes the owner's state, so the `get` on the user that List accepts is not
// enough. See utils.CanDeleteUserSession.
func (r *REST) authorizeCrossUser(ctx context.Context, caller user.Info, name, targetUID string) error {
	if r.MiloSAR == nil {
		return apierrors.NewNotFound(sessionsGR, name)
	}
	allowed, err := utils.CanDeleteUserSession(ctx, r.MiloSAR, caller, name, targetUID)
	if err != nil {
		klog.ErrorS(err, "SubjectAccessReview against milo failed", "requestor", caller.GetUID(), "targetUID", targetUID)
		return apierrors.NewInternalError(err)
	}
	if !allowed {
		return apierrors.NewNotFound(sessionsGR, name)
	}
	return nil
}

func translateErr(err error, name string) error {
	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.NotFound:
			return apierrors.NewNotFound(sessionsGR, name)
		case codes.PermissionDenied:
			return apierrors.NewForbidden(sessionsGR, name, nil)
		case codes.Unauthenticated:
			return apierrors.NewUnauthorized("unauthenticated")
		case codes.DeadlineExceeded, codes.Unavailable:
			return apierrors.NewServiceUnavailable("zitadel unavailable")
		default:
			return apierrors.NewInternalError(err)
		}
	}
	return err
}

func timeToMeta(t *time.Time) *metav1.Time {
	if t == nil {
		return nil
	}
	mt := metav1.NewTime(*t)
	return &mt
}

// ConvertToTable enables kubectl table output using the default convertor.
func (r *REST) ConvertToTable(ctx context.Context, obj runtime.Object, tableOptions runtime.Object) (*metav1.Table, error) {
	return rest.NewDefaultTableConvertor(sessionsGR).ConvertToTable(ctx, obj, tableOptions)
}

// Destroy satisfies rest.Storage.
func (r *REST) Destroy() {}
