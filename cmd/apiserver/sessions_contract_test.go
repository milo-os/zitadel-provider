package zitadelapiserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/user"
	authorizerfactory "k8s.io/apiserver/pkg/authorization/authorizerfactory"
	openapi "k8s.io/apiserver/pkg/endpoints/openapi"
	"k8s.io/apiserver/pkg/registry/rest"
	genericserver "k8s.io/apiserver/pkg/server"
	restclient "k8s.io/client-go/rest"
	compatibility "k8s.io/component-base/compatibility"
	openapicommon "k8s.io/kube-openapi/pkg/common"
	generatedopenapi "k8s.io/kubernetes/pkg/generated/openapi"

	registrysessions "go.miloapis.com/auth-provider-zitadel/internal/apiserver/identity/sessions"
	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
	identityv1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

const (
	contractUserUID    = "user-with-four-sessions"
	contractSupportUID = "support-user"
	contractUIDHeader  = "X-Contract-Test-UID"
)

// sessionsByUser stands in for Zitadel: ListSessions returns the fixed
// sessions of the requested user. Other zitadel.API methods are not used by a
// sessions list and panic if called.
type sessionsByUser struct {
	zitadel.API
	sessions map[string][]zitadel.Session
}

func (f sessionsByUser) ListSessions(_ context.Context, userID string, _ zitadel.ListSessionsOptions) ([]zitadel.Session, error) {
	return f.sessions[userID], nil
}

type allowAllSAR struct{}

func (allowAllSAR) Create(_ context.Context, sar *authzv1.SubjectAccessReview, _ metav1.CreateOptions) (*authzv1.SubjectAccessReview, error) {
	out := sar.DeepCopy()
	out.Status.Allowed = true
	return out, nil
}

// TestSessionsListActiveContract sends real HTTP list requests to an apiserver
// built from newScheme() with the production sessions storage, so the field
// selector passes through the scheme's field label conversion before the
// List handler applies the active rule. If status.active is dropped on the
// way, apimachinery treats the selector as match-everything and the filtered
// cases return all four sessions.
func TestSessionsListActiveContract(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	in := func(d time.Duration) *time.Time { t := now.Add(d); return &t }
	staleAge := registrysessions.DefaultSessionIdleWindow + 24*time.Hour

	z := sessionsByUser{sessions: map[string][]zitadel.Session{
		contractUserUID: {
			{ID: "expired", CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: ago(time.Hour)},
			{ID: "live", CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: in(time.Hour)},
			{ID: "no-expiry-recent", CreatedAt: now.Add(-48 * time.Hour), LastUpdated: ago(time.Hour)},
			{ID: "no-expiry-stale", CreatedAt: now.Add(-staleAge - time.Hour), LastUpdated: ago(staleAge)},
		},
		contractSupportUID: {
			{ID: "support-live", CreatedAt: now.Add(-time.Hour), ExpiresAt: in(time.Hour)},
		},
	}}
	server := newSessionsContractServer(t, z)

	tests := []struct {
		name      string
		caller    string
		selector  string
		wantCode  int
		wantNames []string
	}{
		{
			name:      "no selector returns every session",
			caller:    contractUserUID,
			wantCode:  http.StatusOK,
			wantNames: []string{"expired", "live", "no-expiry-recent", "no-expiry-stale"},
		},
		{
			name:      "status.active=true returns only active sessions",
			caller:    contractUserUID,
			selector:  "status.active=true",
			wantCode:  http.StatusOK,
			wantNames: []string{"live", "no-expiry-recent"},
		},
		{
			name:      "status.active=true with status.userUID returns that user's active sessions",
			caller:    contractSupportUID,
			selector:  "status.active=true,status.userUID=" + contractUserUID,
			wantCode:  http.StatusOK,
			wantNames: []string{"live", "no-expiry-recent"},
		},
		{
			name:      "status.recent=true returns sessions created inside the window",
			caller:    contractUserUID,
			selector:  "status.recent=true",
			wantCode:  http.StatusOK,
			wantNames: []string{"expired", "live", "no-expiry-recent"},
		},
		{
			name:      "status.recent=true with status.active=true needs both rules",
			caller:    contractUserUID,
			selector:  "status.recent=true,status.active=true",
			wantCode:  http.StatusOK,
			wantNames: []string{"live", "no-expiry-recent"},
		},
		{
			name:     "status.recent!=true is rejected",
			caller:   contractUserUID,
			selector: "status.recent!=true",
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "status.active!=true is rejected",
			caller:   contractUserUID,
			selector: "status.active!=true",
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, body := listSessions(t, server.URL, tt.caller, tt.selector)
			if code != tt.wantCode {
				t.Fatalf("status %d, want %d; body: %s", code, tt.wantCode, body)
			}
			if tt.wantCode != http.StatusOK {
				return
			}

			var list identityv1alpha1.SessionList
			if err := json.Unmarshal(body, &list); err != nil {
				t.Fatalf("decode SessionList: %v; body: %s", err, body)
			}
			var names []string
			for _, s := range list.Items {
				if s.Status.UserUID != contractUserUID {
					t.Errorf("session %s belongs to %q, want %q", s.Name, s.Status.UserUID, contractUserUID)
				}
				names = append(names, s.Name)
			}
			slices.Sort(names)
			if !slices.Equal(names, tt.wantNames) {
				t.Errorf("sessions %v, want %v", names, tt.wantNames)
			}
		})
	}
}

// newSessionsContractServer serves the identity group the way NewAPIServerCommand
// does (same scheme and sessions storage), with header-based authentication in
// place of Milo's front-proxy client certificate.
func newSessionsContractServer(t *testing.T, z zitadel.API) *httptest.Server {
	t.Helper()

	scheme := newScheme()
	codecs := serializer.NewCodecFactory(scheme)

	cfg := genericserver.NewRecommendedConfig(codecs)
	cfg.EffectiveVersion = compatibility.NewEffectiveVersionFromString("", "", "")
	// No secure serving here; httptest serves the handler, so the external
	// address only needs to be set.
	cfg.ExternalAddress = "127.0.0.1:0"
	cfg.LoopbackClientConfig = &restclient.Config{Host: "127.0.0.1:0"}
	cfg.Authentication.Authenticator = authenticator.RequestFunc(func(req *http.Request) (*authenticator.Response, bool, error) {
		uid := req.Header.Get(contractUIDHeader)
		if uid == "" {
			return nil, false, nil
		}
		return &authenticator.Response{User: &user.DefaultInfo{Name: uid, UID: uid}}, true, nil
	})
	cfg.Authorization.Authorizer = authorizerfactory.NewAlwaysAllowAuthorizer()
	// InstallAPIGroup builds its field managers from the OpenAPI models, so
	// the definitions mirror the ones NewAPIServerCommand registers.
	defs := func(ref openapicommon.ReferenceCallback) map[string]openapicommon.OpenAPIDefinition {
		base := generatedopenapi.GetOpenAPIDefinitions(ref)
		for k, v := range identityv1alpha1.GetOpenAPIDefinitions(ref) {
			base[k] = v
		}
		return base
	}
	cfg.OpenAPIConfig = genericserver.DefaultOpenAPIConfig(defs, openapi.NewDefinitionNamer(scheme))
	cfg.OpenAPIV3Config = genericserver.DefaultOpenAPIV3Config(defs, openapi.NewDefinitionNamer(scheme))

	srv, err := cfg.Complete().New("sessions-contract-test", genericserver.NewEmptyDelegate())
	if err != nil {
		t.Fatalf("build server: %v", err)
	}

	agi := genericserver.NewDefaultAPIGroupInfo(identityv1alpha1.SchemeGroupVersion.Group, scheme, metav1.ParameterCodec, codecs)
	agi.VersionedResourcesStorageMap = map[string]map[string]rest.Storage{
		"v1alpha1": {"sessions": &registrysessions.REST{Z: z, MiloSAR: allowAllSAR{}}},
	}
	if err := srv.InstallAPIGroup(&agi); err != nil {
		t.Fatalf("install api group: %v", err)
	}

	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func listSessions(t *testing.T, baseURL, caller, selector string) (int, []byte) {
	t.Helper()

	u := baseURL + "/apis/identity.miloapis.com/v1alpha1/sessions"
	if selector != "" {
		u += "?" + url.Values{"fieldSelector": {selector}}.Encode()
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set(contractUIDHeader, caller)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, body
}
