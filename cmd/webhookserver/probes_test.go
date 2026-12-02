package webhookserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	ctrlwebhook "sigs.k8s.io/controller-runtime/pkg/webhook"

	"go.miloapis.com/auth-provider-zitadel/internal/config"
)

type recordedProbes struct {
	readyz  map[string]healthz.Checker
	healthz map[string]healthz.Checker
}

func newRecordedProbes() *recordedProbes {
	return &recordedProbes{readyz: map[string]healthz.Checker{}, healthz: map[string]healthz.Checker{}}
}

func (r *recordedProbes) AddReadyzCheck(name string, check healthz.Checker) error {
	r.readyz[name] = check
	return nil
}

func (r *recordedProbes) AddHealthzCheck(name string, check healthz.Checker) error {
	r.healthz[name] = check
	return nil
}

func TestManagerOptionsServeTheProbeEndpoint(t *testing.T) {
	cfg := config.NewWebhookServerConfig()
	cfg.HealthProbeBindAddress = ":8081"

	opts := managerOptions(cfg, runtime.NewScheme())

	if opts.HealthProbeBindAddress != ":8081" {
		t.Errorf("the manager serves no probe endpoint: HealthProbeBindAddress %q", opts.HealthProbeBindAddress)
	}
	if opts.WebhookServer == nil {
		t.Errorf("the manager has no webhook server")
	}
}

func TestReadinessWaitsForTheWebhookServer(t *testing.T) {
	server := ctrlwebhook.NewServer(ctrlwebhook.Options{Port: 9443})
	rec := newRecordedProbes()

	if err := addProbes(rec, server); err != nil {
		t.Fatalf("addProbes: %v", err)
	}
	check := rec.readyz["webhook"]
	if check == nil {
		t.Fatalf("no readiness check on the webhook server: %+v", rec.readyz)
	}
	if err := check(nil); err == nil {
		t.Errorf("ready before the webhook server serves")
	}
}

func TestLivenessAnswersWhileTheProcessRuns(t *testing.T) {
	server := ctrlwebhook.NewServer(ctrlwebhook.Options{Port: 9443})
	rec := newRecordedProbes()

	if err := addProbes(rec, server); err != nil {
		t.Fatalf("addProbes: %v", err)
	}
	if len(rec.healthz) == 0 {
		t.Fatal("no liveness check: the manager's /healthz answers 404")
	}

	handler := &healthz.Handler{Checks: rec.healthz}
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/", nil))
	if resp.Code != http.StatusOK {
		t.Errorf("/healthz answered %d before the webhook server serves; liveness must not wait on it", resp.Code)
	}
}

type fakeInformer struct{ synced bool }

func (f *fakeInformer) HasSynced() bool { return f.synced }

func TestReadinessWaitsForTheUserCache(t *testing.T) {
	informer := &fakeInformer{}
	rec := newRecordedProbes()

	if err := addUserCacheReadiness(rec, informer); err != nil {
		t.Fatalf("addUserCacheReadiness: %v", err)
	}
	check := rec.readyz["user-cache"]
	if check == nil {
		t.Fatalf("no readiness check on the User cache: %+v", rec.readyz)
	}
	if err := check(nil); err == nil {
		t.Errorf("ready before the User cache synced")
	}
	informer.synced = true
	if err := check(nil); err != nil {
		t.Errorf("not ready after the User cache synced: %v", err)
	}
	if len(rec.healthz) != 0 {
		t.Errorf("liveness must not wait on the User cache: %+v", rec.healthz)
	}
}

func TestSlimUserKeepsOnlyWhatTokenReviewReads(t *testing.T) {
	user := &iamv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "user-1",
			UID:             "uid-1",
			ResourceVersion: "42",
			Labels:          map[string]string{"a": "b"},
			Annotations:     map[string]string{"c": "d"},
			ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "m"}},
		},
		Spec: iamv1alpha1.UserSpec{Email: "user@example.com"},
		Status: iamv1alpha1.UserStatus{
			PlatformAccess:    iamv1alpha1.PlatformAccessStateRejected,
			EmailVerification: iamv1alpha1.EmailVerificationStateVerified,
			Conditions:        []metav1.Condition{{Type: "Ready"}},
		},
	}

	got, err := slimUser(user)
	if err != nil {
		t.Fatalf("slimUser: %v", err)
	}
	want := &iamv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "user-1", UID: "uid-1", ResourceVersion: "42"},
		Status:     iamv1alpha1.UserStatus{PlatformAccess: iamv1alpha1.PlatformAccessStateRejected},
	}
	if !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("slimUser kept more than TokenReview reads:\n got %+v\nwant %+v", got, want)
	}
}
