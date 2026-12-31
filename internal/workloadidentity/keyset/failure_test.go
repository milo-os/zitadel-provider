package keyset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	"go.miloapis.com/auth-provider-zitadel/internal/workloadidentity/fetch"
	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// Each failed attempt is one log line that says where it failed and what kind of failure it was.
func TestAFailedFetchIsLoggedByCategory(t *testing.T) {
	for _, rc := range remoteCases() {
		t.Run(rc.name, func(t *testing.T) {
			fetches, _ := captureLogs(t)
			c, _, src := rc.start(t)
			o := c.Obtain(context.Background(), "project", src)
			c.Obtain(context.Background(), "project", src)
			lines := strings.Split(strings.TrimSuffix(fetches.String(), "\n"), "\n")
			if rc.stage == "" {
				if o.Err != nil || lines[0] != "" {
					t.Fatalf("a fetch that works: %v, logged %q", o.Err, lines)
				}
				return
			}
			if len(lines) != 1 {
				t.Fatalf("%d lines for one attempt: %q", len(lines), lines)
			}
			var line map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
				t.Fatal(err)
			}
			delete(line, "level")
			delete(line, "logger")
			want := map[string]any{"msg": "a key fetch failed", "stage": rc.stage, "category": rc.category,
				"message": fetchMessage(o.Err), "failures": 1.0}
			if !maps.Equal(line, want) {
				t.Fatalf("logged %v; want %v and nothing else", line, want)
			}
		})
	}
}

// The log tells apart the connection failures that status gives one phrase.
func TestConnectionCategories(t *testing.T) {
	for want, err := range map[string]error{
		"connection_refused": &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		"connection_closed":  &net.OpError{Op: "read", Err: syscall.ECONNRESET},
		"no_route":           &net.OpError{Op: "dial", Err: syscall.ENETUNREACH},
		"address_refused":    &fetch.RefusedAddressError{},
		"dns":                &net.DNSError{Err: "no such host"},
		"other":              errors.New("anything else"),
	} {
		if category, message := describeFailure(err); category != want || message != unreachableMessage {
			t.Errorf("%v: %s %q, want %s", err, category, message, want)
		}
	}
}

// A key left out for what it is, not for how it is written, keeps its kid in the reason, so its owner can find it. The
// kid is quoted, and cut to 64 characters.
func TestAnOrdinaryKeyLeftOutKeepsItsKid(t *testing.T) {
	issuer := fetchedIssuer()
	o := success(start)
	kid := "line\nbreak" + strings.Repeat("k", 100)
	o.Document = fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed448","kid":%q,"x":"AA"}]}`, kid)
	EvaluateFetched(issuer, metav1.NewTime(start), o, DefaultGrace)
	want := fmt.Sprintf(`(kid "line\nbreak%s")`, strings.Repeat("k", 54))
	if m := condition(t, issuer, "Ready").Message; !strings.Contains(m, want) {
		t.Fatalf("Ready's message %q; want %s", m, want)
	}
}

// The reconcile that reads a failure logs which issuer it is and Ready's reason, and returns no error for it.
func TestReconcileLogsWhichIssuerFailed(t *testing.T) {
	issuer := inlineIssuer("")
	issuer.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}
	scheme := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	noDomains := func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*unstructured.UnstructuredList); ok {
			return nil
		}
		return c.List(ctx, list, opts...)
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(issuer).WithStatusSubresource(issuer).
		WithInterceptorFuncs(interceptor.Funcs{List: noDomains}).Build()
	f := newFakeFetcher()
	f.discovery = func(string) (string, fetch.Result, error) { return "", fetch.Result{}, errors.New(marker) }
	keys, clock := testCache(f, 0)
	c := &Controller{mgr: oneCluster{cl: cl}, Keys: keys, Fetch: true, Now: func() time.Time { return *clock }}
	var logged buffer
	logger := funcr.NewJSON(func(line string) { _, _ = logged.Write([]byte(line)) }, funcr.Options{})
	ctx := logf.IntoContext(context.Background(), logger)
	_, err := c.Reconcile(ctx, mcreconcile.Request{ClusterName: "project",
		Request: reconcile.Request{NamespacedName: client.ObjectKey{Name: issuer.Name}}})
	if err != nil {
		t.Fatal(err)
	}
	s := logged.String()
	for _, want := range []string{`"cluster":"project"`, `"issuer":"idp"`, `"ready":false`, `"reason":"DiscoveryFailed"`} {
		if !strings.Contains(s, want) {
			t.Errorf("logged %s; want %s", s, want)
		}
	}
	if strings.Contains(s, marker) {
		t.Errorf("logged the error's text: %s", s)
	}
}
