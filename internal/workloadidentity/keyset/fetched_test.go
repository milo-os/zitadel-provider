package keyset

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	"go.miloapis.com/auth-provider-zitadel/internal/workloadidentity/fetch"
	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

const jwksURL = "https://keys.example.com/jwks"

// fakeFetcher answers from functions and counts calls by URL. When gate is set, KeySet signals started and waits.
type fakeFetcher struct {
	mu        sync.Mutex
	calls     map[string]int
	etags     map[string]string
	discovery func(issuerURI string) (string, fetch.Result, error)
	keySet    func(jwksURI string) (fetch.Result, error)
	gate      chan struct{}
	started   chan struct{}
}

func newFakeFetcher() *fakeFetcher {
	return &fakeFetcher{
		calls: map[string]int{}, etags: map[string]string{},
		discovery: func(string) (string, fetch.Result, error) { return jwksURL, fetch.Result{}, nil },
		keySet: func(string) (fetch.Result, error) {
			return fetch.Result{Body: []byte(`{"keys":[` + edKey + `]}`)}, nil
		},
	}
}

func (f *fakeFetcher) record(url, etag string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[url]++
	f.etags[url] = etag
}

func (f *fakeFetcher) count(url string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[url]
}

func (f *fakeFetcher) Discovery(_ context.Context, issuerURI, etag string) (string, fetch.Result, error) {
	f.record(issuerURI, etag)
	return f.discovery(issuerURI)
}

func (f *fakeFetcher) KeySet(_ context.Context, jwksURI, etag string) (fetch.Result, error) {
	f.record(jwksURI, etag)
	if f.gate != nil {
		f.started <- struct{}{}
		<-f.gate
	}
	return f.keySet(jwksURI)
}

var start = time.Date(2026, 12, 17, 6, 0, 0, 0, time.UTC)

// testCache is a cache on a clock the test moves, with no jitter.
func testCache(f fetcher, slots int) (*Cache, *time.Time) {
	c := NewCache(f, slots)
	now := start
	c.now = func() time.Time { return now }
	c.jitter = func(d time.Duration) time.Duration { return d }
	return c, &now
}

var discovered = Source{IssuerURI: "https://idp.example.com"}

func TestCacheSchedule(t *testing.T) {
	f := newFakeFetcher()
	f.keySet = func(string) (fetch.Result, error) {
		if f.etags[jwksURL] == `"k1"` {
			return fetch.Result{ETag: `"k1"`, NotModified: true, MaxAge: time.Minute}, nil
		}
		return fetch.Result{Body: []byte(`{"keys":[` + edKey + `]}`), ETag: `"k1"`, MaxAge: time.Minute}, nil
	}
	c, now := testCache(f, 0)
	o := c.Obtain(context.Background(), "project", discovered)
	if o.Err != nil || o.JWKSURI != jwksURL || o.Document == "" || !o.FetchedAt.Equal(start) || !o.AttemptAt.Equal(start) {
		t.Fatalf("first: %+v", o)
	}
	if o.Next != minFreshness {
		t.Fatalf("next %s, want the key set's max-age of a minute raised to %s", o.Next, minFreshness)
	}
	*now = start.Add(time.Minute)
	c.Obtain(context.Background(), "project", discovered)
	if f.count(jwksURL) != 1 || f.count(discovered.IssuerURI) != 1 {
		t.Fatalf("refetched while fresh: %v", f.calls)
	}
	*now = start.Add(minFreshness).Add(500 * time.Millisecond)
	o = c.Obtain(context.Background(), "project", discovered)
	if f.count(jwksURL) != 2 || f.count(discovered.IssuerURI) != 1 || o.Document == "" {
		t.Fatalf("after %s: calls %v, document %q", minFreshness, f.calls, o.Document)
	}
	if want := start.Add(minFreshness); !o.FetchedAt.Equal(want) {
		t.Fatalf("a 304 must count as a fetch, in whole seconds: fetched at %s, want %s", o.FetchedAt, want)
	}
	for maxAge, want := range map[time.Duration]time.Duration{0: 15 * time.Minute, time.Minute: 5 * time.Minute,
		30 * time.Minute: 30 * time.Minute, 4 * time.Hour: time.Hour} {
		if got := freshness(maxAge); got != want {
			t.Errorf("freshness(%s) = %s, want %s", maxAge, got, want)
		}
	}
	for failures, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute,
		4: 8 * time.Minute, 5: 15 * time.Minute, 40: 15 * time.Minute} {
		if got := backoff(failures); got != want {
			t.Errorf("backoff(%d) = %s, want %s", failures, got, want)
		}
	}
}

func TestCacheFailures(t *testing.T) {
	f := newFakeFetcher()
	f.discovery = func(string) (string, fetch.Result, error) {
		return "", fetch.Result{}, errors.New("connection refused")
	}
	c, now := testCache(f, 0)
	o := c.Obtain(context.Background(), "project", discovered)
	if o.Reason != iamv1alpha1.WorkloadIdentityIssuerDiscoveryFailedReason || o.Next != time.Minute || f.count(jwksURL) != 0 {
		t.Fatalf("a failed discovery: %+v, calls %v; want DiscoveryFailed, a retry in a minute, no key set fetch", o, f.calls)
	}
	*now = start.Add(30 * time.Second)
	c.Obtain(context.Background(), "project", discovered)
	if f.count(discovered.IssuerURI) != 1 {
		t.Fatal("retried inside the backoff")
	}
	*now = start.Add(time.Minute)
	if o = c.Obtain(context.Background(), "project", discovered); f.count(discovered.IssuerURI) != 2 || o.Next != 2*time.Minute {
		t.Fatalf("second failure: next %s, calls %v", o.Next, f.calls)
	}

	f.discovery = func(string) (string, fetch.Result, error) {
		return "", fetch.Result{}, &fetch.Failure{Kind: fetch.ErrIssuerMismatch}
	}
	c, _ = testCache(f, 0)
	if o = c.Obtain(context.Background(), "project", discovered); o.Reason != iamv1alpha1.WorkloadIdentityIssuerDiscoveryIssuerMismatchReason {
		t.Fatalf("a mismatch: %+v", o)
	}

	f = newFakeFetcher()
	c, now = testCache(f, 0)
	c.Obtain(context.Background(), "project", discovered)
	f.keySet = func(string) (fetch.Result, error) { return fetch.Result{}, errors.New("HTTP 503") }
	*now = start.Add(time.Hour)
	o = c.Obtain(context.Background(), "project", discovered)
	if o.Reason != iamv1alpha1.WorkloadIdentityIssuerKeySetFetchFailedReason || o.Document == "" ||
		!o.FetchedAt.Equal(start) || !o.AttemptAt.Equal(start.Add(time.Hour)) {
		t.Fatalf("a failed key set after a success: %+v; want the last document and success kept", o)
	}
}

func TestCacheSharesAURLAndSkipsDiscoveryForAnExplicitURL(t *testing.T) {
	f := newFakeFetcher()
	c, _ := testCache(f, 0)
	c.Obtain(context.Background(), "project", discovered)
	c.Obtain(context.Background(), "project", discovered)
	c.Obtain(context.Background(), "project", Source{IssuerURI: "https://other.example.com", ExplicitURL: jwksURL})
	if f.count(discovered.IssuerURI) != 1 || f.count(jwksURL) != 1 || f.count("https://other.example.com") != 0 {
		t.Fatalf("calls %v; want one discovery and one key set fetch, shared", f.calls)
	}
}

// A reconcile never waits: not on another's fetch of the same URL, and not for a slot.
func TestCacheNeverWaits(t *testing.T) {
	if maxConcurrentReconciles <= DefaultFetchSlots {
		t.Fatalf("%d reconciles for %d fetch slots: a reconcile that fetches nothing could wait", maxConcurrentReconciles, DefaultFetchSlots)
	}
	f := newFakeFetcher()
	f.gate, f.started = make(chan struct{}), make(chan struct{}, 1)
	c, _ := testCache(f, 1)
	a, b := Source{ExplicitURL: "https://a.example.com/keys"}, Source{ExplicitURL: "https://b.example.com/keys"}
	done := make(chan Outcome)
	go func() { done <- c.Obtain(context.Background(), "project", a) }()
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first fetch never started")
	}
	for name, src := range map[string]Source{"the same URL": a, "another URL, with every slot taken": b} {
		got := make(chan Outcome, 1)
		go func() { got <- c.Obtain(context.Background(), "project", src) }()
		select {
		case o := <-got:
			if !o.Busy || o.Next != busyRetry {
				t.Errorf("%s: %+v, want Busy and a look again in %s", name, o, busyRetry)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Obtain waited", name)
		}
	}
	close(f.gate)
	if o := <-done; o.Err != nil || o.Document == "" {
		t.Fatalf("the fetch in flight: %+v", o)
	}
}

func TestCacheEvictsIdleEntries(t *testing.T) {
	c, now := testCache(newFakeFetcher(), 0)
	c.Obtain(context.Background(), "project", Source{ExplicitURL: "https://a.example.com/keys"})
	*now = start.Add(3 * time.Hour)
	c.Obtain(context.Background(), "project", Source{ExplicitURL: "https://b.example.com/keys"})
	if _, ok := c.entries["keys https://a.example.com/keys"]; ok || len(c.entries) != 1 {
		t.Fatalf("entries %d; want the idle one evicted", len(c.entries))
	}
}

// fetchedIssuer is a verified issuer whose keys are fetched from its discovery document.
func fetchedIssuer() *iamv1alpha1.WorkloadIdentityIssuer {
	issuer := inlineIssuer("")
	issuer.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}
	SetDomainVerified(issuer, map[string]bool{"idp.example.com": true})
	return issuer
}

func success(at time.Time) *Outcome {
	return &Outcome{JWKSURI: jwksURL, Document: `{"keys":[` + edKey + `]}`, FetchedAt: at, AttemptAt: at}
}

func failure(at, fetched time.Time, reason string) *Outcome {
	o := success(fetched)
	o.AttemptAt, o.Err, o.Reason = at, errors.New("HTTP 503"), reason
	return o
}

func ready(t *testing.T, issuer *iamv1alpha1.WorkloadIdentityIssuer, status metav1.ConditionStatus, reason string) {
	t.Helper()
	if c := condition(t, issuer, "Ready"); c.Status != status || c.Reason != reason {
		t.Fatalf("Ready = %s %s (%s); want %s %s", c.Status, c.Reason, c.Message, status, reason)
	}
}

func TestEvaluateFetchedKeepsKeysForTheGraceThenGoesStale(t *testing.T) {
	issuer := fetchedIssuer()
	EvaluateFetched(issuer, metav1.NewTime(start), success(start), DefaultGrace)
	ready(t, issuer, metav1.ConditionTrue, "KeySetVerified")
	s := issuer.Status
	if s.JWKSURI != jwksURL || s.KeySetGeneration != 1 || !s.LastFetchTime.Time.Equal(start) || !s.LastAttemptTime.Time.Equal(start) {
		t.Fatalf("status %+v", s)
	}
	before := issuer.Status.DeepCopy()
	EvaluateFetched(issuer, metav1.NewTime(start.Add(time.Minute)), success(start), DefaultGrace)
	if !equality.Semantic.DeepEqual(before, &issuer.Status) {
		t.Fatal("the same outcome changed status, so every reconcile would write it")
	}

	for _, reason := range []string{"KeySetFetchFailed", "DiscoveryFailed", "DiscoveryIssuerMismatch"} {
		EvaluateFetched(issuer, metav1.NewTime(start.Add(23*time.Hour)), failure(start.Add(23*time.Hour), start, reason), DefaultGrace)
		ready(t, issuer, metav1.ConditionTrue, reason)
		if issuer.Status.KeySet != before.KeySet || !strings.Contains(condition(t, issuer, "Ready").Message, "keeping the key set") {
			t.Fatalf("%s inside the grace: keys %q, message %q", reason, issuer.Status.KeySet, condition(t, issuer, "Ready").Message)
		}
	}
	for _, after := range []time.Duration{25 * time.Hour, 26 * time.Hour} {
		EvaluateFetched(issuer, metav1.NewTime(start.Add(after)), failure(start.Add(after), start, "KeySetFetchFailed"), DefaultGrace)
		ready(t, issuer, metav1.ConditionFalse, "KeySetStale")
		if issuer.Status.KeySet != "" || issuer.Status.KeySetGeneration != 2 {
			t.Fatalf("after %s: keys %q, generation %d", after, issuer.Status.KeySet, issuer.Status.KeySetGeneration)
		}
	}
	EvaluateFetched(issuer, metav1.NewTime(start.Add(27*time.Hour)), success(start.Add(27*time.Hour)), DefaultGrace)
	ready(t, issuer, metav1.ConditionTrue, "KeySetVerified")
}

// A key set is kept only for the source it came from. With an empty cache, as after a restart, a failing fetch
// for a new source clears it at once.
func TestEvaluateFetchedClearsKeysWhenTheSourceChanges(t *testing.T) {
	explicit := func(url string) iamv1alpha1.JWKSSource {
		return iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceExplicitURL, ExplicitURL: url}
	}
	for name, tc := range map[string]struct {
		from, to iamv1alpha1.JWKSSource
		kept     bool
	}{
		"inline to discovery":                {iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceInline, Inline: `{"keys":[` + edKey + `]}`}, iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}, false},
		"an explicit URL to discovery":       {explicit(jwksURL), iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}, false},
		"an explicit URL to another":         {explicit(jwksURL), explicit("https://keys.example.com/other"), false},
		"unchanged, the fetch failing again": {explicit(jwksURL), explicit(jwksURL), true},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := fetchedIssuer()
			issuer.Spec.OIDC.JWKS = tc.from
			EvaluateFetched(issuer, metav1.NewTime(start), success(start), DefaultGrace)
			ready(t, issuer, metav1.ConditionTrue, "KeySetVerified")
			if tc.to != tc.from {
				issuer.Spec.OIDC.JWKS = tc.to
				issuer.Spec.RequiredClaims = map[string]iamv1alpha1.ClaimValue{"env": "prod"}
				issuer.Generation++
				// A pass that finds the cache busy must not use up the change, nor show the new spec beside old keys.
				before := issuer.Status.DeepCopy()
				EvaluateFetched(issuer, metav1.NewTime(start.Add(time.Minute)), &Outcome{Busy: true}, DefaultGrace)
				if !equality.Semantic.DeepEqual(before, &issuer.Status) {
					t.Fatalf("a busy pass changed status: %+v", issuer.Status)
				}
			}
			at := start.Add(time.Hour)
			o := &Outcome{AttemptAt: at, Err: errors.New("connection refused"), Reason: "DiscoveryFailed"}
			EvaluateFetched(issuer, metav1.NewTime(at), o, DefaultGrace)
			if tc.kept {
				ready(t, issuer, metav1.ConditionTrue, "DiscoveryFailed")
				return
			}
			ready(t, issuer, metav1.ConditionFalse, "DiscoveryFailed")
			if issuer.Status.KeySet != "" || issuer.Status.JWKSURI != "" {
				t.Fatalf("keys %q from %q kept after the source changed", issuer.Status.KeySet, issuer.Status.JWKSURI)
			}
		})
	}
}

func TestEvaluateFetchedGateDisableAndBusy(t *testing.T) {
	issuer := fetchedIssuer()
	EvaluateFetched(issuer, metav1.NewTime(start), success(start), DefaultGrace)

	t.Run("nothing known yet leaves Ready as it is", func(t *testing.T) {
		i := issuer.DeepCopy()
		EvaluateFetched(i, metav1.NewTime(start), &Outcome{Busy: true}, DefaultGrace)
		ready(t, i, metav1.ConditionTrue, "KeySetVerified")
	})
	t.Run("a disabled issuer keeps its keys", func(t *testing.T) {
		i := issuer.DeepCopy()
		i.Spec.Disabled, i.Generation = true, i.Generation+1
		EvaluateFetched(i, metav1.NewTime(start.Add(48*time.Hour)), nil, DefaultGrace)
		ready(t, i, metav1.ConditionFalse, "Disabled")
		if i.Status.KeySet != issuer.Status.KeySet || i.Status.JWKSURI != jwksURL {
			t.Fatal("disabling cleared the keys")
		}
	})
	t.Run("a host that isn't a verified Domain is fetched", func(t *testing.T) {
		i := issuer.DeepCopy()
		SetDomainVerified(i, map[string]bool{})
		EvaluateFetched(i, metav1.NewTime(start), success(start), DefaultGrace)
		ready(t, i, metav1.ConditionTrue, "KeySetVerified")
		if i.Status.KeySet == "" || i.Status.JWKSURI != jwksURL {
			t.Fatal("keys withheld for an unverified host")
		}
	})
	t.Run("fetching turned off keeps the keys for the grace, then they go stale", func(t *testing.T) {
		i := issuer.DeepCopy()
		evaluate(i, metav1.NewTime(start.Add(23*time.Hour)), nil, DefaultGrace, false)
		ready(t, i, metav1.ConditionTrue, "KeySetFetchFailed")
		if i.Status.KeySet != issuer.Status.KeySet || !strings.Contains(condition(t, i, "Ready").Message, notFetchingMessage) {
			t.Fatalf("keys %q, message %q", i.Status.KeySet, condition(t, i, "Ready").Message)
		}
		evaluate(i, metav1.NewTime(start.Add(25*time.Hour)), nil, DefaultGrace, false)
		ready(t, i, metav1.ConditionFalse, "KeySetStale")
		if i.Status.KeySet != "" {
			t.Fatal("keys kept past the grace with fetching off")
		}
	})
	t.Run("fetching off, an issuer never fetched gets no keys", func(t *testing.T) {
		i := fetchedIssuer()
		evaluate(i, metav1.NewTime(start), nil, DefaultGrace, false)
		ready(t, i, metav1.ConditionFalse, "KeySourceNotSupported")
		if i.Status.KeySet != "" || i.Status.JWKSURI != "" {
			t.Fatalf("status %+v", i.Status)
		}
	})
	t.Run("a key set with no usable key", func(t *testing.T) {
		i := issuer.DeepCopy()
		o := success(start.Add(time.Hour))
		o.Document = `{"keys":[{"kty":"OKP","crv":"Ed448","kid":"k3","x":"AA"}]}`
		EvaluateFetched(i, metav1.NewTime(start.Add(time.Hour)), o, DefaultGrace)
		ready(t, i, metav1.ConditionFalse, "NoUsableKeys")
	})
	t.Run("an unknown error's text is never shown", func(t *testing.T) {
		i := fetchedIssuer()
		o := &Outcome{AttemptAt: start, Err: errors.New(strings.Repeat("x", 10<<10)), Reason: "KeySetFetchFailed"}
		EvaluateFetched(i, metav1.NewTime(start), o, DefaultGrace)
		if m := condition(t, i, "Ready").Message; m != unreachableMessage {
			t.Fatalf("a message of %d bytes: %.80q", len(m), m)
		}
	})
}

// Reconcile fetches for a verified issuer, writes status once, and writes nothing more while the cache is fresh.
func TestReconcileFetchesWhetherOrNotTheHostIsVerified(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	issuer := inlineIssuer("")
	issuer.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceDiscovery}
	verified := true
	writes := 0
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(issuer).WithStatusSubresource(issuer).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if u, ok := list.(*unstructured.UnstructuredList); ok && u.GroupVersionKind().Kind == "DomainList" {
					if verified {
						u.Items = []unstructured.Unstructured{*domain("idp", "idp.example.com", map[string]any{"type": "Verified", "status": "True"})}
					}
					return nil
				}
				return c.List(ctx, list, opts...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				writes++
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
		}).Build()
	f := newFakeFetcher()
	keys, clock := testCache(f, 0)
	// The controller judges a key set's age on the cache's clock, as a running process has one clock.
	c := &Controller{mgr: oneCluster{cl: cl}, Keys: keys, Fetch: true, Now: func() time.Time { return *clock }}
	req := mcreconcile.Request{Request: reconcile.Request{NamespacedName: client.ObjectKey{Name: issuer.Name}}}
	get := func() *iamv1alpha1.WorkloadIdentityIssuer {
		got := &iamv1alpha1.WorkloadIdentityIssuer{}
		if err := cl.Get(context.Background(), client.ObjectKey{Name: issuer.Name}, got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	result, err := c.Reconcile(context.Background(), req)
	if err != nil || result.RequeueAfter != recheckInterval {
		t.Fatalf("Reconcile: %v, requeue %s", err, result.RequeueAfter)
	}
	got := get()
	ready(t, got, metav1.ConditionTrue, "KeySetVerified")
	if got.Status.JWKSURI != jwksURL || got.Status.LastAttemptTime == nil || writes != 1 {
		t.Fatalf("status %+v after %d write(s)", got.Status, writes)
	}
	if _, err := c.Reconcile(context.Background(), req); err != nil || writes != 1 {
		t.Fatalf("a second reconcile on a fresh cache: %v, %d write(s); want none", err, writes)
	}

	// A host's Domain is information for consumers, not a gate: an issuer whose host is no longer verified keeps
	// its fetched keys.
	verified = false
	if _, err := c.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	ready(t, get(), metav1.ConditionTrue, "KeySetVerified")

	// With fetching off, nothing is fetched at all. Its cache is empty, so any lookup would fetch.
	emptyKeys, _ := testCache(f, 0)
	off := &Controller{mgr: oneCluster{cl: cl}, Keys: emptyKeys, Now: func() time.Time { return *clock }}
	before := f.count(jwksURL) + f.count("https://idp.example.com")
	if _, err := off.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if after := f.count(jwksURL) + f.count("https://idp.example.com"); after != before {
		t.Fatalf("%d fetch(es) with fetching off", after-before)
	}
	// Within the grace, fetching off keeps the keys fetched before.
	ready(t, get(), metav1.ConditionTrue, "KeySetFetchFailed")
}

func fetchMessage(err error) string {
	_, message := describeFailure(err)
	return message
}

// Ready's message never carries what a resolver or a dial said: internal addresses, the cluster's DNS server, the
// pod's own address, or whether an internal name exists. The fetch package's own errors still show.
func TestFetchMessageLeaksNoAddress(t *testing.T) {
	wrap := func(err error) error { return &url.Error{Op: "Get", URL: "https://idp.example.com/keys", Err: err} }
	leaks := map[string]error{
		"a refused address": wrap(&fetch.RefusedAddressError{Host: "idp.example.com", Addr: netip.MustParseAddr("10.0.250.53")}),
		"a refused dial": wrap(&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("10.0.250.53"), Port: 443},
			Err: errors.New("connect: connection refused")}),
		"a name that doesn't resolve": wrap(&net.DNSError{Err: "no such host", Name: "milo-apiserver.milo-system.svc",
			Server: "10.0.0.10:53", IsNotFound: true}),
		"a reset read": wrap(&net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("10.244.0.7"), Port: 40000},
			Addr: &net.TCPAddr{IP: net.ParseIP("203.0.114.7"), Port: 443}, Err: errors.New("connection reset by peer")}),
		"an unknown error": errors.New("something about 10.1.2.3 and kube-dns"),
	}
	for name, err := range leaks {
		m := fetchMessage(err)
		if strings.Contains(m, "10.") || strings.Contains(m, "svc") || strings.Contains(m, "kube-dns") || m != unreachableMessage {
			t.Errorf("%s: %q", name, m)
		}
	}
	timeout := wrap(&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("203.0.114.7"), Port: 443}, Err: timeoutErr{}})
	if m := fetchMessage(timeout); m != timeoutMessage {
		t.Errorf("a timeout: %q", m)
	}
	shown := map[string]error{
		"404":                    &fetch.StatusError{Code: 404},
		"names another issuer":   &fetch.Failure{Kind: fetch.ErrIssuerMismatch},
		"HTTP 302":               &fetch.Failure{Kind: fetch.ErrRedirect, Detail: "HTTP 302"},
		"more than 32768 bytes":  &fetch.Failure{Kind: fetch.ErrTooLarge, Detail: "more than 32768 bytes"},
		"not an object":          &fetch.Failure{Kind: fetch.ErrJSON, Detail: "not an object"},
		"not an https URL on po": &fetch.Failure{Kind: fetch.ErrURL},
	}
	for want, err := range shown {
		// Whatever wraps a refusal is dropped, since it can be anyone's text.
		for _, err := range []error{err, fmt.Errorf("the wrapper's text: %w", err)} {
			if m := fetchMessage(err); !strings.Contains(m, want) || strings.Contains(m, "wrapper") {
				t.Errorf("%q: %q", want, m)
			}
		}
	}
	// A kind without the typed error around it is no refusal of the fetch package's, so its text isn't trusted.
	if m := fetchMessage(fmt.Errorf("%w: the wrapper's text", fetch.ErrJSON)); m != unreachableMessage {
		t.Errorf("a bare kind: %q", m)
	}
}

// A TLS failure that isn't the certificate's (an alert, a protocol version the server refuses, a server that doesn't
// speak TLS) gets its own fixed phrase, not "no public address".
func TestFetchMessageNamesATLSFailure(t *testing.T) {
	wrap := func(err error) error { return &url.Error{Op: "Get", URL: "https://idp.example.com/keys", Err: err} }
	for name, err := range map[string]error{
		"an alert from the server": wrap(&net.OpError{Op: "remote error", Err: tls.AlertError(70)}),
		"a plain-text server":      wrap(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}),
		"an old protocol version":  wrap(errors.New("tls: server selected unsupported protocol version 302")),
	} {
		if m := fetchMessage(err); m != tlsMessage {
			t.Errorf("%s: %q; want %q", name, m, tlsMessage)
		}
	}
	certificate := wrap(&tls.CertificateVerificationError{Err: errors.New("x509: certificate is valid for other.example.com")})
	if m := fetchMessage(certificate); m != certificateMessage {
		t.Errorf("a certificate for another host: %q", m)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// The gate: fetching on, keys from a URL, enabled and not being deleted; a verified Domain plays no part.
func TestFetchPermitted(t *testing.T) {
	now := metav1.NewTime(start)
	cases := []struct {
		name     string
		edit     func(*iamv1alpha1.WorkloadIdentityIssuer)
		fetching bool
		want     bool
	}{
		{"discovery, fetching on", func(*iamv1alpha1.WorkloadIdentityIssuer) {}, true, true},
		{"an explicit URL, fetching on", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceExplicitURL, ExplicitURL: jwksURL}
		}, true, true},
		{"a host that isn't a verified Domain", func(i *iamv1alpha1.WorkloadIdentityIssuer) { SetDomainVerified(i, nil) }, true, true},
		{"fetching off", func(*iamv1alpha1.WorkloadIdentityIssuer) {}, false, false},
		{"disabled", func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.Spec.Disabled = true }, true, false},
		{"being deleted", func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.DeletionTimestamp = &now }, true, false},
		{"an inline key set", func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceInline, Inline: `{"keys":[]}`}
		}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := fetchedIssuer()
			tc.edit(i)
			if got := FetchPermitted(i, tc.fetching); got != tc.want {
				t.Fatalf("FetchPermitted = %v, want %v", got, tc.want)
			}
		})
	}
}

// A pass that learns nothing new (every slot taken, the host's limit reached, or the cache's earlier answer) keeps the
// keys within the grace and clears them past it, as a failing fetch would.
func TestEvaluateExpiresDeferredKeys(t *testing.T) {
	published := func() *iamv1alpha1.WorkloadIdentityIssuer {
		issuer := fetchedIssuer()
		EvaluateFetched(issuer, metav1.NewTime(start), success(start), DefaultGrace)
		return issuer
	}
	late, early := start.Add(DefaultGrace+time.Minute), start.Add(DefaultGrace-time.Minute)
	for _, tc := range []struct {
		name    string
		outcome *Outcome
	}{
		{"no fetch could run", &Outcome{Busy: true}},
		{"the cache's earlier answer", success(start)},
		{"nothing known", nil},
	} {
		issuer := published()
		EvaluateFetched(issuer, metav1.NewTime(early), tc.outcome, DefaultGrace)
		if issuer.Status.KeySet == "" {
			t.Errorf("%s, within the grace: the keys were cleared", tc.name)
		}
		issuer = published()
		EvaluateFetched(issuer, metav1.NewTime(late), tc.outcome, DefaultGrace)
		if c := condition(t, issuer, "Ready"); c.Reason != "KeySetStale" && c.Reason != "KeySetFetchFailed" || issuer.Status.KeySet != "" {
			t.Errorf("%s, past the grace: Ready %s %s, keySet %q; want no keys", tc.name, c.Status, c.Reason, issuer.Status.KeySet)
		}
	}
}

// A spec edit that waits for its first fetch can't keep the old source's keys past their grace.
func TestAPendingEditCannotKeepExpiredKeys(t *testing.T) {
	issuer := fetchedIssuer()
	issuer.Generation = 1
	issuer.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceExplicitURL, ExplicitURL: jwksURL}
	EvaluateFetched(issuer, metav1.NewTime(start), success(start), DefaultGrace)
	issuer.Generation = 2
	issuer.Spec.OIDC.JWKS.ExplicitURL = "https://keys.example.com/b"
	issuer.Spec.RequiredClaims = map[string]iamv1alpha1.ClaimValue{"tenant_id": "acme"}

	EvaluateFetched(issuer, metav1.NewTime(start.Add(DefaultGrace-time.Second)), nil, DefaultGrace)
	ready(t, issuer, metav1.ConditionTrue, "KeySetVerified")
	for _, at := range []time.Duration{DefaultGrace + time.Second, DefaultGrace + 2*time.Second} {
		EvaluateFetched(issuer, metav1.NewTime(start.Add(at)), nil, DefaultGrace)
		ready(t, issuer, metav1.ConditionFalse, "KeySetStale")
		if issuer.Status.KeySet != "" || issuer.Status.ObservedGeneration != 1 || len(issuer.Status.RequiredClaims) != 0 {
			t.Fatalf("past the grace: keySet %q, observedGeneration %d, requiredClaims %v; want no keys and the old spec's status",
				issuer.Status.KeySet, issuer.Status.ObservedGeneration, issuer.Status.RequiredClaims)
		}
	}
}

// An edit that leaves the key source alone keeps the fetched keys while fetches fail or fetching is off; a new source
// clears them at once.
func TestAnEditToSomethingElseKeepsFetchedKeys(t *testing.T) {
	failing := &Outcome{AttemptAt: start.Add(time.Hour), Err: errors.New("dial"), Reason: "KeySetFetchFailed"}
	for _, fetching := range []bool{true, false} {
		issuer := fetchedIssuer()
		EvaluateFetched(issuer, metav1.NewTime(start), success(start), DefaultGrace)
		issuer.Generation++
		issuer.Spec.MaxTokenLifetime = &metav1.Duration{Duration: 10 * time.Minute}
		evaluate(issuer, metav1.NewTime(start.Add(time.Hour)), failing, DefaultGrace, fetching)
		if issuer.Status.KeySet == "" {
			t.Fatalf("fetching %v: a new maxTokenLifetime cleared the keys", fetching)
		}
		issuer.Generation++
		issuer.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceExplicitURL, ExplicitURL: "https://keys.example.com/other"}
		evaluate(issuer, metav1.NewTime(start.Add(2*time.Hour)), failing, DefaultGrace, fetching)
		if issuer.Status.KeySet != "" || issuer.Status.KeySetSource != "" {
			t.Fatalf("fetching %v: keys kept across a new source", fetching)
		}
	}
}

// An issuer counts as having keys, for the cache's reserve, only while its status holds usable keys fetched from the
// source its spec names now; the key set's URL comes back, so only that URL's fetch uses the reserve.
func TestHeldJWKSURI(t *testing.T) {
	type edit = func(*iamv1alpha1.WorkloadIdentityIssuer)
	withKeys := func(i *iamv1alpha1.WorkloadIdentityIssuer) {
		i.Status.JWKSURI, i.Status.KeySetSource, i.Status.KeySet = jwksURL, i.Spec.OIDC.JWKS.Source, `{"keys":[`+edKey+`]}`
	}
	explicit := func(u string) edit {
		return func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceExplicitURL, ExplicitURL: u}
		}
	}
	cases := []struct {
		name  string
		edits []edit
		want  string
	}{
		{"discovery, with keys from it", []edit{withKeys}, jwksURL},
		{"an explicit URL, with keys from it", []edit{explicit(jwksURL), withKeys}, jwksURL},
		{"an explicit URL edited to another", []edit{explicit(jwksURL), withKeys, explicit("https://keys.example.com/other")}, ""},
		{"discovery edited to an explicit URL", []edit{withKeys, explicit(jwksURL)}, ""},
		{"no keys yet", nil, ""},
		{"no usable keys", []edit{withKeys, func(i *iamv1alpha1.WorkloadIdentityIssuer) { i.Status.KeySet = emptyKeySet }}, ""},
		{"an inline key set", []edit{func(i *iamv1alpha1.WorkloadIdentityIssuer) {
			i.Spec.OIDC.JWKS = iamv1alpha1.JWKSSource{Source: iamv1alpha1.JWKSSourceInline, Inline: `{"keys":[` + edKey + `]}`}
			i.Status.KeySet = `{"keys":[` + edKey + `]}`
		}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := fetchedIssuer()
			for _, e := range tc.edits {
				e(i)
			}
			if got := heldJWKSURI(i); got != tc.want {
				t.Fatalf("heldJWKSURI = %q, want %q", got, tc.want)
			}
		})
	}
}
