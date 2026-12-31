package keyset

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"go.miloapis.com/auth-provider-zitadel/internal/workloadidentity/fetch"
	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// marker is text only a server, a URL or a resolver supplies in these tests.
const marker = "remotetext7f3a"

// buffer is a bytes.Buffer several goroutines may write to.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// captureLogs collects what the cache logs and what anything writes to Go's standard logger.
func captureLogs(t *testing.T) (fetches, standard *buffer) {
	t.Helper()
	fetches, standard = &buffer{}, &buffer{}
	previous, output := fetchLog, log.Writer()
	fetchLog = funcr.NewJSON(func(line string) { _, _ = fetches.Write([]byte(line + "\n")) }, funcr.Options{})
	log.SetOutput(standard)
	t.Cleanup(func() { fetchLog = previous; log.SetOutput(output) })
	return fetches, standard
}

// rawServer answers each request with the bytes answer gives for its path, over TLS with a certificate for names. The
// bytes are sent as they are, so they needn't be HTTP. It returns a fetcher that reaches it at every hostname.
func rawServer(t *testing.T, answer func(path string) string, names ...string) *fetch.Fetcher {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if req, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					_, _ = conn.Write([]byte(answer(req.URL.Path)))
				}
			}()
		}
	}()
	return &fetch.Fetcher{RootCAs: pool, Dialer: &fetch.Dialer{
		Allow:    fetch.NewAllow(),
		Resolver: answers("203.0.114.1"),
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
		},
	}}
}

type resolverFunc func(host string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return f(host)
}

// answers resolves every host to address.
func answers(address string) resolverFunc {
	return func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(address)}, nil }
}

func reply(status, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
}

// remoteCase plants text at one place a URL, a server or a resolver controls.
type remoteCase struct {
	name string
	// text is what must show nowhere; marker when empty.
	text string
	// host is the issuer's, idp.example.com when empty, and path extends its URL; jwks is the document's jwks_uri,
	// https://idp.example.com/keys when empty.
	host, path, jwks string
	// document and keys are whole responses; empty means a good one.
	document, keys string
	// names are the server certificate's; when empty, every host the cases use.
	names []string
	// resolve, when set, answers every lookup.
	resolve resolverFunc
	// stage and category are the log line's; no line is expected when stage is empty.
	stage, category string
}

func remoteCases() []remoteCase {
	key := func(extra string) string {
		return reply("200 OK", `{"keys":[`+strings.TrimSuffix(edKey, "}")+extra+`}]}`)
	}
	ok := func(body string) string { return reply("200 OK", body) }
	notHTTP := "HTTP/1.1 200 OK\r\n" + marker + "\r\n\r\n"
	noSuchHost := func(host string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, Server: "10.0.0.10:53", IsNotFound: true}
	}
	twice := `"` + marker + `":1,"` + marker + `":2`
	discovery := []remoteCase{
		{name: "the issuer's path", path: "/" + marker, document: reply("404 Not Found", ""),
			category: "http_status"},
		{name: "the issuer's host", host: marker + ".example.net", document: reply("404 Not Found", ""),
			category: "http_status"},
		{name: "another issuer", document: ok(`{"issuer":"https://` + marker + `.example.com"}`), category: "issuer_mismatch"},
		{name: "a jwks_uri over http", jwks: "http://idp.example.com/" + marker, category: "url_refused"},
		{name: "a jwks_uri with user information", jwks: "https://" + marker + "@idp.example.com/", category: "url_refused"},
		{name: "a jwks_uri that is no URL", jwks: "https://%zz" + marker, category: "url_refused"},
		{name: "a jwks_uri's port", text: "48213", jwks: "https://idp.example.com:48213/", category: "url_refused"},
		{name: "a repeated member", document: ok("{" + twice + "}"), category: "not_json"},
		{name: "a status line that isn't HTTP", document: marker + "\r\n\r\n", category: "other"},
		{name: "a header that isn't one", document: notHTTP, category: "other"},
		{name: "a declared length", text: "987654321", document: "HTTP/1.1 200 OK\r\nContent-Length: 987654321\r\n\r\n",
			category: "too_large"},
		{name: "a certificate's names", names: []string{marker + ".example.org"}, category: "certificate"},
		{name: "a resolver's address", text: "10.0.0.10", resolve: noSuchHost, category: "dns"},
		{name: "a private address", text: "10.0.250.53", resolve: answers("10.0.250.53"), category: "address_refused"},
	}
	keys := []remoteCase{
		{name: "a jwks_uri's host", jwks: "https://" + marker + ".example.net/keys",
			keys: reply("500 Internal Server Error", ""), category: "http_status"},
		{name: "a jwks_uri's query", jwks: "https://idp.example.com/keys?token=" + marker,
			keys: reply("500 Internal Server Error", ""), category: "http_status"},
		{name: "a repeated member beside the keys", keys: ok("{" + twice + `,"keys":[]}`), category: "not_json"},
	}
	for i := range discovery {
		discovery[i].stage = "discovery"
	}
	for i := range keys {
		keys[i].stage = "keys"
	}
	return slices.Concat(discovery, keys, []remoteCase{
		{name: "a member close to keys", text: "KEYS", keys: ok(`{"keys":[],"KEYS":[]}`)},
		{name: "a key's alg", keys: key(`,"alg":"` + marker + `"`)},
		{name: "a key's repeated member", keys: key("," + twice)},
		{name: "a private key's kid", keys: ok(`{"keys":[{"kid":"` + marker + `","kty":"OKP","d":"AA"}]}`)},
		{name: "a member that looks like kid", text: "KID", keys: key(`,"KID":"k2"`)},
		{name: "a malformed key's kid", keys: ok(`{"keys":[{"kid":"` + marker + `","kty":7}]}`)},
	})
}

// start returns the cache a case's issuer reads, and its source.
func (rc remoteCase) start(t *testing.T) (*Cache, *time.Time, Source) {
	t.Helper()
	host, names := rc.host, rc.names
	if host == "" {
		host = "idp.example.com"
	}
	if len(names) == 0 {
		names = []string{"idp.example.com", "*.example.net"}
	}
	issuer := "https://" + host + rc.path
	f := rawServer(t, func(path string) string {
		if strings.HasSuffix(path, "/.well-known/openid-configuration") {
			if rc.document != "" {
				return rc.document
			}
			jwks := rc.jwks
			if jwks == "" {
				jwks = "https://idp.example.com/keys"
			}
			return reply("200 OK", fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, issuer, jwks))
		}
		if rc.keys != "" {
			return rc.keys
		}
		return reply("200 OK", `{"keys":[`+edKey+`]}`)
	}, names...)
	if rc.resolve != nil {
		f.Dialer.Resolver = rc.resolve
	}
	c, now := testCache(f, 0)
	return c, now, Source{IssuerURI: issuer}
}

// shown is everything the issuer's owner can read of a fetch: status, without the three fields that are the URLs in use
// and the published keys by design.
func shown(t *testing.T, issuer *iamv1alpha1.WorkloadIdentityIssuer) string {
	t.Helper()
	status := issuer.Status.DeepCopy()
	status.Issuer, status.JWKSURI, status.KeySet = "", "", ""
	out, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Nothing a URL, a server or a resolver supplies reaches status or a log, at any point of a failure's life.
func TestNoRemoteTextIsShownOrLogged(t *testing.T) {
	for _, rc := range remoteCases() {
		t.Run(rc.name, func(t *testing.T) {
			text := rc.text
			if text == "" {
				text = marker
			}
			fetches, standard := captureLogs(t)
			c, now, src := rc.start(t)
			check := func(state string, issuer *iamv1alpha1.WorkloadIdentityIssuer) {
				t.Helper()
				if s := shown(t, issuer); strings.Contains(s, text) {
					t.Errorf("LEAK in status, %s: %s", state, s)
				}
			}
			obtain := func() *Outcome { o := c.Obtain(context.Background(), "project", src); return &o }
			newIssuer := func() *iamv1alpha1.WorkloadIdentityIssuer {
				i := fetchedIssuer()
				i.Spec.OIDC.IssuerURI = src.IssuerURI
				return i
			}

			fresh := newIssuer()
			EvaluateFetched(fresh, metav1.NewTime(start), obtain(), DefaultGrace)
			check("first failure", fresh)
			EvaluateFetched(fresh, metav1.NewTime(start), obtain(), DefaultGrace)
			check("read again from the cache", fresh)

			held := newIssuer()
			EvaluateFetched(held, metav1.NewTime(start), success(start), DefaultGrace)
			for state, after := range map[string]time.Duration{
				"keys kept for the grace": time.Hour,
				"keys gone stale":         25 * time.Hour,
			} {
				i := held.DeepCopy()
				*now = start.Add(after)
				EvaluateFetched(i, metav1.NewTime(*now), obtain(), DefaultGrace)
				check(state, i)
			}
			edited := held.DeepCopy()
			edited.Generation++
			EvaluateFetched(edited, metav1.NewTime(*now), obtain(), DefaultGrace)
			check("the spec changed", edited)
			evaluate(edited, metav1.NewTime(*now), nil, DefaultGrace, false)
			check("fetching turned off", edited)

			if rc.stage != "" && fetches.String() == "" {
				t.Fatal("no failure was logged, so this proves nothing about the log")
			}
			if s := fetches.String(); strings.Contains(s, text) {
				t.Errorf("LEAK in the log: %s", s)
			}
			if s := standard.String(); strings.Contains(s, text) {
				t.Errorf("LEAK in the standard log: %s", s)
			}
		})
	}
}

// What a panic says may quote the document it was reading.
func TestAPanicsTextIsNotLogged(t *testing.T) {
	fetches, _ := captureLogs(t)
	f := newFakeFetcher()
	f.keySet = func(string) (fetch.Result, error) { panic(errors.New(marker)) }
	c, _ := testCache(f, 0)
	o := c.Obtain(context.Background(), "project", discovered)
	issuer := fetchedIssuer()
	EvaluateFetched(issuer, metav1.NewTime(start), &o, DefaultGrace)
	if s := shown(t, issuer); strings.Contains(s, marker) {
		t.Errorf("LEAK in status: %s", s)
	}
	if s := fetches.String(); s == "" || strings.Contains(s, marker) {
		t.Errorf("LEAK in the log, or nothing logged: %q", s)
	}
}

// A message written before, by an earlier version, stays only while nothing new is known of the key set.
func TestAnEarlierMessageGoesWithTheFirstNews(t *testing.T) {
	old := fetchedIssuer()
	EvaluateFetched(old, metav1.NewTime(start), success(start), DefaultGrace)
	setCondition(old, iamv1alpha1.WorkloadIdentityIssuerReadyCondition, true,
		iamv1alpha1.WorkloadIdentityIssuerKeySetFetchFailedReason, marker)
	now := metav1.NewTime(start.Add(time.Hour))
	for name, tc := range map[string]struct {
		outcome  *Outcome
		fetching bool
		stays    bool
	}{
		"no fetch slot was free": {&Outcome{Busy: true}, true, true},
		"the fetch fails":        {failure(now.Time, start, "KeySetFetchFailed"), true, false},
		"the fetch succeeds":     {success(now.Time), true, false},
		"fetching is off":        {nil, false, false},
	} {
		i := old.DeepCopy()
		evaluate(i, now, tc.outcome, DefaultGrace, tc.fetching)
		if got := strings.Contains(condition(t, i, "Ready").Message, marker); got != tc.stays {
			t.Errorf("%s: the earlier message stays: %v, want %v", name, got, tc.stays)
		}
	}
}
