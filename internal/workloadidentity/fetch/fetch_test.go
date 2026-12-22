package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// site stands in for the internet: each host resolves to a public-looking address, and dialing that address on port
// 443 connects to the host's test server. Nothing in these tests leaves the machine.
type site struct {
	t       *testing.T
	mu      sync.Mutex
	ips     map[string]string
	servers map[string]*httptest.Server
	dialed  []string
	pool    *x509.CertPool
}

func newSite(t *testing.T, servers map[string]*httptest.Server) *site {
	t.Helper()
	s := &site{t: t, ips: map[string]string{}, servers: map[string]*httptest.Server{}, pool: x509.NewCertPool()}
	n := 0
	for host, srv := range servers {
		n++
		ip := fmt.Sprintf("203.0.114.%d", n)
		s.ips[host], s.servers[ip] = ip, srv
		s.pool.AddCert(srv.Certificate())
	}
	return s
}

// serve starts a TLS test server; its certificate covers example.com and *.example.com.
func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// serveTLS starts a TLS test server with its own TLS settings.
func serveTLS(t *testing.T, h http.HandlerFunc, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func (s *site) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ip, ok := s.ips[host]
	if !ok {
		return nil, fmt.Errorf("no such host %s", host)
	}
	return []netip.Addr{netip.MustParseAddr(ip)}, nil
}

func (s *site) dial(ctx context.Context, _, address string) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, address)
	s.mu.Unlock()
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		s.t.Errorf("dialed %s, want a checked address on port 443", address)
	}
	srv, ok := s.servers[host]
	if !ok {
		return nil, fmt.Errorf("nothing listens at %s", address)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
}

func (s *site) dials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.dialed)
}

func (s *site) fetcher() *Fetcher {
	return &Fetcher{Dialer: &Dialer{Resolver: s, Dial: s.dial, Allow: NewAllow()}, RootCAs: s.pool, UserAgent: "test-agent/1"}
}

const keySet = `{"keys":[]}`

func respond(contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		_, _ = w.Write([]byte(body))
	}
}

func oneSite(t *testing.T, h http.HandlerFunc) *site {
	t.Helper()
	return newSite(t, map[string]*httptest.Server{"idp.example.com": serve(t, h)})
}

const keysURL = "https://idp.example.com/keys"

// Row 1: https on port 443, a DNS host, no user information or fragment; checked before any dial.
func TestGetRefusesURLsBeforeDialing(t *testing.T) {
	s := oneSite(t, respond("application/json", keySet))
	for _, u := range []string{
		"http://idp.example.com/keys",
		"https://idp.example.com:8443/keys",
		"HTTPS://idp.example.com/keys",
		"https://user@idp.example.com/keys",
		"https://idp.example.com/keys#",
		"https://idp.example.com/keys#kid",
		"https://203.0.114.1/keys",
		"https://[2606:4700::1]/keys",
		"https:///keys",
		"idp.example.com/keys",
		"",
	} {
		if _, err := s.fetcher().Get(context.Background(), u, KeySetLimit, ""); !errors.Is(err, ErrURL) {
			t.Errorf("%q: err = %v, want ErrURL", u, err)
		}
	}
	if s.dials() != 0 {
		t.Fatalf("dialed %d times for refused URLs", s.dials())
	}
	for _, u := range []string{keysURL, "https://idp.example.com:443/keys", "https://idp.example.com/keys?tenant=a"} {
		if _, err := s.fetcher().Get(context.Background(), u, KeySetLimit, ""); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
}

// Row 2: the address guard applies to every fetch.
func TestGetRefusesAPrivateAnswer(t *testing.T) {
	r := &stubResolver{answers: [][]string{{"127.0.0.1"}}}
	d := &recordingDial{}
	f := &Fetcher{Dialer: &Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}}
	_, err := f.Get(context.Background(), keysURL, KeySetLimit, "")
	var refused *RefusedAddressError
	if !errors.As(err, &refused) || refused.Addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("err = %v, want a refusal naming 127.0.0.1", err)
	}
	if len(d.dialed) != 0 {
		t.Fatalf("dialed %v", d.dialed)
	}
}

// Row 3: no redirect is followed.
func TestGetNeverFollowsARedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(keySet))
	})
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			redirecting := serve(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://keys.example.com/keys", code)
			})
			s := newSite(t, map[string]*httptest.Server{"idp.example.com": redirecting, "keys.example.com": other})
			if _, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, ""); !errors.Is(err, ErrRedirect) {
				t.Fatalf("err = %v, want ErrRedirect", err)
			}
		})
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the redirect's target saw %d request(s)", n)
	}
}

// Row 4: TLS 1.2 or later, verified against the roots, with the URL's host as the name.
func TestGetTLS(t *testing.T) {
	t.Run("an untrusted certificate", func(t *testing.T) {
		s := oneSite(t, respond("application/json", keySet))
		f := s.fetcher()
		f.RootCAs = x509.NewCertPool()
		_, err := f.Get(context.Background(), keysURL, KeySetLimit, "")
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Fatalf("err = %v, want an unknown authority", err)
		}
	})
	t.Run("a certificate for another name", func(t *testing.T) {
		s := newSite(t, map[string]*httptest.Server{"idp.example.org": serve(t, respond("application/json", keySet))})
		_, err := s.fetcher().Get(context.Background(), "https://idp.example.org/keys", KeySetLimit, "")
		var hostname x509.HostnameError
		if !errors.As(err, &hostname) {
			t.Fatalf("err = %v, want a hostname mismatch", err)
		}
	})
	t.Run("TLS 1.1 at most", func(t *testing.T) {
		srv := serveTLS(t, respond("application/json", keySet), &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
		s := newSite(t, map[string]*httptest.Server{"idp.example.com": srv})
		if _, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, ""); err == nil || s.dials() != 1 {
			t.Fatalf("err = %v after %d dial(s), want a refused handshake", err, s.dials())
		}
	})
	t.Run("the URL's host is the SNI", func(t *testing.T) {
		var sni atomic.Value
		srv := serveTLS(t, respond("application/json", keySet), &tls.Config{
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				sni.Store(h.ServerName)
				return nil, nil
			},
		})
		s := newSite(t, map[string]*httptest.Server{"idp.example.com": srv})
		if _, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, ""); err != nil {
			t.Fatal(err)
		}
		if got, _ := sni.Load().(string); got != "idp.example.com" {
			t.Fatalf("SNI %q, want idp.example.com", got)
		}
	})
}

// Row 5: bodies are capped, and a stalled body fails at the deadline.
func TestGetLimits(t *testing.T) {
	for name, limit := range map[string]int64{"discovery": DiscoveryLimit, "key set": KeySetLimit} {
		t.Run(name, func(t *testing.T) {
			size := int(limit)
			s := oneSite(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("over") != "" {
					size++
				}
				_, _ = w.Write(bytes.Repeat([]byte(" "), size))
			})
			if r, err := s.fetcher().Get(context.Background(), keysURL, limit, ""); err != nil || len(r.Body) != int(limit) {
				t.Fatalf("at the limit: %d bytes, err %v", len(r.Body), err)
			}
			if _, err := s.fetcher().Get(context.Background(), keysURL+"?over=1", limit, ""); !errors.Is(err, ErrTooLarge) {
				t.Fatalf("one byte over: err = %v, want ErrTooLarge", err)
			}
		})
	}
	t.Run("a stalled body", func(t *testing.T) {
		s := oneSite(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[`))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		f := s.fetcher()
		f.Timeout = 300 * time.Millisecond
		start := time.Now()
		_, err := f.Get(context.Background(), keysURL, KeySetLimit, "")
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("err = %v, want a timeout", err)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("took %s", took)
		}
	})
}

// Row 6: the body decides, not the declared type.
func TestKeySetContent(t *testing.T) {
	for _, ct := range []string{"application/json", "application/jwk-set+json", "text/plain", "binary/octet-stream", ""} {
		s := oneSite(t, respond(ct, keySet))
		if r, err := s.fetcher().KeySet(context.Background(), keysURL, ""); err != nil || string(r.Body) != keySet {
			t.Errorf("type %q: body %q, err %v", ct, r.Body, err)
		}
	}
	for name, body := range map[string]string{
		"not JSON":          "keys",
		"empty":             "",
		"an array":          "[]",
		"no keys":           "{}",
		"keys not an array": `{"keys":{}}`,
		"duplicate members": `{"keys":[],"keys":[]}`,
		"a second document": keySet + " {}",
		"trailing data":     keySet + "x",
		"invalid UTF-8":     "{\"keys\":[],\"x\":\"\xff\"}",
	} {
		s := oneSite(t, respond("application/json", body))
		if _, err := s.fetcher().KeySet(context.Background(), keysURL, ""); !errors.Is(err, ErrJSON) {
			t.Errorf("%s: err = %v, want ErrJSON", name, err)
		}
	}
}

// Row 7: a plain GET, with no cookies or credentials, the fixed User-Agent, and an inflated body capped.
func TestGetSendsAPlainGET(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	s := oneSite(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "1"})
		_, _ = w.Write([]byte(keySet))
	})
	f := s.fetcher()
	for range 2 {
		if _, err := f.Get(context.Background(), keysURL, KeySetLimit, ""); err != nil {
			t.Fatal(err)
		}
	}
	f.UserAgent = ""
	if _, err := f.Get(context.Background(), keysURL, KeySetLimit, ""); err != nil {
		t.Fatal(err)
	}
	for i, r := range seen {
		if r.Method != http.MethodGet || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("request %d: %s, Cookie %q, Authorization %q", i, r.Method, r.Header.Get("Cookie"), r.Header.Get("Authorization"))
		}
	}
	if len(seen) != 3 {
		t.Fatalf("%d requests, want 3", len(seen))
	}
	if seen[0].UserAgent() != "test-agent/1" || seen[2].UserAgent() != DefaultUserAgent {
		t.Fatalf("User-Agents %q and %q, want test-agent/1 and the default", seen[0].UserAgent(), seen[2].UserAgent())
	}
}

func TestGetCapsAnInflatedBody(t *testing.T) {
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write([]byte(`{"keys":[` + strings.Repeat(" ", 1<<20) + `]}`))
	_ = z.Close()
	s := oneSite(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	})
	if compressed.Len() > KeySetLimit {
		t.Fatalf("the compressed body is %d bytes, want it under the limit", compressed.Len())
	}
	if _, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, ""); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

// Row 8: no proxy, whatever the environment says.
func TestFetcherUsesNoProxy(t *testing.T) {
	if (&Fetcher{}).transport().Proxy != nil {
		t.Fatal("the transport has a Proxy function")
	}
	var proxied atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			proxied.Add(1)
			_ = c.Close()
		}
	}()
	t.Setenv("HTTPS_PROXY", "http://"+ln.Addr().String())
	t.Setenv("https_proxy", "http://"+ln.Addr().String())
	s := oneSite(t, respond("application/json", keySet))
	if _, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, ""); err != nil {
		t.Fatal(err)
	}
	if n := proxied.Load(); n != 0 {
		t.Fatalf("the proxy saw %d connection(s)", n)
	}
}

// Row 9: max-age and the ETag are returned, and a 304 to If-None-Match is NotModified.
func TestGetCaching(t *testing.T) {
	const tag = `"v1"`
	var conditional atomic.Value
	s := oneSite(t, func(w http.ResponseWriter, r *http.Request) {
		conditional.Store(r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
		_, _ = w.Write([]byte(keySet))
	})
	f := s.fetcher()
	r, err := f.Get(context.Background(), keysURL, KeySetLimit, "")
	if err != nil || r.MaxAge != time.Hour || r.ETag != tag || r.NotModified || string(r.Body) != keySet {
		t.Fatalf("first: %+v, %v", r, err)
	}
	r, err = f.Get(context.Background(), keysURL, KeySetLimit, r.ETag)
	if err != nil || !r.NotModified || r.Body != nil || r.ETag != tag || conditional.Load() != tag {
		t.Fatalf("second: %+v, %v (If-None-Match %v)", r, err, conditional.Load())
	}
	for header, want := range map[string]time.Duration{
		"":                     0,
		"max-age=60":           time.Minute,
		"no-cache, max-age=90": 90 * time.Second,
		"Max-Age=120":          2 * time.Minute,
		"max-age=abc":          0,
		"max-age=-5":           0,
		"s-maxage=600":         0,
	} {
		if got := maxAge(http.Header{"Cache-Control": {header}}); got != want {
			t.Errorf("Cache-Control %q: %s, want %s", header, got, want)
		}
	}
}

// Row 10: an unexpected status is ErrStatus with its code; an empty 200 is ErrJSON.
func TestStatus(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusNotModified} {
		s := oneSite(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		_, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, "")
		var status *StatusError
		if !errors.Is(err, ErrStatus) || !errors.As(err, &status) || status.Code != code {
			t.Errorf("HTTP %d: err = %v, want ErrStatus with the code", code, err)
		}
	}
	s := oneSite(t, respond("application/json", ""))
	if _, err := s.fetcher().KeySet(context.Background(), keysURL, ""); !errors.Is(err, ErrJSON) {
		t.Fatalf("an empty 200: err = %v, want ErrJSON", err)
	}
}

// Row 11: the discovery document names the issuer exactly, and a key set URL under explicitUrl's rules.
func TestDiscovery(t *testing.T) {
	const issuer = "https://idp.example.com/tenant"
	document := func(iss, jwks string) string { return fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, iss, jwks) }
	discover := func(t *testing.T, body string) (string, error) {
		t.Helper()
		s := oneSite(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/tenant/.well-known/openid-configuration" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(body))
		})
		uri, _, err := s.fetcher().Discovery(context.Background(), issuer, "")
		return uri, err
	}
	for _, jwks := range []string{issuer + "/keys", "https://keys.example.com/jwks", "https://keys.example.com/jwks?tenant=a"} {
		if uri, err := discover(t, document(issuer, jwks)); err != nil || uri != jwks {
			t.Errorf("jwks_uri %q: got %q, %v", jwks, uri, err)
		}
	}
	for name, tc := range map[string]struct {
		body string
		want error
	}{
		"another issuer":           {document("https://idp.example.com/other", issuer+"/keys"), ErrIssuerMismatch},
		"a trailing slash":         {document(issuer+"/", issuer+"/keys"), ErrIssuerMismatch},
		"jwks_uri over http":       {document(issuer, "http://idp.example.com/keys"), ErrURL},
		"jwks_uri with user info":  {document(issuer, "https://u@idp.example.com/keys"), ErrURL},
		"jwks_uri with a fragment": {document(issuer, issuer+"/keys#k1"), ErrURL},
		"jwks_uri an IP address":   {document(issuer, "https://203.0.114.9/keys"), ErrURL},
		"no jwks_uri":              {fmt.Sprintf(`{"issuer":%q}`, issuer), ErrJSON},
		"issuer not a string":      {`{"issuer":1,"jwks_uri":"https://idp.example.com/keys"}`, ErrJSON},
		"duplicate issuers":        {fmt.Sprintf(`{"issuer":%q,"issuer":%q,"jwks_uri":"https://idp.example.com/keys"}`, issuer, issuer), ErrJSON},
	} {
		if _, err := discover(t, tc.body); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestDiscoveryURLAndNotModified(t *testing.T) {
	const tag = `"d1"`
	var path atomic.Value
	s := oneSite(t, func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		_, _ = fmt.Fprintf(w, `{"issuer":"https://idp.example.com/","jwks_uri":"https://idp.example.com/keys"}`)
	})
	f := s.fetcher()
	uri, r, err := f.Discovery(context.Background(), "https://idp.example.com/", "")
	if err != nil || uri != "https://idp.example.com/keys" || r.ETag != tag || path.Load() != "/.well-known/openid-configuration" {
		t.Fatalf("got %q, %+v, %v at %v", uri, r, err, path.Load())
	}
	uri, r, err = f.Discovery(context.Background(), "https://idp.example.com/", tag)
	if err != nil || uri != "" || !r.NotModified {
		t.Fatalf("on a 304: %q, %+v, %v", uri, r, err)
	}
	if _, _, err := f.Discovery(context.Background(), "https://idp.example.com/?a=b", ""); !errors.Is(err, ErrURL) {
		t.Fatalf("an issuer with a query: %v, want ErrURL", err)
	}
}

// A jwks_uri is held to explicitUrl's 512 bytes, and errors quote remote text only in part, so a status message
// built from them stays small.
func TestRemoteTextIsBounded(t *testing.T) {
	long := "https://idp.example.com/" + strings.Repeat("k", 512-len("https://idp.example.com/"))
	if err := CheckURL(long, true); err != nil {
		t.Fatalf("512 bytes: %v", err)
	}
	if err := CheckURL(long+"k", true); !errors.Is(err, ErrURL) {
		t.Fatalf("513 bytes: %v, want ErrURL", err)
	}
	huge := strings.Repeat("x", 60<<10)
	for name, body := range map[string]string{
		"a long issuer":       fmt.Sprintf(`{"issuer":"https://idp.example.com/%s","jwks_uri":"https://idp.example.com/keys"}`, huge),
		"a long jwks_uri":     fmt.Sprintf(`{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/%s"}`, huge),
		"a bad long jwks_uri": fmt.Sprintf(`{"issuer":"https://idp.example.com","jwks_uri":"http://%s"}`, huge[:400]),
		"a long member":       fmt.Sprintf(`{"%s":1,"%s":2}`, huge, huge),
	} {
		s := oneSite(t, respond("application/json", body))
		_, _, err := s.fetcher().Discovery(context.Background(), "https://idp.example.com", "")
		if err == nil || len(err.Error()) > 400 {
			t.Errorf("%s: an error of %d bytes: %.80v", name, len(fmt.Sprint(err)), err)
		}
	}
}

// An issuer URI as long as the API allows still has its discovery document fetched: the document's URL adds the
// well-known path, so only the issuer is held to 512 bytes, not the URL derived from it.
func TestDiscoveryOfALongIssuer(t *testing.T) {
	for _, n := range []int{479, 480, 512} {
		for _, slash := range []bool{false, true} {
			issuer := "https://idp.example.com/" + strings.Repeat("p", n-len("https://idp.example.com/"))
			if slash {
				issuer = issuer[:n-1] + "/"
			}
			s := oneSite(t, respond("application/json", fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, issuer, keysURL)))
			if uri, _, err := s.fetcher().Discovery(context.Background(), issuer, ""); err != nil || uri != keysURL {
				t.Errorf("an issuer of %d bytes (trailing slash %v): %q, %v", n, slash, uri, err)
			}
		}
	}
	tooLong := "https://idp.example.com/" + strings.Repeat("p", 513-len("https://idp.example.com/"))
	if _, _, err := oneSite(t, respond("", "")).fetcher().Discovery(context.Background(), tooLong, ""); !errors.Is(err, ErrURL) {
		t.Fatalf("an issuer of 513 bytes: %v, want ErrURL", err)
	}
}

// Every host a URL parser reads as an IPv4 address is refused at the URL check, before anything is resolved: hex,
// shortened and single-number forms as well as dotted decimals.
func TestCheckURLRefusesEveryNumericHost(t *testing.T) {
	for _, u := range []string{
		"https://203.0.114.1/keys", "https://203.0.114.1./keys", "https://0x7f.0.0.1/keys", "https://0x7f000001/keys",
		"https://0X7F.1/keys", "https://127.1/keys", "https://2130706433/keys", "https://0x/keys",
	} {
		if err := CheckURL(u, false); !errors.Is(err, ErrURL) {
			t.Errorf("%q: err = %v, want ErrURL", u, err)
		}
	}
	for _, u := range []string{"https://0x7f.example.com/keys", "https://123.example.com/keys", "https://idp.example.com1/keys"} {
		if err := CheckURL(u, false); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
}

// A declared length over the limit is refused on the header alone, before any of the body is read.
func TestGetRefusesADeclaredLengthOverTheLimit(t *testing.T) {
	s := oneSite(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(KeySetLimit+1))
		w.WriteHeader(http.StatusOK)
	})
	_, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, "")
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "declared") {
		t.Fatalf("err = %v, want ErrTooLarge for the declared length", err)
	}
}

// A key set's host is checked like a discovery document's: a jwks_uri whose host resolves to a private address is
// refused before any connection.
func TestKeySetRefusesAKeyHostOnAPrivateAddress(t *testing.T) {
	r := &stubResolver{answers: [][]string{{"10.0.0.7"}}}
	d := &recordingDial{}
	f := &Fetcher{Dialer: &Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}}
	_, err := f.KeySet(context.Background(), "https://keys.example.com/jwks", "")
	var refused *RefusedAddressError
	if !errors.As(err, &refused) || refused.Addr != netip.MustParseAddr("10.0.0.7") {
		t.Fatalf("err = %v, want a refusal naming 10.0.0.7", err)
	}
	if len(d.dialed) != 0 {
		t.Fatalf("dialed %v", d.dialed)
	}
}
