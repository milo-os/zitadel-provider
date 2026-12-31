package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Body limits. Exceeding one is a failure, never a truncation. They count the body after any decompression.
const (
	// DiscoveryLimit caps an OpenID Connect discovery document.
	DiscoveryLimit = 64 << 10
	// KeySetLimit caps a JSON Web Key Set, the same cap as an inline key set.
	KeySetLimit = 32 << 10
)

const (
	// DefaultTimeout bounds a whole request, body included, when Fetcher.Timeout is zero.
	DefaultTimeout = 10 * time.Second
	// DefaultUserAgent is sent when Fetcher.UserAgent is empty.
	DefaultUserAgent = "zitadel-provider-workload-identity-issuers"

	tlsHandshakeTimeout = 5 * time.Second
	// maxURLLength is the API's limit on explicitUrl, which a discovery document's jwks_uri meets too.
	maxURLLength  = 512
	discoveryPath = "/.well-known/openid-configuration"
)

// The kinds of failure, for errors.Is. An address the guard refuses is a *RefusedAddressError, for errors.As.
var (
	ErrURL            = errors.New("not an https URL on port 443 with a DNS hostname, and no user information or fragment")
	ErrRedirect       = errors.New("the server answered with a redirect, which is never followed")
	ErrTooLarge       = errors.New("the body is larger than its limit")
	ErrStatus         = errors.New("the server answered with an unexpected status")
	ErrJSON           = errors.New("the body is not the JSON object expected")
	ErrIssuerMismatch = errors.New("the discovery document names another issuer")
)

// Failure is a refusal this package decided on itself. Its text is fixed, the kind and a detail, both from this file:
// no URL, no address and nothing a server sent. So it can be shown to an issuer's owner, and logged. Any other error's
// text, a transport's or a resolver's, can hold all three: neither show it nor log it.
type Failure struct {
	// Kind is one of the Err variables, for errors.Is.
	Kind error
	// Detail narrows Kind; empty when Kind says it all.
	Detail string
}

func (e *Failure) Error() string {
	if e.Detail == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Detail
}

// Unwrap returns Kind.
func (e *Failure) Unwrap() error { return e.Kind }

// StatusError is a response other than 200, or other than 304 to a conditional request. It matches ErrStatus.
type StatusError struct {
	Code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d", ErrStatus, e.Code)
}

// Is reports whether err is ErrStatus.
func (e *StatusError) Is(err error) bool { return err == ErrStatus }

// Fetcher gets one https URL safely: every connection through the Dialer's address guard, no proxy, no redirects, TLS
// 1.2 or later, a GET with no credentials, and a capped body. It knows nothing of issuers beyond the two documents'
// shapes. Its zero value is usable. Configure it before its first request and leave it unchanged: it is then safe for
// concurrent use.
type Fetcher struct {
	// Dialer makes every connection. Nil means a Dialer allowing public addresses only.
	Dialer *Dialer
	// RootCAs verifies servers. Nil means the system roots.
	RootCAs *x509.CertPool
	// UserAgent names the controller. Empty means DefaultUserAgent.
	UserAgent string
	// Timeout bounds each request, body included. Zero means DefaultTimeout.
	Timeout time.Duration

	once   sync.Once
	client *http.Client
}

// Result is one fetch's outcome.
type Result struct {
	// Body is the response body; nil when NotModified.
	Body []byte
	// ETag is the response's entity tag, for the next request's If-None-Match.
	ETag string
	// MaxAge is Cache-Control's max-age; zero when absent or unreadable.
	MaxAge time.Duration
	// NotModified says the server answered 304 to If-None-Match: the caller's copy is current.
	NotModified bool
}

func (f *Fetcher) transport() *http.Transport {
	dialer := f.Dialer
	if dialer == nil {
		dialer = &Dialer{Allow: NewAllow()}
	}
	return &http.Transport{
		// Never a proxy: through one, the guard would check the proxy's address rather than the server's.
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: f.RootCAs},
		TLSHandshakeTimeout: tlsHandshakeTimeout,
		// The transport asks for gzip and inflates it; the body's cap then counts the inflated bytes.
		DisableCompression:     false,
		MaxResponseHeaderBytes: 64 << 10,
		// Each request has a connection of its own, closed once its response is read.
		DisableKeepAlives: true,
	}
}

func (f *Fetcher) httpClient() *http.Client {
	f.once.Do(func() {
		timeout := f.Timeout
		if timeout == 0 {
			timeout = DefaultTimeout
		}
		f.client = &http.Client{
			Transport: f.transport(),
			Timeout:   timeout,
			// A redirect is returned as the response, and refused below, so its target is never contacted.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return f.client
}

// Get fetches rawURL, which must pass CheckURL, and returns its body of at most limit bytes. With etag set, it sends
// If-None-Match, and a 304 gives NotModified with no body.
func (f *Fetcher) Get(ctx context.Context, rawURL string, limit int64, etag string) (Result, error) {
	return f.get(ctx, rawURL, limit, etag, maxURLLength)
}

// get is Get with the URL's length limit given: a discovery document's URL is the issuer's, at most maxURLLength,
// plus the well-known path.
func (f *Fetcher) get(ctx context.Context, rawURL string, limit int64, etag string, maxLength int) (Result, error) {
	if err := checkURL("the URL", rawURL, true, maxLength); err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Result{}, &Failure{Kind: ErrURL, Detail: "no request can be made for it"}
	}
	agent := f.UserAgent
	if agent == "" {
		agent = DefaultUserAgent
	}
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := f.httpClient().Do(req)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusNotModified && etag != "":
		tag := resp.Header.Get("ETag")
		if tag == "" {
			tag = etag
		}
		return Result{ETag: tag, MaxAge: maxAge(resp.Header), NotModified: true}, nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified:
		return Result{}, &Failure{Kind: ErrRedirect, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	case resp.StatusCode != http.StatusOK:
		return Result{}, &StatusError{Code: resp.StatusCode}
	}
	if resp.ContentLength > limit {
		return Result{}, &Failure{Kind: ErrTooLarge, Detail: fmt.Sprintf("its declared length is over %d bytes", limit)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return Result{}, err
	}
	if int64(len(body)) > limit {
		return Result{}, &Failure{Kind: ErrTooLarge, Detail: fmt.Sprintf("more than %d bytes", limit)}
	}
	return Result{Body: body, ETag: resp.Header.Get("ETag"), MaxAge: maxAge(resp.Header)}, nil
}

// Discovery fetches issuerURI's OpenID Connect discovery document (OpenID Connect Discovery 1.0, section 4: the
// issuer with any trailing slash removed, then /.well-known/openid-configuration). The document's issuer must equal
// issuerURI exactly, and its jwks_uri must pass CheckURL; another host is allowed. On a 304 it returns no jwks_uri:
// the caller keeps the one it has.
func (f *Fetcher) Discovery(ctx context.Context, issuerURI, etag string) (string, Result, error) {
	if err := checkURL("issuerUri", issuerURI, false, maxURLLength); err != nil {
		return "", Result{}, err
	}
	r, err := f.get(ctx, strings.TrimSuffix(issuerURI, "/")+discoveryPath, DiscoveryLimit, etag, maxURLLength+len(discoveryPath))
	if err != nil || r.NotModified {
		return "", r, err
	}
	doc, err := strictObject(r.Body)
	if err != nil {
		return "", Result{}, err
	}
	issuer, err := stringMember(doc, "issuer")
	if err != nil {
		return "", Result{}, err
	}
	if issuer != issuerURI {
		return "", Result{}, &Failure{Kind: ErrIssuerMismatch,
			Detail: `its "issuer" must equal issuerUri exactly, down to a trailing slash`}
	}
	jwksURI, err := stringMember(doc, "jwks_uri")
	if err != nil {
		return "", Result{}, err
	}
	if err := checkURL("the document's jwks_uri", jwksURI, true, maxURLLength); err != nil {
		return "", Result{}, err
	}
	return jwksURI, r, nil
}

// KeySet fetches a JSON Web Key Set and checks it is one strict JSON object with a "keys" array. Which keys are usable
// is UsableKeys' judgement, not this package's.
func (f *Fetcher) KeySet(ctx context.Context, jwksURI, etag string) (Result, error) {
	r, err := f.Get(ctx, jwksURI, KeySetLimit, etag)
	if err != nil || r.NotModified {
		return r, err
	}
	doc, err := strictObject(r.Body)
	if err != nil {
		return Result{}, err
	}
	keys, ok := doc["keys"]
	if !ok || len(bytes.TrimLeft(keys, " \t\r\n")) == 0 || bytes.TrimLeft(keys, " \t\r\n")[0] != '[' {
		return Result{}, &Failure{Kind: ErrJSON, Detail: `no "keys" array`}
	}
	return r, nil
}

// endsInNumber reports whether host's last label is a number, decimal or hexadecimal. URL parsers then read the whole
// host as an IPv4 address (0x7f.0.0.1, 127.1, 2130706433 and 192.0.2.1 alike), so it names an address, not a DNS name:
// no top-level domain is numeric.
func endsInNumber(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	last := host[strings.LastIndex(host, ".")+1:]
	if hex, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}

// CheckURL applies the API's rules for issuerUri (query false) and explicitUrl (query true) to a URL the fetcher is
// given or reads from a document: it starts with https:// in lower case, has a DNS hostname rather than an IP
// address, uses port 443, carries no user information or fragment, and is at most 512 bytes long (the fetcher's own
// bound; the API's schema counts 512 characters). Its errors say what is wrong with the URL and never quote it.
func CheckURL(raw string, query bool) error {
	return checkURL("the URL", raw, query, maxURLLength)
}

// checkURL is CheckURL with the length limit, and what its errors call the URL, given.
func checkURL(name, raw string, query bool, maxLength int) error {
	refuse := func(why string) error { return &Failure{Kind: ErrURL, Detail: name + " " + why} }
	if len(raw) > maxLength {
		return refuse(fmt.Sprintf("is longer than %d bytes", maxLength))
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return refuse("is not a URL")
	case !strings.HasPrefix(raw, "https://") || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.Opaque != "":
		return refuse("does not start with https:// and a hostname")
	case strings.ContainsAny(raw, "#@") || u.User != nil:
		return refuse("has user information or a fragment")
	case strings.HasPrefix(raw, "https://[") || endsInNumber(u.Hostname()):
		return refuse("names an IP address")
	case u.Port() != "" && u.Port() != "443":
		return refuse("uses a port other than 443")
	case !query && (u.RawQuery != "" || u.ForceQuery):
		return refuse("has a query")
	}
	return nil
}

// strictObject decodes one JSON object, refusing invalid UTF-8, duplicate members and anything after the object.
func strictObject(body []byte) (map[string]json.RawMessage, error) {
	refuse := func(why string) error { return &Failure{Kind: ErrJSON, Detail: why} }
	if !utf8.Valid(body) {
		return nil, refuse("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, refuse("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return nil, refuse("a malformed member")
		}
		if _, dup := out[name]; dup {
			return nil, refuse("a member appears twice")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, refuse("a member's value is not valid JSON")
		}
		out[name] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, refuse("an unterminated object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse("data after the object")
	}
	return out, nil
}

// stringMember reads the member called name, which this package chose, so its errors may quote it.
func stringMember(doc map[string]json.RawMessage, name string) (string, error) {
	raw, ok := doc[name]
	if !ok {
		return "", &Failure{Kind: ErrJSON, Detail: fmt.Sprintf("no %q", name)}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", &Failure{Kind: ErrJSON, Detail: fmt.Sprintf("%q is not a string", name)}
	}
	return s, nil
}

// maxAge reads Cache-Control's max-age directive, in seconds. Absent, negative or unreadable gives zero, which the
// caller treats as "use your default".
func maxAge(h http.Header) time.Duration {
	for _, line := range h.Values("Cache-Control") {
		for _, directive := range strings.Split(line, ",") {
			name, value, found := strings.Cut(strings.TrimSpace(directive), "=")
			if !found || !strings.EqualFold(strings.TrimSpace(name), "max-age") {
				continue
			}
			seconds, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(value), `"`), 10, 64)
			if err != nil || seconds < 0 || seconds > int64(365*24*time.Hour/time.Second) {
				return 0
			}
			return time.Duration(seconds) * time.Second
		}
	}
	return 0
}
