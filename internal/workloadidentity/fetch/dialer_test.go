package fetch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"
)

// stubResolver answers from a list of answers, one per call, and counts the calls.
type stubResolver struct {
	answers [][]string
	err     error
	calls   int
}

func (r *stubResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	i := min(r.calls-1, len(r.answers)-1)
	var out []netip.Addr
	for _, s := range r.answers[i] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// recordingDial records each address it's asked to dial, and fails the first failures of them.
type recordingDial struct {
	dialed   []string
	failures int
}

func (d *recordingDial) dial(_ context.Context, _, address string) (net.Conn, error) {
	d.dialed = append(d.dialed, address)
	if len(d.dialed) <= d.failures {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func TestDialerDialsTheCheckedAddress(t *testing.T) {
	r := &stubResolver{answers: [][]string{{"203.0.114.7", "2606:4700::1"}}}
	d := &recordingDial{}
	conn, err := (&Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}).DialContext(context.Background(), "tcp", "idp.example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if len(d.dialed) != 1 || d.dialed[0] != "203.0.114.7:443" {
		t.Fatalf("dialed %v, want the first checked address only", d.dialed)
	}
}

func TestDialerRefusesWhenAnyAnswerIsNotPublic(t *testing.T) {
	r := &stubResolver{answers: [][]string{{"203.0.114.7", "10.0.0.5"}}}
	d := &recordingDial{}
	_, err := (&Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}).DialContext(context.Background(), "tcp", "idp.example.com:443")
	var refused *RefusedAddressError
	if !errors.As(err, &refused) || refused.Addr != netip.MustParseAddr("10.0.0.5") {
		t.Fatalf("err = %v, want a refusal naming 10.0.0.5", err)
	}
	if len(d.dialed) != 0 {
		t.Fatalf("dialed %v after a refused answer", d.dialed)
	}
}

// A name that answers public first and loopback second can't reach loopback: the dialer resolves once and dials the
// address it checked.
func TestDialerResolvesOnceSoRebindingCantRedirect(t *testing.T) {
	r := &stubResolver{answers: [][]string{{"203.0.114.7"}, {"127.0.0.1"}}}
	d := &recordingDial{}
	conn, err := (&Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}).DialContext(context.Background(), "tcp", "rebind.example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if r.calls != 1 {
		t.Fatalf("resolved %d times, want exactly once", r.calls)
	}
	if len(d.dialed) != 1 || d.dialed[0] != "203.0.114.7:443" {
		t.Fatalf("dialed %v, want only the checked address", d.dialed)
	}
}

func TestDialerTriesTheNextCheckedAddress(t *testing.T) {
	r := &stubResolver{answers: [][]string{{"203.0.114.7", "203.0.114.8"}}}
	d := &recordingDial{failures: 1}
	conn, err := (&Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}).DialContext(context.Background(), "tcp", "idp.example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if want := []string{"203.0.114.7:443", "203.0.114.8:443"}; len(d.dialed) != 2 || d.dialed[0] != want[0] || d.dialed[1] != want[1] {
		t.Fatalf("dialed %v, want %v", d.dialed, want)
	}
}

func TestDialerRefusals(t *testing.T) {
	tests := map[string]struct {
		network, address string
		resolver         *stubResolver
	}{
		"a refused IP literal":        {"tcp", "127.0.0.1:443", &stubResolver{}},
		"a refused mapped IP literal": {"tcp", "[::ffff:169.254.169.254]:443", &stubResolver{}},
		"another port":                {"tcp", "idp.example.com:8443", &stubResolver{answers: [][]string{{"203.0.114.7"}}}},
		"UDP":                         {"udp", "idp.example.com:443", &stubResolver{answers: [][]string{{"203.0.114.7"}}}},
		"no answers":                  {"tcp", "idp.example.com:443", &stubResolver{answers: [][]string{{}}}},
		"a resolver error":            {"tcp", "idp.example.com:443", &stubResolver{err: errors.New("no such host")}},
		"a loopback answer":           {"tcp", "localhost:443", &stubResolver{answers: [][]string{{"127.0.0.1", "::1"}}}},
		"a metadata answer":           {"tcp", "metadata.example.com:443", &stubResolver{answers: [][]string{{"169.254.169.254"}}}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			d := &recordingDial{}
			if _, err := (&Dialer{Resolver: tc.resolver, Dial: d.dial, Allow: NewAllow()}).DialContext(context.Background(), tc.network, tc.address); err == nil {
				t.Fatal("DialContext succeeded, want a refusal")
			}
			if len(d.dialed) != 0 {
				t.Fatalf("dialed %v", d.dialed)
			}
		})
	}
}

func TestDialerPermitsAPublicIPLiteralWithoutResolving(t *testing.T) {
	r := &stubResolver{}
	d := &recordingDial{}
	conn, err := (&Dialer{Resolver: r, Dial: d.dial, Allow: NewAllow()}).DialContext(context.Background(), "tcp", "[2606:4700::1]:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if r.calls != 0 || len(d.dialed) != 1 || d.dialed[0] != "[2606:4700::1]:443" {
		t.Fatalf("resolved %d times and dialed %v", r.calls, d.dialed)
	}
}

// The default dial checks the socket's address again just before connecting, so even an address that reached it
// unchecked can't be dialed.
func TestDefaultDialChecksTheAddressAgain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))

	_, err = (&Dialer{Allow: NewAllow()}).defaultDial()(context.Background(), "tcp", address)
	var refused *RefusedAddressError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v, want the Control hook's refusal", err)
	}

	conn, err := (&Dialer{Allow: NewAllow(netip.MustParsePrefix("127.0.0.0/8"))}).defaultDial()(context.Background(), "tcp", address)
	if err != nil {
		t.Fatalf("with loopback allowed: %v", err)
	}
	_ = conn.Close()
}
