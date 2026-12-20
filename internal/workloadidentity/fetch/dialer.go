package fetch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Port is the only port an issuer's URLs may use; the API refuses any other.
const Port = 443

// Resolver looks up a host's addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc dials one address, already checked. net.Dialer's DialContext satisfies it.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// RefusedAddressError says a host resolved to, or is, an address the policy doesn't allow. Every answer is checked,
// and one refused answer refuses the host, so a name can't mix a public address with an internal one.
type RefusedAddressError struct {
	Host string
	Addr netip.Addr
}

func (e *RefusedAddressError) Error() string {
	return fmt.Sprintf("%s resolves to %s, which is not a public address", e.Host, e.Addr)
}

// Dialer connects only to addresses its policy allows. It resolves the host itself, checks every answer, and dials
// the checked address, never the name, so a second DNS answer can't send the connection elsewhere.
type Dialer struct {
	// Resolver looks up hosts. Nil means net.DefaultResolver.
	Resolver Resolver
	// Dial connects to a checked address. Nil means a net.Dialer with Timeout and a Control hook that checks the
	// address again just before the connection is made.
	Dial DialFunc
	// Allow decides which addresses may be dialed.
	Allow Allow
	// Timeout bounds each connection attempt when Dial is nil. Zero means 5 seconds.
	Timeout time.Duration
}

// DialContext dials address ("host:443") as http.Transport's DialContext does.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ipNetwork, err := lookupNetwork(network)
	if err != nil {
		return nil, err
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if port, err := strconv.Atoi(portText); err != nil || port != Port {
		return nil, fmt.Errorf("port %s refused: an issuer's URLs use port %d", portText, Port)
	}

	addrs, err := d.resolve(ctx, ipNetwork, host)
	if err != nil {
		return nil, err
	}
	dial := d.Dial
	if dial == nil {
		dial = d.defaultDial()
	}
	var errs []error
	for _, addr := range addrs {
		conn, err := dial(ctx, network, netip.AddrPortFrom(addr, Port).String())
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("connect to %s: %w", host, errors.Join(errs...))
}

// resolve returns host's addresses, unmapped, after checking every one; an IP literal is checked as is.
func (d *Dialer) resolve(ctx context.Context, ipNetwork, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !d.Allow.Permits(addr) {
			return nil, &RefusedAddressError{Host: host, Addr: addr}
		}
		return []netip.Addr{addr}, nil
	}
	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	answers, err := resolver.LookupNetIP(ctx, ipNetwork, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(answers) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	addrs := make([]netip.Addr, 0, len(answers))
	for _, a := range answers {
		a = a.Unmap()
		if !d.Allow.Permits(a) {
			return nil, &RefusedAddressError{Host: host, Addr: a}
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}

// defaultDial is a net.Dialer whose Control hook checks the socket's address once more, as a backstop to resolve.
func (d *Dialer) defaultDial() DialFunc {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	nd := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !d.Allow.Permits(ap.Addr()) {
				return &RefusedAddressError{Host: address, Addr: ap.Addr().Unmap()}
			}
			return nil
		},
	}
	return nd.DialContext
}

func lookupNetwork(network string) (string, error) {
	switch network {
	case "tcp":
		return "ip", nil
	case "tcp4":
		return "ip4", nil
	case "tcp6":
		return "ip6", nil
	}
	return "", fmt.Errorf("network %q refused: only TCP is dialed", network)
}
