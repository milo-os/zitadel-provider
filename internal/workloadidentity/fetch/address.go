// Package fetch retrieves issuer metadata and key sets over HTTPS. By default it rejects non-public and special-purpose
// destination addresses.
//
// An issuer must be reachable on a native address. NAT64's prefixes (64:ff9b::/96 and 64:ff9b:1::/48) are refused, so
// behind DNS64 a host with only an IPv4 address is refused too: judging the IPv4 address embedded in such an answer
// would be a later choice.
package fetch

import "net/netip"

// refusedPrefixes are every block in IANA's IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890, read
// 2026-12-16), refused whether or not the registry marks the block globally reachable: no issuer is served from any
// of them. IPv4 multicast (224.0.0.0/4) comes from the multicast registry. IPv6 is allowed only inside global unicast
// (2000::/3), so the registry's blocks outside it are refused by that rule; the ones inside it are listed.
var refusedPrefixes = mustPrefixes(
	// IPv4.
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // private use
	"100.64.0.0/10",   // shared address space (carrier-grade NAT)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link local, including cloud metadata services
	"172.16.0.0/12",   // private use
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.31.196.0/24", // AS112
	"192.52.193.0/24", // AMT
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"192.168.0.0/16",  // private use
	"192.175.48.0/24", // AS112 direct delegation
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, including the limited broadcast address
	// IPv6, inside 2000::/3.
	"2001::/23",         // IETF protocol assignments, including Teredo
	"2001:db8::/32",     // documentation
	"2002::/16",         // 6to4, which embeds an IPv4 address
	"2620:4f:8000::/48", // AS112 direct delegation
	"3fff::/20",         // documentation
)

var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(prefixes ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(prefixes))
	for i, p := range prefixes {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// PublicAddress reports whether addr is an address the controller may connect to for an issuer: public unicast,
// outside every special-purpose block. An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
func PublicAddress(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is6() && !globalUnicastV6.Contains(addr) {
		// Loopback, unspecified, IPv4-compatible, NAT64 (64:ff9b::/96 and 64:ff9b:1::/48), discard-only,
		// segment-routing SIDs, unique-local, link-local, multicast: all outside 2000::/3.
		return false
	}
	if addr.Zone() != "" {
		return false
	}
	for _, p := range refusedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// Allow is a policy for the addresses a Dialer may connect to: public addresses, plus any explicitly listed
// prefixes. Extra prefixes exist for tests (loopback) and for a lab whose discovery server is on a private address;
// production lists none.
type Allow struct {
	extra []netip.Prefix
}

// NewAllow returns a policy allowing public addresses and the given extra prefixes.
func NewAllow(extra ...netip.Prefix) Allow {
	out := make([]netip.Prefix, 0, len(extra))
	for _, p := range extra {
		out = append(out, p.Masked())
	}
	return Allow{extra: out}
}

// Permits reports whether the policy allows connecting to addr.
func (a Allow) Permits(addr netip.Addr) bool {
	if PublicAddress(addr) {
		return true
	}
	addr = addr.Unmap()
	for _, p := range a.extra {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
