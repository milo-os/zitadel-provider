package fetch

import (
	"net/netip"
	"testing"
)

func TestPublicAddress(t *testing.T) {
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "34.120.0.1", "203.0.114.1", "192.0.3.1", "198.20.0.1",
		"2606:4700:4700::1111", "2a00:1450:4001:81c::200e", "2600::1",
		"::ffff:8.8.8.8", // judged as the IPv4 address it carries
	}
	refused := []string{
		// IPv4 special-purpose blocks, one address in each.
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.254", "127.0.0.1", "127.255.255.255",
		"169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.0.170", "192.0.2.1",
		"192.31.196.1", "192.52.193.1", "192.88.99.2", "192.168.1.1", "192.175.48.1", "198.18.0.1",
		"198.19.255.255", "198.51.100.1", "203.0.113.1", "240.0.0.1", "255.255.255.255",
		// IPv4 multicast.
		"224.0.0.1", "239.255.255.250",
		// IPv4-mapped forms of refused addresses.
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		// IPv6 outside 2000::/3.
		"::", "::1", "::127.0.0.1", "64:ff9b::a00:1", "64:ff9b::808:808", "64:ff9b:1::1", "100::1",
		"100:0:0:1::1", "5f00::1", "fc00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
		// IPv6 special-purpose blocks inside 2000::/3.
		"2001::1", "2001:1::1", "2001:2::1", "2001:4:112::1", "2001:20::1", "2001:db8::1", "2002:7f00:1::1",
		"2620:4f:8000::1", "3fff::1",
	}
	for _, s := range allowed {
		if !PublicAddress(netip.MustParseAddr(s)) {
			t.Errorf("PublicAddress(%s) = false, want true", s)
		}
	}
	for _, s := range refused {
		if PublicAddress(netip.MustParseAddr(s)) {
			t.Errorf("PublicAddress(%s) = true, want false", s)
		}
	}
	if PublicAddress(netip.Addr{}) {
		t.Error("PublicAddress of the zero address = true, want false")
	}
	if PublicAddress(netip.MustParseAddr("2606:4700:4700::1111%eth0")) {
		t.Error("PublicAddress of a zoned address = true, want false")
	}
}

func TestAllowExtraPrefixes(t *testing.T) {
	none := NewAllow()
	if none.Permits(netip.MustParseAddr("127.0.0.1")) {
		t.Error("the default policy permits loopback")
	}
	if !none.Permits(netip.MustParseAddr("8.8.8.8")) {
		t.Error("the default policy refuses a public address")
	}
	lab := NewAllow(netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("127.0.0.1/8"))
	for _, s := range []string{"10.96.0.10", "10.111.255.255", "127.0.0.1", "::ffff:127.0.0.1", "8.8.8.8"} {
		if !lab.Permits(netip.MustParseAddr(s)) {
			t.Errorf("the lab policy refuses %s", s)
		}
	}
	for _, s := range []string{"10.95.255.255", "10.112.0.0", "169.254.169.254", "::1"} {
		if lab.Permits(netip.MustParseAddr(s)) {
			t.Errorf("the lab policy permits %s", s)
		}
	}
}
