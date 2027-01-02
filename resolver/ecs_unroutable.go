package resolver

import (
	"net/netip"
	"slices"
)

// The address blocks that the IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890,
// RFC 8190) have as not globally reachable, as of 2026-12-08, and the allocations within them
// that the registries do not have so.
//
//nolint:gochecknoglobals
var (
	// https://www.iana.org/assignments/iana-ipv4-special-registry
	// https://www.iana.org/assignments/iana-ipv6-special-registry
	unroutableBlocks = parsePrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.2/32", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64",
		"2001::/23", "2001:db8::/32", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
	)
	reachableBlocks = parsePrefixes(
		"192.0.0.9/32", "192.0.0.10/32",
		"2001::/32", "2001:1::1/128", "2001:1::2/128", "2001:1::3/128", "2001:3::/32",
		"2001:4:112::/48", "2001:20::/28", "2001:30::/28",
	)
)

func parsePrefixes(blocks ...string) []netip.Prefix {
	parsed := make([]netip.Prefix, len(blocks))
	for i, block := range blocks {
		parsed[i] = netip.MustParsePrefix(block)
	}

	return parsed
}

// unroutableBlock returns the address block that holds subnet and that is not globally reachable
// (see unroutableBlocks), or the Prefix that is not valid if there is none or if an address of
// subnet is reachable. Of a block with a reachable allocation, it returns no more than subnet.
func unroutableBlock(subnet netip.Prefix) netip.Prefix {
	around := func(block netip.Prefix) bool {
		return block.Bits() <= subnet.Bits() && block.Contains(subnet.Addr())
	}

	i := slices.IndexFunc(unroutableBlocks, around)
	if i < 0 || slices.ContainsFunc(reachableBlocks, subnet.Overlaps) {
		return netip.Prefix{}
	}

	if slices.ContainsFunc(reachableBlocks, unroutableBlocks[i].Overlaps) {
		return subnet
	}

	return unroutableBlocks[i]
}
