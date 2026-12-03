package scope

import "net/netip"

var blockedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32",
		"fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// IsPublic reports whether ip is a globally routable unicast address. Loopback,
// private, link-local, multicast, unspecified, documentation, shared-address
// and other reserved ranges are treated as non-public.
func IsPublic(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// ClassifyIP gives a short human-readable label used in errors and reports.
func ClassifyIP(ip netip.Addr) string {
	switch {
	case !ip.IsValid():
		return "invalid"
	case ip.Unmap().IsLoopback():
		return "loopback"
	case ip.Unmap().IsPrivate():
		return "private"
	case ip.Unmap().IsLinkLocalUnicast():
		return "link-local"
	case ip.Unmap().IsMulticast():
		return "multicast"
	case ip.Unmap().IsUnspecified():
		return "unspecified"
	case !IsPublic(ip):
		return "reserved"
	default:
		return "public"
	}
}
