package netx

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/hunt0x110/rpscan/internal/scope"
)

// dialer resolves every address up front, rejects hosts whose address set
// contains a non-public IP (DNS rebinding defence) and then dials the vetted IP
// directly so the name is never re-resolved between check and connect.
type dialer struct {
	resolver     *net.Resolver
	allowPrivate bool
	allowedHosts []string
	inner        *net.Dialer
}

func (d *dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("netx: invalid dial address: %w", err)
	}
	host = strings.Trim(host, "[]")
	if !d.hostAllowed(host) {
		return nil, scope.Violationf("host_not_allowed", "dial to %q is outside the allowed hosts", host)
	}

	ips, err := d.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("netx: no addresses found for %s", host)
	}
	chosen := ips[0]
	if !d.allowPrivate {
		for _, ip := range ips {
			if !scope.IsPublic(ip) {
				return nil, scope.Violationf("private_ip",
					"%s resolves to %s address %s; set lab_mode and allow_private_targets for local labs",
					host, scope.ClassifyIP(ip), ip)
			}
		}
	}
	return d.inner.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
}

func (d *dialer) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	addrs, err := d.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("netx: DNS lookup failed for %s", host)
	}
	return addrs, nil
}

func (d *dialer) hostAllowed(host string) bool {
	if len(d.allowedHosts) == 0 {
		return false
	}
	h := strings.ToLower(host)
	ip, ipErr := netip.ParseAddr(h)
	for _, allowed := range d.allowedHosts {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == h {
			return true
		}
		if ipErr == nil {
			if b, err := netip.ParseAddr(a); err == nil && b.Unmap() == ip.Unmap() {
				return true
			}
		}
	}
	return false
}
