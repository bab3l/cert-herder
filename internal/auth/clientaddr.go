package auth

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// ClientAddr returns the address of whoever sent the request. It is that of the connection, unless that
// belongs to a trusted proxy. Then it is the last address in X-Forwarded-For that is not a trusted proxy's:
// what stands before it was sent by the client and can be anything.
//
// The result is invalid if the address of the connection cannot be read.
func ClientAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	addr := parseAddr(r.RemoteAddr)
	isTrusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		if !isTrusted(addr) {
			break
		}
		next := parseAddr(strings.TrimSpace(hop))
		if !next.IsValid() {
			break
		}
		addr = next
	}
	return addr
}

// ClientNetwork returns the address by which to count what a client does. It is that of [ClientAddr], or the network
// for IPv6, because one customer usually controls a whole /64.
func ClientNetwork(r *http.Request, trusted []netip.Prefix) string {
	ip := ClientAddr(r, trusted)
	if !ip.IsValid() {
		return "unknown"
	}
	if p, err := ip.Prefix(64); err == nil && ip.Is6() {
		return p.String()
	}
	return ip.String()
}

// parseAddr reads an address with or without a port.
func parseAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		ap, _ := netip.ParseAddrPort(s)
		a = ap.Addr()
	}
	return a.Unmap().WithZone("")
}
