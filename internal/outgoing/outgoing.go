// Package outgoing decides which addresses the server connects to for its users, who can otherwise reach what
// only the server can: its network, and the credentials that clouds serve to it.
package outgoing

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Names of the settings, for error messages.
const (
	EnvPrivateNetworks    = "CERT_HERDER_PRIVATE_NETWORKS"
	EnvCustomACMENetworks = "CERT_HERDER_CUSTOM_ACME_NETWORKS"
)

const (
	dialTimeout   = 30 * time.Second
	lookupTimeout = 5 * time.Second
)

// Policy is what whoever runs the server permits.
type Policy struct {
	// Private limits the private networks that issuers and destinations may be in, unless it is nil.
	Private []netip.Prefix
	// CustomACME has the private networks in which certificates may name a CA themselves.
	CustomACME []netip.Prefix
}

// Check returns an error for an address that must not be connected to.
type Check func(netip.Addr) error

// Configured is for addresses that only administrators can set, such as those of issuers and destinations.
func (p Policy) Configured(a netip.Addr) error {
	a = target(a)
	if err := checkAlways(a); err != nil || p.Private == nil || public(a) || within(p.Private, a) {
		return err
	}
	return fmt.Errorf("%s is private, and not in %s", a, EnvPrivateNetworks)
}

// CustomCA is for the custom_acme_url of a certificate, which operators can set.
func (p Policy) CustomCA(a netip.Addr) error {
	a = target(a)
	if err := checkAlways(a); err != nil || public(a) || within(p.CustomACME, a) {
		return err
	}
	return fmt.Errorf("%s is private, and not in %s", a, EnvCustomACMENetworks)
}

var (
	// forbidden can never be the address of a CA or a Vault server.
	forbidden = prefixes(
		"0.0.0.0/8", "::/128", // this host
		"169.254.0.0/16", "fe80::/10", // link-local, with the metadata of most clouds
		"224.0.0.0/4", "255.255.255.255/32", "ff00::/8", // multicast and broadcast
		// Metadata at other addresses: AWS, Google, Alibaba, Oracle and Azure.
		"fd00:ec2::/32", "fd20:ce::254/128", "100.100.100.200/32", "192.0.0.192/32", "168.63.129.16/32",
	)
	// special is what the IANA registries of special-purpose addresses do not call globally reachable.
	special = prefixes(
		"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "3fff::/20",
	)
	globalUnicast = netip.MustParsePrefix("2000::/3")

	// These contain IPv4 addresses, to which they lead.
	sixToFour    = netip.MustParsePrefix("2002::/16")
	nat64        = netip.MustParsePrefix("64:ff9b::/96")
	ipv4InZeroes = netip.MustParsePrefix("::/96")
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func within(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

// target returns the IPv4 address that an IPv6 address stands for, if it does.
func target(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("") // no prefix contains an address with a zone
	if a.Is4() {
		return a
	}
	b := a.As16()
	switch {
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6]))
	case nat64.Contains(a), ipv4InZeroes.Contains(a) && binary.BigEndian.Uint32(b[12:]) > 1: // not :: and ::1
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}

func checkAlways(a netip.Addr) error {
	if within(forbidden, a) {
		return fmt.Errorf("%s is never allowed, as it is unspecified, link-local, multicast or a cloud's metadata service", a)
	}
	return nil
}

func public(a netip.Addr) bool {
	return (a.Is4() || globalUnicast.Contains(a)) && !within(special, a)
}

type viaProxy struct{}

// Transport makes t connect only to addresses that pass the check, which sees the address itself: not a name
// that could have another one a moment later, and again after a redirect.
//
// If t uses an HTTP proxy, that is what it connects to, and the proxy decides about the rest. Then the check only
// sees what this computer knows about the host.
func (c Check) Transport(t *http.Transport) http.RoundTripper {
	t.DialContext = (&net.Dialer{Timeout: dialTimeout, KeepAlive: dialTimeout, ControlContext: c.control}).DialContext
	return transport{t, c}
}

func (c Check) control(ctx context.Context, _, address string, _ syscall.RawConn) error {
	if ctx.Value(viaProxy{}) != nil {
		return nil
	}
	a, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("check the address: %w", err)
	}
	return c(a.Addr())
}

type transport struct {
	*http.Transport
	check Check
}

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	proxy, err := t.proxy(req)
	if err == nil && proxy != nil {
		err = t.check.host(req.Context(), req.URL.Hostname())
		req = req.WithContext(context.WithValue(req.Context(), viaProxy{}, true))
	}
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.Transport.RoundTrip(req)
}

func (t transport) proxy(req *http.Request) (*url.URL, error) {
	if t.Proxy == nil {
		return nil, nil
	}
	return t.Proxy(req)
}

// host checks what a proxy is asked to connect to. A name that is unknown here, or cannot be looked up in time, may be
// known to the proxy.
func (c Check) host(ctx context.Context, host string) error {
	if a, err := netip.ParseAddr(host); err == nil {
		return c(a)
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	last := labels[len(labels)-1]
	if strings.EqualFold(last, "localhost") {
		return c(netip.AddrFrom4([4]byte{127, 0, 0, 1})) // whatever DNS says (RFC 6761)
	}
	if last == "" || last[0] >= '0' && last[0] <= '9' {
		return fmt.Errorf("%q is neither a name nor an address", host) // but some programs take 127.1 for one
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	list, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil //nolint:nilerr // see above
	}
	for _, a := range list {
		if err := c(a); err != nil {
			return err
		}
	}
	return nil
}
