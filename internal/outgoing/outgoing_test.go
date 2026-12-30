package outgoing

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestPolicy(t *testing.T) {
	const (
		never   = "never"
		private = "private"
		public  = "public"
	)
	for address, want := range map[string]string{
		"0.0.0.0": never, "0.1.2.3": never, "::": never,
		"169.254.169.254": never, "169.254.170.2": never, "fe80::1": never, "fe80::1%eth0": never,
		"224.0.0.1": never, "239.1.1.1": never, "255.255.255.255": never, "ff02::1": never,
		"fd00:ec2::254": never, "fd20:ce::254": never, "100.100.100.200": never, "192.0.0.192": never, "168.63.129.16": never,

		"127.0.0.1": private, "127.8.8.8": private, "::1": private, "10.1.2.3": private, "172.16.0.1": private, "172.31.255.255": private,
		"192.168.1.1": private, "100.64.0.1": private, "192.0.2.1": private, "198.18.0.1": private, "240.0.0.1": private,
		"fd12:3456::1": private, "fec0::1": private, "2001:db8::1": private, "2001::1": private, "64:ff9b:1::808:808": private,

		"8.8.8.8": public, "172.32.0.1": public, "2606:4700::1111": public, "2a00:1450::1": public,

		// The same IPv4 addresses in the forms that IPv6 has for them.
		"::ffff:169.254.169.254": never, "::ffff:10.0.0.1": private, "::ffff:127.0.0.1": private, "::ffff:8.8.8.8": public,
		"::169.254.169.254": never, "::127.0.0.1": private,
		"2002:a9fe:a9fe::1": never, "2002:a00:1::1": private, "2002:808:808::1": public,
		"64:ff9b::a9fe:a9fe": never, "64:ff9b::a00:1": private, "64:ff9b::808:808": public,
	} {
		a := netip.MustParseAddr(address)
		var p Policy
		if err := p.Configured(a); (err != nil) != (want == never) {
			t.Errorf("%s from an administrator: %v", address, err)
		}
		if err := p.CustomCA(a); (err != nil) != (want != public) {
			t.Errorf("%s from an operator: %v", address, err)
		}
		all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		if err := (Policy{CustomACME: all}).CustomCA(a); (err != nil) != (want == never) {
			t.Errorf("%s from an operator, with all networks allowed: %v", address, err)
		}
		if err := (Policy{Private: []netip.Prefix{}}).Configured(a); (err != nil) != (want != public) {
			t.Errorf("%s from an administrator, with no private networks: %v", address, err)
		}
	}
	p := Policy{Private: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, CustomACME: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/16")}}
	for address, want := range map[string][2]string{
		"10.1.0.1": {"", EnvCustomACMENetworks}, "::ffff:10.1.0.1": {"", EnvCustomACMENetworks},
		"10.2.0.1": {EnvPrivateNetworks, ""}, "10.3.0.1": {EnvPrivateNetworks, EnvCustomACMENetworks},
	} {
		for i, check := range []Check{p.Configured, p.CustomCA} {
			if err := check(netip.MustParseAddr(address)); (err != nil) != (want[i] != "") || err != nil && !strings.Contains(err.Error(), want[i]) {
				t.Errorf("%s: got %v, want %q", address, err, want[i])
			}
		}
	}
}

// only permits one address.
func only(address string) Check {
	return func(a netip.Addr) error {
		if a.String() != address {
			return net.InvalidAddrError("refused " + a.String())
		}
		return nil
	}
}

func get(t *testing.T, check Check, proxy func(*http.Request) (*url.URL, error), address string) (string, error) {
	t.Helper()
	base := &http.Transport{Proxy: proxy}
	defer base.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&http.Client{Transport: check.Transport(base)}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

func listen(t *testing.T, address string, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func TestTransport(t *testing.T) {
	reached := false
	inside := listen(t, "127.0.0.2:0", func(http.ResponseWriter, *http.Request) { reached = true })
	outside := listen(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, inside.URL, http.StatusFound)
		}
		_, _ = io.WriteString(w, "hello")
	})
	check := only("127.0.0.1")
	if got, err := get(t, check, nil, outside.URL); err != nil || got != "hello" {
		t.Errorf("permitted: %q %v", got, err)
	}
	// The name is checked by the address that is dialled.
	if got, err := get(t, check, nil, strings.Replace(outside.URL, "127.0.0.1", "localhost", 1)); err != nil || got != "hello" {
		t.Errorf("name: %q %v", got, err)
	}
	_, port, _ := net.SplitHostPort(inside.Listener.Addr().String())
	for name, address := range map[string]string{
		"address": inside.URL, "redirect": outside.URL + "/redirect", "mapped": "http://[::ffff:127.0.0.2]:" + port,
	} {
		if _, err := get(t, check, nil, address); err == nil || !strings.Contains(err.Error(), "refused 127.0.0.2") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := get(t, only("::"), nil, strings.Replace(outside.URL, "127.0.0.1", "localhost", 1)); err == nil {
		t.Error("a name with a refused address was used")
	}
	if reached {
		t.Error("a refused address got a request")
	}
}

// serveDNS makes this process ask a server that answers with the addresses, a list for each lookup and then always
// the last one. Without any it does not know the name.
func serveDNS(t *testing.T, lookups ...[]string) {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	next := 0
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		switch {
		case len(lookups) == 0:
			m.Rcode = dns.RcodeNameError
		case q.Question[0].Qtype == dns.TypeA:
			for _, a := range lookups[min(next, len(lookups)-1)] {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(a)})
			}
			next++
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	before := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() {
		net.DefaultResolver = before
		_ = pc.Close()
	})
}

func TestTransport_names(t *testing.T) {
	outside := listen(t, "127.0.0.1:0", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") })
	_, port, _ := net.SplitHostPort(outside.Listener.Addr().String())
	reached := false
	listen(t, "127.0.0.2:"+port, func(http.ResponseWriter, *http.Request) { reached = true })
	address, check := "http://name.test:"+port, only("127.0.0.1")

	// Of several addresses, only a permitted one is used.
	for _, list := range [][]string{{"127.0.0.2", "127.0.0.1"}, {"127.0.0.1", "127.0.0.2"}} {
		serveDNS(t, list)
		if got, err := get(t, check, nil, address); err != nil || got != "hello" {
			t.Errorf("%v: got %q %v", list, got, err)
		}
	}
	// An answer that was harmless before does not count.
	serveDNS(t, []string{"127.0.0.1"}, []string{"127.0.0.2"})
	if got, err := get(t, check, nil, address); err != nil || got != "hello" {
		t.Errorf("first answer: got %q %v", got, err)
	}
	if _, err := get(t, check, nil, address); err == nil || !strings.Contains(err.Error(), "refused 127.0.0.2") {
		t.Errorf("changed answer: got %v", err)
	}
	if reached {
		t.Error("a refused address got a request")
	}
}

func TestTransport_proxy(t *testing.T) {
	asked := ""
	server := listen(t, "127.0.0.2:0", func(w http.ResponseWriter, r *http.Request) {
		asked = r.Host
		_, _ = io.WriteString(w, "by proxy")
	})
	proxy, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	through := func(*http.Request) (*url.URL, error) { return proxy, nil }
	check := only("8.8.8.8") // not the proxy's address, which nobody but the operator of the server can choose

	for _, host := range []string{"8.8.8.8", "unknown.invalid"} {
		if got, err := get(t, check, through, "http://"+host); err != nil || got != "by proxy" || asked != host {
			t.Errorf("%s: got %q %v, proxy asked for %q", host, got, err, asked)
		}
	}
	asked = ""
	for _, host := range []string{"127.0.0.1", "[::ffff:127.0.0.1]", "localhost", "127.1", "2130706433", "0x7f000001", "127.0.0.1.",
		"localhost.", "LOCALHOST", "a.localhost", "a.localhost."} {
		if _, err := get(t, check, through, "http://"+host); err == nil || asked != "" {
			t.Errorf("%s: got %v, proxy asked for %q", host, err, asked)
		}
	}
	// One refused address is enough, as the proxy chooses.
	serveDNS(t, []string{"8.8.8.8", "127.0.0.1"})
	if _, err := get(t, check, through, "http://name.test"); err == nil || asked != "" {
		t.Errorf("several addresses: got %v, proxy asked for %q", err, asked)
	}
	// Names for this computer need no lookup. They are refused only if its address is.
	serveDNS(t)
	for _, host := range []string{"localhost.", "a.localhost", "A.LocalHost."} {
		if _, err := get(t, check, through, "http://"+host); err == nil || asked != "" {
			t.Errorf("%s without DNS: got %v, proxy asked for %q", host, err, asked)
		}
		if got, err := get(t, only("127.0.0.1"), through, "http://"+host); err != nil || got != "by proxy" {
			t.Errorf("%s permitted: got %q %v", host, got, err)
		}
		asked = ""
	}
	// A host that is exempt from the proxy, as with NO_PROXY, is checked like any other.
	direct := func(*http.Request) (*url.URL, error) { return nil, nil }
	if _, err := get(t, check, direct, server.URL); err == nil || asked != "" {
		t.Errorf("direct: got %v", err)
	}
}
