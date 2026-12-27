package auth

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientAddr(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	for name, tc := range map[string]struct {
		peer string
		xff  []string
		want string
	}{
		"direct":                    {"192.0.2.1:5", nil, "192.0.2.1"},
		"direct, spoofed":           {"192.0.2.1:5", []string{"203.0.113.9"}, "192.0.2.1"},
		"proxy":                     {"10.0.0.1:5", []string{"203.0.113.9"}, "203.0.113.9"},
		"proxy, spoofed by client":  {"10.0.0.1:5", []string{"198.51.100.1, 203.0.113.9"}, "203.0.113.9"},
		"spoofed as a proxy":        {"10.0.0.1:5", []string{"198.51.100.1, 10.9.9.9, 203.0.113.9"}, "203.0.113.9"},
		"two proxies":               {"10.0.0.1:5", []string{"203.0.113.9, 10.0.0.2"}, "203.0.113.9"},
		"separate headers":          {"10.0.0.1:5", []string{"198.51.100.1", "203.0.113.9", "10.0.0.2"}, "203.0.113.9"},
		"no header":                 {"10.0.0.1:5", nil, "10.0.0.1"},
		"junk":                      {"10.0.0.1:5", []string{"203.0.113.9, unknown"}, "10.0.0.1"},
		"junk behind another proxy": {"10.0.0.1:5", []string{"junk, 10.0.0.2"}, "10.0.0.2"},
		"client in the network":     {"10.0.0.1:5", []string{"10.7.7.7"}, "10.7.7.7"},
		"with port":                 {"10.0.0.1:5", []string{"203.0.113.9:1234"}, "203.0.113.9"},
		"IPv6":                      {"[fd00::1]:5", []string{"2001:db8::1"}, "2001:db8::1"},
		"IPv6 with port":            {"[fd00::1]:5", []string{"[2001:db8::1]:99"}, "2001:db8::1"},
		"IPv4 in IPv6":              {"[::ffff:10.0.0.1]:5", []string{"::ffff:203.0.113.9"}, "203.0.113.9"},
	} {
		r := httptest.NewRequest("POST", "/web/login", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := ClientAddr(r, trusted).String(); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

func TestLoginLimiter_behindProxy(t *testing.T) {
	l := NewLoginLimiter(netip.MustParsePrefix("10.0.0.0/8"))
	attempt := func(peer, xff string) bool {
		r := httptest.NewRequest("POST", "/web/login", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", xff)
		return l.Attempt(r, "alice")
	}
	for i := range maxFailuresPerUser {
		// The attacker writes another address into the header each time; the proxy appends the real one.
		if !attempt("10.0.0.1:1", netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String()+", 203.0.113.9") {
			t.Fatalf("attempt %d blocked", i+1)
		}
	}
	if attempt("10.0.0.1:1", "192.0.2.77, 203.0.113.9") {
		t.Error("a made-up address evaded the limit")
	}
	if !attempt("10.0.0.1:1", "203.0.113.10") {
		t.Error("another user behind the proxy is blocked too")
	}
	for range maxFailuresPerUser + 1 {
		attempt("192.0.2.1:1", "203.0.113.11") // not a proxy
	}
	if !attempt("10.0.0.1:1", "203.0.113.11") {
		t.Error("someone who bypasses the proxy used up another's attempts")
	}
}
