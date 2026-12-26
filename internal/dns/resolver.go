package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	queryTimeout = 5 * time.Second
	// txtTimeout outlasts a resolver's cached copy of the TXT set from an earlier challenge.
	txtTimeout = 3 * time.Minute
)

// resolver queries recursive DNS servers: those given, or the system's.
type resolver struct{ servers []string }

func withPort(servers []string) []string {
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		out = append(out, s)
	}
	return out
}

// cname returns the target of the CNAME at name, or "" if there is none.
func (r resolver) cname(ctx context.Context, name string) (string, error) {
	servers := r.servers
	if len(servers) == 0 {
		conf, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil {
			return "", err
		}
		servers = withPort(conf.Servers)
	}
	errs := []error{errors.New("no DNS server answered")}
	for _, server := range servers {
		answer, err := query(ctx, server, name, dns.TypeCNAME)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, rr := range answer {
			if c, ok := rr.(*dns.CNAME); ok && strings.EqualFold(c.Hdr.Name, name) {
				return c.Target, nil
			}
		}
		return "", nil
	}
	return "", errors.Join(errs...)
}

// waitTXT waits until one of the servers returns value for name.
func (r resolver) waitTXT(ctx context.Context, name, value string, interval time.Duration) error {
	wctx, cancel := context.WithTimeout(ctx, txtTimeout)
	defer cancel()
	for {
		var last error
		for _, server := range r.servers {
			answer, err := query(wctx, server, name, dns.TypeTXT)
			if err != nil {
				last = err
				continue
			}
			for _, rr := range answer {
				if t, ok := rr.(*dns.TXT); ok && strings.Join(t.Txt, "") == value {
					return nil
				}
			}
			last = fmt.Errorf("DNS server %s does not return the expected TXT value for %s", server, display(name))
		}
		if err := sleep(wctx, interval); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return last
		}
	}
}

// query returns the answers for name; a name that does not exist has none.
func query(ctx context.Context, server, name string, qtype uint16) ([]dns.RR, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.SetEdns0(1232, false)
	c := &dns.Client{Timeout: queryTimeout}
	resp, _, err := c.ExchangeContext(ctx, m, server)
	if resp != nil && resp.Truncated {
		c.Net = "tcp"
		resp, _, err = c.ExchangeContext(ctx, m, server)
	}
	if err != nil {
		return nil, fmt.Errorf("query DNS server %s for %s: %w", server, display(name), err)
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("DNS server %s answered %s for %s", server, dns.RcodeToString[resp.Rcode], display(name))
	}
	return resp.Answer, nil
}
