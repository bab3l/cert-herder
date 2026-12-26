package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/cert-herder/cert-herder/internal/dns/route53test"
)

const apexTXT = "_acme-challenge.example.com."

func testSolver(t *testing.T, fake *route53test.Server, zones []Route53Zone, resolvers ...string) *Route53Solver {
	t.Helper()
	s, err := NewRoute53Solver(fake.Config(), zones, resolvers...)
	if err != nil {
		t.Fatal(err)
	}
	s.pollMin, s.pollMax = 5*time.Millisecond, 10*time.Millisecond
	return s
}

// oneZone gives each test its own hosted zone ID, because locks are shared by ID.
func oneZone(t *testing.T) (*route53test.Server, *Route53Solver, string) {
	t.Helper()
	id := "Z" + strings.ToUpper(strings.ReplaceAll(t.Name(), "/", ""))
	fake := route53test.New(t, map[string]string{id: "example.com"})
	return fake, testSolver(t, fake, []Route53Zone{{Domain: "example.com", HostedZoneID: id}}), id
}

func wantTXT(t *testing.T, fake *route53test.Server, zone, name string, values ...string) {
	t.Helper()
	got := fake.TXT(zone, name)
	slices.Sort(got)
	want := make([]string, 0, len(values))
	for _, v := range values {
		want = append(want, quote(v))
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("TXT %s: got %v, want %v", name, got, want)
	}
}

func TestNewRoute53Solver_rejects(t *testing.T) {
	cfg := route53test.New(t, nil).Config()
	for name, zones := range map[string][]Route53Zone{
		"none":      nil,
		"no ID":     {{Domain: "example.com"}},
		"no domain": {{Domain: ".", HostedZoneID: "Z1"}},
		"duplicate": {{Domain: "example.com", HostedZoneID: "Z1"}, {Domain: "Example.com.", HostedZoneID: "Z2"}},
	} {
		if _, err := NewRoute53Solver(cfg, zones); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	var unset *Route53Solver
	if err := unset.Present(t.Context(), apexTXT, "v"); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("nil solver: %v", err)
	}
}

func TestRoute53Solver_zoneFor(t *testing.T) {
	s := testSolver(t, route53test.New(t, nil), []Route53Zone{
		{Domain: "example.com", HostedZoneID: "PARENT"},
		{Domain: "Sub.Example.COM.", HostedZoneID: "/hostedzone/CHILD"},
		{Domain: "example.org", HostedZoneID: "ORG"},
	})
	for name, want := range map[string]string{
		"_acme-challenge.example.com.":         "PARENT",
		"_acme-challenge.www.example.com":      "PARENT",
		"_ACME-challenge.a.SUB.example.com.":   "CHILD",
		"_acme-challenge.sub.example.com":      "CHILD",
		"_acme-challenge.notsub.example.com":   "PARENT",
		"_acme-challenge.example.org":          "ORG",
		"_acme-challenge.badexample.org":       "",
		"_acme-challenge.example.com.evil.net": "",
	} {
		got := ""
		if z := s.zoneFor(canonical(name)); z != nil {
			got = z.id
		}
		if got != want {
			t.Errorf("%s: zone %q, want %q", name, got, want)
		}
	}
}

func TestRoute53Solver_sharedName(t *testing.T) {
	fake, s, zone := oneZone(t)
	fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", TTL: 300, Values: []string{`"foreign"`, `"two" "strings"`}})
	for _, v := range []string{"apex", "wildcard", "wildcard"} { // the last as after a crash or lost reply
		if err := s.Present(t.Context(), apexTXT, v); err != nil {
			t.Fatal(err)
		}
	}
	wantTXT(t, fake, zone, apexTXT, "foreign", `two" "strings`, "apex", "wildcard")
	for _, v := range []string{"apex", "apex", "wildcard", "wildcard", "wildcard"} {
		if err := s.CleanUp(t.Context(), apexTXT, v); err != nil {
			t.Fatal(err)
		}
	}
	wantTXT(t, fake, zone, apexTXT, "foreign", `two" "strings`)
}

func TestRoute53Solver_deletesEmptySet(t *testing.T) {
	fake, s, zone := oneZone(t)
	if err := s.CleanUp(t.Context(), apexTXT, "never written"); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(fake.Calls(), "ChangeResourceRecordSets") {
		t.Fatal("cleanup of a missing value wrote to the zone")
	}
	if err := s.Present(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanUp(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT)
	if len(txtSets.byName) != 0 {
		t.Errorf("locks left behind: %v", txtSets.byName)
	}
}

// Each issuance builds its own solver, so they must coordinate without sharing one.
func TestRoute53Solver_concurrentSolvers(t *testing.T) {
	fake, _, zone := oneZone(t)
	var rejected atomic.Int32
	seen := map[string]bool{}
	var mu sync.Mutex
	fake.Publish = func(_ string, values []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, v := range values {
			seen[v] = true
		}
	}
	const n = 12
	var wg sync.WaitGroup
	present := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(n)
	for i := range n {
		s := testSolver(t, fake, []Route53Zone{{Domain: "example.com", HostedZoneID: zone}})
		wg.Go(func() {
			v := fmt.Sprintf("v%d", i)
			err := s.Present(t.Context(), apexTXT, v)
			ready.Done()
			if err != nil {
				rejected.Add(1)
				t.Error(err)
				return
			}
			<-present
			if err := s.CleanUp(t.Context(), apexTXT, v); err != nil {
				t.Error(err)
			}
		})
	}
	ready.Wait()
	if got := len(fake.TXT(zone, apexTXT)); got != n {
		t.Errorf("%d values present together, want %d", got, n)
	}
	close(present)
	wg.Wait()
	wantTXT(t, fake, zone, apexTXT)
}

// Two orders on one ACME account can be given the same authorization, and so the same value.
func TestRoute53Solver_sharedValue(t *testing.T) {
	fake, a, zone := oneZone(t)
	b := testSolver(t, fake, []Route53Zone{{Domain: "example.com", HostedZoneID: zone}})
	for _, s := range []*Route53Solver{a, b} {
		if err := s.Present(t.Context(), apexTXT, "same"); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.CleanUp(t.Context(), apexTXT, "same"); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT, "same")
	if err := b.CleanUp(t.Context(), apexTXT, "same"); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT)
}

// Another process can change the set between our read and our write.
func TestRoute53Solver_changedMeanwhile(t *testing.T) {
	fake, s, zone := oneZone(t)
	var other []string
	fake.BeforeChange = func() {
		if len(other) < 3 {
			other = append(other, fmt.Sprintf(`"other%d"`, len(other)))
			fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", TTL: 60, Values: other})
		}
	}
	if err := s.Present(t.Context(), apexTXT, "ours"); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT, "ours", "other0", "other1", "other2")

	n := 0
	fake.BeforeChange = func() {
		n++
		fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", TTL: 60 + n, Values: []string{`"x"`}})
	}
	err := s.Present(t.Context(), apexTXT, "never")
	if err == nil || !strings.Contains(err.Error(), "do not match the current values") || n != maxEdits {
		t.Fatalf("after %d tries: %v", n, err)
	}
}

func TestRoute53Solver_waitsForInSync(t *testing.T) {
	fake, s, _ := oneZone(t)
	fake.Delay = 100 * time.Millisecond
	published := make(chan struct{})
	fake.Publish = func(string, []string) { close(published) }
	if err := s.Present(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-published:
	default:
		t.Fatal("returned before the change was in sync")
	}
}

func TestRoute53Solver_throttled(t *testing.T) {
	fake, s, zone := oneZone(t)
	fake.Throttle(apiAttempts - 1)
	if err := s.Present(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	fake.Throttle(apiAttempts - 1)
	if err := s.CleanUp(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT)
}

func TestRoute53Solver_cancelled(t *testing.T) {
	fake, s, zone := oneZone(t)
	fake.Delay = time.Hour
	fake.Publish = nil
	ctx, cancel := context.WithCancel(t.Context())
	// Cancelled while the write is in flight: its outcome must still be known.
	fake.BeforeChange = func() { cancel(); time.Sleep(20 * time.Millisecond) }
	if err := s.Present(ctx, apexTXT, "v"); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	wantTXT(t, fake, zone, apexTXT, "v")
	if err := s.CleanUp(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT)

	set, unlock, err := lockTXT(t.Context(), zone+"/"+apexTXT)
	if err != nil || set == nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel = context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := s.Present(ctx, apexTXT, "v"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for the lock: %v", err)
	}
}

func TestRoute53Solver_routingPolicy(t *testing.T) {
	fake, s, zone := oneZone(t)
	weight := 1
	fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", SetIdentifier: "a", Weight: &weight, TTL: 60, Values: []string{`"x"`}})
	if err := s.Present(t.Context(), apexTXT, "v"); err == nil || !strings.Contains(err.Error(), "routing policy") {
		t.Fatalf("got %v", err)
	}
}

func TestRoute53Solver_assumesRolePerZone(t *testing.T) {
	fake := route53test.New(t, map[string]string{"ROLEA": "example.com", "ROLEB": "example.org"})
	s := testSolver(t, fake, []Route53Zone{
		{Domain: "example.com", HostedZoneID: "ROLEA", RoleARN: "arn:aws:iam::123456789012:role/dns", Region: "eu-west-1"},
		{Domain: "example.org", HostedZoneID: "ROLEB"},
	})
	for name, wantKey := range map[string]string{apexTXT: "ASSUMED", "_acme-challenge.example.org.": "BASE"} {
		if err := s.Present(t.Context(), name, "v"); err != nil {
			t.Fatal(err)
		}
		keys := fake.AccessKeys()
		if got := keys[len(keys)-1]; got != wantKey {
			t.Errorf("%s: signed by %s, want %s", name, got, wantKey)
		}
	}
	if n := len(slices.DeleteFunc(fake.Calls(), func(c string) bool { return c != "AssumeRole" })); n != 1 {
		t.Errorf("assumed the role %d times", n)
	}
}

// dnsServer answers TXT and CNAME queries from records, and anything else with nothing.
func dnsServer(t *testing.T, records func(name string, qtype uint16) []string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		question := q.Question[0]
		for _, r := range records(question.Name, question.Qtype) {
			rr, err := mdns.NewRR(question.Name + " 60 IN " + mdns.TypeToString[question.Qtype] + " " + r)
			if err != nil {
				t.Error(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestRoute53Solver_followsCNAME(t *testing.T) {
	fake := route53test.New(t, map[string]string{"CNAMES": "example.com"})
	resolver := dnsServer(t, func(name string, qtype uint16) []string {
		target := map[string]string{
			"_acme-challenge.outside.net.":     "_acme-challenge.inside.example.com.",
			"_acme-challenge.elsewhere.net.":   "challenge.acme-dns.test.",
			"_acme-challenge.wild.example.com": "wrong.example.com.", // must not be asked
		}[name]
		if qtype != mdns.TypeCNAME || target == "" {
			return nil
		}
		return []string{target}
	})
	s := testSolver(t, fake, []Route53Zone{{Domain: "example.com", HostedZoneID: "CNAMES"}}, resolver)
	s.checkDNS = false
	fake.Set("CNAMES", route53test.RecordSet{Name: "_acme-challenge.inside.example.com.", Type: "CNAME", TTL: 60, Values: []string{"_acme-challenge.Final.example.com"}})
	fake.Set("CNAMES", route53test.RecordSet{Name: "_acme-challenge.loop.example.com.", Type: "CNAME", TTL: 60, Values: []string{"_acme-challenge.loop.example.com."}})
	fake.Set("CNAMES", route53test.RecordSet{Name: `\052.example.com.`, Type: "CNAME", TTL: 60, Values: []string{"host.example.com"}})

	for name, at := range map[string]string{
		"_acme-challenge.outside.net.":      "_acme-challenge.final.example.com.",
		"_acme-challenge.wild.example.com.": "_acme-challenge.wild.example.com.",
	} {
		if err := s.Present(t.Context(), name, "v"); err != nil {
			t.Fatal(err)
		}
		wantTXT(t, fake, "CNAMES", at, "v")
		if err := s.CleanUp(t.Context(), name, "v"); err != nil {
			t.Fatal(err)
		}
		wantTXT(t, fake, "CNAMES", at)
	}
	for name, want := range map[string]string{
		"_acme-challenge.unknown.net.":      "no configured zone contains _acme-challenge.unknown.net",
		"_acme-challenge.elsewhere.net.":    "_acme-challenge.elsewhere.net is an alias for challenge.acme-dns.test",
		"_acme-challenge.loop.example.com.": "too many CNAMEs",
	} {
		if err := s.Present(t.Context(), name, "v"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRoute53Solver_checksGivenResolvers(t *testing.T) {
	fake, _, zone := oneZone(t)
	zones := []Route53Zone{{Domain: "example.com", HostedZoneID: zone}}
	var queries atomic.Int32
	// A resolver that still has the previous answer cached.
	public := dnsServer(t, func(_ string, qtype uint16) []string {
		if qtype == mdns.TypeTXT && queries.Add(1) > 2 {
			return []string{`"old"`, `"v"`}
		}
		return []string{`"old"`}
	})
	// The home network's view of the domain never has the record.
	local := dnsServer(t, func(string, uint16) []string { return nil })

	if err := testSolver(t, fake, zones, local, public).Present(t.Context(), apexTXT, "v"); err != nil {
		t.Fatal(err)
	}
	if queries.Load() != 3 {
		t.Errorf("%d queries", queries.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := testSolver(t, fake, zones, local).Present(ctx, apexTXT, "v")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "check that example.com is delegated") {
		t.Fatalf("got %v", err)
	}
}

func TestWithPort(t *testing.T) {
	got := withPort([]string{"1.1.1.1", "9.9.9.9:5353", "2606:4700::1111", "[2606:4700::1111]:53"})
	want := []string{"1.1.1.1:53", "9.9.9.9:5353", "[2606:4700::1111]:53", "[2606:4700::1111]:53"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
