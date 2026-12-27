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
	"testing/synctest"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/cert-herder/cert-herder/internal/dns/route53test"
	"github.com/cert-herder/cert-herder/internal/port"
)

const apexTXT = "_acme-challenge.example.com."

func testSolver(t *testing.T, fake *route53test.Server, zones []Route53Zone, resolvers ...string) *Route53Solver {
	t.Helper()
	s, err := NewRoute53Solver(fake.Config(), zones, resolvers...)
	if err != nil {
		t.Fatal(err)
	}
	s.pollMin, s.pollMax = 5*time.Millisecond, 10*time.Millisecond
	real := apiPace
	apiPace = newPacer(time.Millisecond)
	t.Cleanup(func() { apiPace = real })
	return s
}

func record(name, value string) []port.DNS01Record {
	return []port.DNS01Record{{FQDN: name, Value: value}}
}

// mustPresent publishes a value and returns a function that removes it.
func mustPresent(t *testing.T, s *Route53Solver, name, value string) func() {
	t.Helper()
	cleanUp, err := s.Present(t.Context(), record(name, value))
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := cleanUp(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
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
	if _, err := unset.Present(t.Context(), record(apexTXT, "v")); !errors.Is(err, ErrNotConfigured) {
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
	fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", TTL: 300, Values: []string{`"foreign"`, `"two" "strings"`, `"crashed"`}})
	first, err := s.Present(t.Context(), []port.DNS01Record{
		{FQDN: apexTXT, Value: "apex"}, {FQDN: "_ACME-challenge.example.com", Value: "wildcard"}, {FQDN: apexTXT, Value: "wildcard"},
	})
	if err != nil {
		t.Fatal(err)
	}
	second := mustPresent(t, s, apexTXT, "crashed") // already there, but now ours
	wantTXT(t, fake, zone, apexTXT, "foreign", `two" "strings`, "apex", "wildcard", "crashed")
	for range 2 {
		if err := first(t.Context()); err != nil {
			t.Fatal(err)
		}
		wantTXT(t, fake, zone, apexTXT, "foreign", `two" "strings`, "crashed")
	}
	second()
	wantTXT(t, fake, zone, apexTXT, "foreign", `two" "strings`)
}

func TestRoute53Solver_deletesEmptySet(t *testing.T) {
	fake, s, zone := oneZone(t)
	cleanUp := mustPresent(t, s, apexTXT, "v")
	cleanUp()
	if sets := fake.All(); sets != nil {
		t.Fatalf("left behind: %v", sets)
	}
	if zoneStates.byID[zone] != nil {
		t.Error("lock left behind")
	}
	writes := len(fake.Calls())
	cleanUp()
	if len(fake.Calls()) != writes {
		t.Error("a repeated cleanup called the API")
	}
}

// Each issuance builds its own solver, so they must coordinate without sharing one.
func TestRoute53Solver_concurrentSolvers(t *testing.T) {
	fake, _, zone := oneZone(t)
	fake.Work = 5 * time.Millisecond
	const n = 12
	cleanUps := make([]func(context.Context) error, n)
	each := func(f func(i int)) {
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { f(i) })
		}
		wg.Wait()
	}
	solvers := make([]*Route53Solver, n)
	for i := range n {
		solvers[i] = testSolver(t, fake, []Route53Zone{{Domain: "example.com", HostedZoneID: zone}})
	}
	each(func(i int) {
		var err error
		if cleanUps[i], err = solvers[i].Present(t.Context(), record(apexTXT, fmt.Sprintf("v%d", i))); err != nil {
			t.Error(err)
		}
	})
	if got := len(fake.TXT(zone, apexTXT)); got != n {
		t.Errorf("%d values present together, want %d", got, n)
	}
	each(func(i int) {
		if err := cleanUps[i](t.Context()); err != nil {
			t.Error(err)
		}
	})
	wantTXT(t, fake, zone, apexTXT)
}

// Two orders on one ACME account can be given the same authorization, and so the same value.
func TestRoute53Solver_sharedValue(t *testing.T) {
	fake, a, zone := oneZone(t)
	cleanA := mustPresent(t, a, apexTXT, "same")

	// Order B fails before it writes anything, so it has nothing to remove.
	_, unlock, err := lockZone(t.Context(), zone)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	cleanB, err := a.Present(ctx, record(apexTXT, "same"))
	unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if err := cleanB(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT, "same")

	cleanC := mustPresent(t, a, apexTXT, "same")
	cleanA()
	cleanA()
	wantTXT(t, fake, zone, apexTXT, "same")
	cleanC()
	wantTXT(t, fake, zone, apexTXT)
}

// The write is applied but its reply is lost, so nobody knows whether the value is there.
func TestRoute53Solver_lostReply(t *testing.T) {
	fake, s, zone := oneZone(t)
	lose := 1
	fake.LoseReply = func() bool { lose--; return lose >= 0 }
	cleanUp := mustPresent(t, s, apexTXT, "v")
	wantTXT(t, fake, zone, apexTXT, "v")
	lose = 1
	cleanUp()
	wantTXT(t, fake, zone, apexTXT)

	// This time the order stops at that moment.
	ctx, cancel := context.WithCancel(t.Context())
	fake.LoseReply = func() bool { fake.LoseReply = nil; cancel(); return true }
	clean, err := s.Present(ctx, record(apexTXT, "v"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	wantTXT(t, fake, zone, apexTXT, "v")
	if err := clean(t.Context()); err != nil {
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
	mustPresent(t, s, apexTXT, "ours")
	wantTXT(t, fake, zone, apexTXT, "ours", "other0", "other1", "other2")

	n := 0
	fake.BeforeChange = func() {
		n++
		fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", TTL: 60 + n, Values: []string{`"x"`}})
	}
	_, err := s.Present(t.Context(), record(apexTXT, "never"))
	if err == nil || !strings.Contains(err.Error(), "do not match the current values") || n != maxRounds {
		t.Fatalf("after %d tries: %v", n, err)
	}
}

func TestRoute53Solver_waitsForInSync(t *testing.T) {
	fake, s, _ := oneZone(t)
	fake.Delay = 100 * time.Millisecond
	published := make(chan struct{})
	fake.Publish = func(string, []string) { close(published) }
	mustPresent(t, s, apexTXT, "v")
	select {
	case <-published:
	default:
		t.Fatal("returned before the change was in sync")
	}
}

// One name that Route 53 refuses must not leave the others' values behind.
func TestRoute53Solver_oneBadNameInCleanup(t *testing.T) {
	fake, s, zone := oneZone(t)
	const other = "_acme-challenge.other.example.com."
	cleanUp, err := s.Present(t.Context(), append(record(apexTXT, "v"), record(other, "v")...))
	if err != nil {
		t.Fatal(err)
	}
	ttl := 100
	fake.BeforeChange = func() { // always changing under us
		ttl++
		fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", TTL: ttl, Values: []string{`"v"`}})
	}
	if err := cleanUp(t.Context()); err == nil {
		t.Error("expected an error")
	}
	wantTXT(t, fake, zone, other)
	fake.BeforeChange = nil
	if err := cleanUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT)
}

// Uses the real pace and backoff, a rate below what AWS grants, and a zone full of other records.
func TestRoute53Solver_manyNames(t *testing.T) {
	defer func(p *pacer) { apiPace = p }(apiPace)
	real := apiPace.interval
	for _, tc := range []struct{ orders, names int }{{1, 25}, {1, 50}, {1, 100}, {6, 50}} {
		t.Run(fmt.Sprintf("%d orders of %d", tc.orders, tc.names), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				apiPace = newPacer(real)
				id := fmt.Sprintf("MANY%dX%d", tc.orders, tc.names)
				fake := route53test.New(t, map[string]string{id + "A": "example.com", id + "B": "example.org"})
				fake.Rate, fake.Burst, fake.Work, fake.Delay = 5, 5, 50*time.Millisecond, time.Second
				for i := range 700 {
					fake.Set(id+"A", route53test.RecordSet{Name: fmt.Sprintf("n%d.example.com.", i), Type: "A", TTL: 60, Values: []string{"192.0.2.1"}})
				}
				var wg sync.WaitGroup
				for o := range tc.orders {
					wg.Go(func() {
						var records []port.DNS01Record
						for i := range tc.names {
							// Some names are shared between the orders.
							name := fmt.Sprintf("_acme-challenge.n%d.example.%s.", i*7, []string{"com", "org"}[i%2])
							records = append(records, port.DNS01Record{FQDN: name, Value: fmt.Sprintf("%043d", o*1000+i)})
						}
						s, err := NewRoute53Solver(fake.Config(), []Route53Zone{
							{Domain: "example.com", HostedZoneID: id + "A"}, {Domain: "example.org", HostedZoneID: id + "B"},
						})
						if err != nil {
							t.Error(err)
							return
						}
						cleanUp, err := s.Present(t.Context(), records)
						if err != nil {
							t.Error(err)
						}
						all := fake.All()
						for _, r := range records {
							if !slices.Contains(all, r.FQDN+" "+quote(r.Value)) {
								t.Errorf("%s missing", r.FQDN)
							}
						}
						ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
						defer cancel()
						if err := cleanUp(ctx); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				if left := fake.All(); left != nil {
					t.Errorf("%d values left behind", len(left))
				}
				if n := fake.Refused(); n != 0 {
					t.Errorf("%d requests throttled", n)
				}
				if n := len(fake.Calls()); n > 40*tc.orders {
					t.Errorf("%d calls", n)
				}
			})
		})
	}
}

// Another program uses up most of the account's quota.
func TestRoute53Solver_throttledByOthers(t *testing.T) {
	defer func(p *pacer) { apiPace = p }(apiPace)
	real := apiPace.interval
	synctest.Test(t, func(t *testing.T) {
		apiPace = newPacer(real)
		const zone = "Z1"
		fake := route53test.New(t, map[string]string{zone: "example.com"})
		s, err := NewRoute53Solver(fake.Config(), []Route53Zone{{Domain: "example.com", HostedZoneID: zone}})
		if err != nil {
			t.Fatal(err)
		}
		fake.Rate, fake.Burst = 1.5, 1
		mustPresent(t, s, apexTXT, "v")()
		wantTXT(t, fake, zone, apexTXT)
		if fake.Refused() == 0 {
			t.Error("nothing was throttled")
		}
	})
}

func TestRoute53Solver_requestLimits(t *testing.T) {
	fake, s, zone := oneZone(t)
	long := strings.Repeat("x", 200)
	var records []port.DNS01Record
	for i := range 200 { // over 32000 characters
		records = append(records, port.DNS01Record{FQDN: fmt.Sprintf("_acme-challenge.n%d.example.com.", i), Value: long})
	}
	var many []string // over 1000 values with the others
	for i := range 390 {
		many = append(many, fmt.Sprintf(`"%d"`, i))
	}
	for i := range 3 {
		fake.Set(zone, route53test.RecordSet{Name: records[i].FQDN, Type: "TXT", TTL: 60, Values: many})
	}
	cleanUp, err := s.Present(t.Context(), records)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(fake.All()); n != 200+3*390 {
		t.Errorf("%d values", n)
	}
	if err := cleanUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(fake.All()); n != 3*390 {
		t.Errorf("%d values after cleanup", n)
	}
}

// Route 53 lists a-b before a, unlike a comparison label by label. A page ending between them
// must not hide a set.
func TestRoute53Zone_recordSets(t *testing.T) {
	fake, s, zone := oneZone(t)
	var names []string
	for i := range 45 {
		for _, host := range []string{"a%d", "a%d-b", "x.a%d", "a%dz"} {
			name := "_acme-challenge." + fmt.Sprintf(host, i) + ".example.com."
			names = append(names, name)
			fake.Set(zone, route53test.RecordSet{Name: name, Type: "TXT", TTL: 60, Values: []string{`"v"`}})
			fake.Set(zone, route53test.RecordSet{Name: name, Type: "MX", TTL: 60, Values: []string{`1 m.`}})
		}
	}
	for _, skim := range []bool{true, false} {
		got, err := s.zones[0].recordSets(t.Context(), names, skim)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if len(got[n]) != 2 {
				t.Errorf("skim %v: %d sets at %s", skim, len(got[n]), n)
			}
		}
	}
	if n := len(fake.Calls()); n > 3+len(names) {
		t.Errorf("%d calls", n)
	}
}

func TestRoute53Solver_cancelled(t *testing.T) {
	fake, s, zone := oneZone(t)
	fake.Delay = time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	// Cancelled while the write is in flight: its outcome must still be known.
	fake.BeforeChange = func() { cancel(); time.Sleep(20 * time.Millisecond) }
	cleanUp, err := s.Present(ctx, record(apexTXT, "v"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	wantTXT(t, fake, zone, apexTXT, "v")
	if err := cleanUp(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if err := cleanUp(t.Context()); err != nil { // cleanup can be repeated after it failed
		t.Fatal(err)
	}
	wantTXT(t, fake, zone, apexTXT)
}

func TestRoute53Solver_routingPolicy(t *testing.T) {
	fake, s, zone := oneZone(t)
	weight := 1
	fake.Set(zone, route53test.RecordSet{Name: apexTXT, Type: "TXT", SetIdentifier: "a", Weight: &weight, TTL: 60, Values: []string{`"x"`}})
	if _, err := s.Present(t.Context(), record(apexTXT, "v")); err == nil || !strings.Contains(err.Error(), "routing policy") {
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
		mustPresent(t, s, name, "v")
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
			"_acme-challenge.attack.net.":      "_dmarc.example.com.",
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
		cleanUp := mustPresent(t, s, name, "v")
		wantTXT(t, fake, "CNAMES", at, "v")
		cleanUp()
		wantTXT(t, fake, "CNAMES", at)
	}
	for name, want := range map[string]string{
		"_acme-challenge.unknown.net.":      "no configured zone contains _acme-challenge.unknown.net",
		"_acme-challenge.elsewhere.net.":    "_acme-challenge.elsewhere.net is an alias for challenge.acme-dns.test",
		"_acme-challenge.loop.example.com.": "too many CNAMEs",
		"_acme-challenge.attack.net.":       "refusing to write a challenge for _acme-challenge.attack.net at _dmarc.example.com",
		"_dmarc.example.com.":               "must start with _acme-challenge.",
	} {
		// A good name in the same order must not be written either.
		_, err := s.Present(t.Context(), append(record(apexTXT, "v"), record(name, "v")...))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if left := fake.All(); left != nil {
		t.Errorf("written: %v", left)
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

	mustPresent(t, testSolver(t, fake, zones, local, public), apexTXT, "v")
	if queries.Load() != 3 {
		t.Errorf("%d queries", queries.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := testSolver(t, fake, zones, local).Present(ctx, record(apexTXT, "v"))
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "check that the domain is delegated") {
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

func TestPacer(t *testing.T) {
	const interval = 100 * time.Millisecond
	p := newPacer(interval)
	start := time.Now()
	if err := p.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithTimeout(t.Context(), interval/10)
	defer cancel()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if err := p.wait(cancelled); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("got %v", err)
			}
		})
	}
	wg.Wait()
	for range 2 {
		if err := p.wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 2*interval || d > 10*interval {
		t.Errorf("three requests took %s; those that gave up must not count", d)
	}
}
