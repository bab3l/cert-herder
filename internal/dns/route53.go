package dns

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

const (
	challengePrefix = "_acme-challenge."
	challengeTTL    = 60
	maxCNAMEs       = 8
	inSyncTimeout   = 5 * time.Minute

	// A rejected edit is tried again this often; the later tries send each name on its own, so
	// that one bad name does not hold back the rest.
	maxRounds     = 6
	batchedRounds = 3

	// Route 53's limits for one change request are 1000 values and 32000 characters.
	maxBatchValues = 1000
	maxBatchChars  = 32000
)

// Route53Zone is a hosted zone that may hold challenge records.
type Route53Zone struct {
	Domain       string
	HostedZoneID string
	Region       string // optional; Route 53 is global, so this only selects the STS endpoint and AWS partition
	RoleARN      string // optional role to assume
}

// Route53Solver publishes challenge TXT records in the hosted zone that serves each name.
// docs/route53.md lists the permissions it needs.
type Route53Solver struct {
	zones            []route53Zone
	resolver         resolver
	checkDNS         bool
	pollMin, pollMax time.Duration
}

type route53Zone struct {
	domain string // lower case with a trailing dot
	id     string
	api    *route53.Client
}

var _ port.DNS01Solver = (*Route53Solver)(nil)

// NewRoute53Solver returns a solver for the given zones, using cfg's credentials to call Route 53
// or to assume a zone's role.
//
// Present always waits until Route 53 reports that all its name servers have the record. If
// resolvers (host or host:port) are given, it then also waits until one of them returns the
// record, which finds a domain that is not delegated to the zone. They are also used to follow
// CNAMEs outside the zones, in place of the system's resolvers. With split-horizon DNS, name
// public resolvers.
func NewRoute53Solver(cfg aws.Config, zones []Route53Zone, resolvers ...string) (*Route53Solver, error) {
	if len(zones) == 0 {
		return nil, fmt.Errorf("%w: no Route 53 zones", ErrNotConfigured)
	}
	s := &Route53Solver{
		resolver: resolver{servers: withPort(resolvers)}, checkDNS: len(resolvers) > 0,
		pollMin: 2 * time.Second, pollMax: 10 * time.Second,
	}
	type access struct{ region, role string }
	clients := map[access]*route53.Client{}
	for _, z := range zones {
		domain, id := canonical(z.Domain), strings.TrimPrefix(strings.TrimSpace(z.HostedZoneID), "/hostedzone/")
		if domain == "." || id == "" {
			return nil, fmt.Errorf("%w: zone %q needs a domain and a hosted zone ID", ErrNotConfigured, z.Domain)
		}
		if slices.ContainsFunc(s.zones, func(o route53Zone) bool { return o.domain == domain }) {
			return nil, fmt.Errorf("zone %s is configured twice", display(domain))
		}
		key := access{z.Region, z.RoleARN}
		if clients[key] == nil {
			clients[key] = newRoute53Client(cfg, z.Region, z.RoleARN)
		}
		s.zones = append(s.zones, route53Zone{domain: domain, id: id, api: clients[key]})
	}
	return s, nil
}

func newRoute53Client(cfg aws.Config, region, roleARN string) *route53.Client {
	cfg = cfg.Copy()
	if region != "" {
		cfg.Region = region
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if roleARN != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), roleARN,
			func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = "cert-herder" }))
	}
	cfg.RetryMaxAttempts = 0
	return route53.NewFromConfig(cfg, func(o *route53.Options) { o.Retryer = aws.NopRetryer{} }) // see call
}

// written is a value this solver may have added to a zone.
type written struct {
	zone *route53Zone
	txt  txtValue
	held bool // counted in the zone's uses
}

// Present implements [port.DNS01Solver]. Values already in a TXT set are kept. The changes of an
// order go to each zone in as few requests as possible.
func (s *Route53Solver) Present(ctx context.Context, records []port.DNS01Record) (func(context.Context) error, error) {
	p := &presented{}
	return p.cleanUp, s.present(ctx, p, records)
}

func (s *Route53Solver) present(ctx context.Context, p *presented, records []port.DNS01Record) error {
	// Nothing is written unless every name has a place.
	byZone, err := s.locate(ctx, records)
	if err != nil {
		return err
	}
	type change struct {
		zone *route53Zone
		id   string
	}
	var changes []change
	for i := range s.zones {
		z := &s.zones[i]
		if len(byZone[z]) == 0 {
			continue
		}
		ids, err := p.add(ctx, z, byZone[z])
		if err != nil {
			return err
		}
		for _, id := range ids {
			changes = append(changes, change{z, id})
		}
	}
	deadline, cancel := context.WithTimeout(ctx, inSyncTimeout)
	defer cancel()
	deadline, end := telemetry.Start(deadline, "dns.wait_in_sync")
	for _, c := range changes {
		if err := c.zone.waitInSync(deadline, c.id, s.pollMin, s.pollMax); err != nil {
			end(err)
			return err
		}
	}
	end(nil)
	if !s.checkDNS {
		return nil
	}
	ctx, end = telemetry.Start(ctx, "dns.wait_public")
	defer func() { end(nil) }() // unless it ended with an error
	for _, r := range records {
		if err := s.resolver.waitTXT(ctx, canonical(r.FQDN), r.Value, s.pollMin); err != nil {
			end(err)
			return fmt.Errorf("the record is in Route 53 but not in public DNS; check that the domain is delegated to the configured hosted zone's name servers: %w", err)
		}
	}
	return nil
}

// presented is what one Present call may have written.
type presented struct {
	mu     sync.Mutex
	values []*written
}

func (p *presented) add(ctx context.Context, z *route53Zone, values []txtValue) (changeIDs []string, err error) {
	state, unlock, err := lockZone(ctx, z.id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	add := map[string][]string{}
	p.mu.Lock()
	for _, v := range values {
		state.uses[v]++
		p.values = append(p.values, &written{zone: z, txt: v, held: true})
		add[v.name] = append(add[v.name], quote(v.value))
	}
	p.mu.Unlock()
	return z.editTXT(ctx, slices.Sorted(maps.Keys(add)), func(name string, current []string) ([]string, bool) {
		// Written again even if already there: only a change of our own can be waited for.
		for _, v := range add[name] {
			if !slices.Contains(current, v) {
				current = append(current, v)
			}
		}
		return current, true
	})
}

// cleanUp removes the values from their TXT sets, and each set itself once empty.
func (p *presented) cleanUp(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	byZone := map[*route53Zone][]*written{}
	for _, w := range p.values {
		byZone[w.zone] = append(byZone[w.zone], w)
	}
	var errs []error
	for z, values := range byZone {
		if err := z.remove(ctx, values); err != nil {
			errs = append(errs, err)
			continue
		}
		p.values = slices.DeleteFunc(p.values, func(w *written) bool { return w.zone == z })
	}
	return errors.Join(errs...)
}

func (z *route53Zone) remove(ctx context.Context, values []*written) error {
	state, unlock, err := lockZone(ctx, z.id)
	if err != nil {
		return err
	}
	defer unlock()
	remove := map[string][]string{}
	for _, w := range values {
		if w.held {
			w.held = false
			if state.uses[w.txt]--; state.uses[w.txt] == 0 {
				delete(state.uses, w.txt)
			}
		}
		if state.uses[w.txt] == 0 {
			remove[w.txt.name] = append(remove[w.txt.name], quote(w.txt.value))
		}
	}
	_, err = z.editTXT(ctx, slices.Sorted(maps.Keys(remove)), func(name string, current []string) ([]string, bool) {
		left := slices.DeleteFunc(slices.Clone(current), func(v string) bool { return slices.Contains(remove[name], v) })
		return left, len(left) < len(current)
	})
	return err
}

// locate returns the TXT values to write in each zone, following CNAMEs. Within our zones it asks
// Route 53, not DNS: a local resolver may answer differently, and would report a wildcard CNAME
// that no longer applies once the TXT set exists.
func (s *Route53Solver) locate(ctx context.Context, records []port.DNS01Record) (map[*route53Zone][]txtValue, error) {
	if s == nil || len(s.zones) == 0 {
		return nil, ErrNotConfigured
	}
	at := map[string]string{} // name asked for to where its CNAMEs have led so far
	for _, r := range records {
		at[canonical(r.FQDN)] = canonical(r.FQDN)
	}
	pending := slices.Sorted(maps.Keys(at))
	for range maxCNAMEs {
		names := map[*route53Zone][]string{}
		for _, start := range pending {
			name := at[start]
			for hops := 0; s.zoneFor(name) == nil; hops++ {
				target, err := s.resolver.cname(ctx, name)
				switch {
				case err != nil:
					return nil, fmt.Errorf("no configured zone contains %s, and looking for a CNAME there failed: %w", display(name), err)
				case target == "" && name == start:
					return nil, fmt.Errorf("no configured zone contains %s", display(name))
				case target == "":
					return nil, fmt.Errorf("%s is an alias for %s, which no configured zone contains", display(start), display(name))
				case hops == maxCNAMEs:
					return nil, fmt.Errorf("too many CNAMEs from %s", display(start))
				}
				name = canonical(target)
			}
			// Whoever controls the alias must not choose which of our records to write.
			if !strings.HasPrefix(name, challengePrefix) {
				return nil, fmt.Errorf("refusing to write a challenge for %s at %s: the name must start with %s", display(start), display(name), challengePrefix)
			}
			at[start] = name
			z := s.zoneFor(name)
			names[z] = append(names[z], name)
		}
		sets := map[string][]types.ResourceRecordSet{}
		for z, n := range names {
			found, err := z.recordSets(ctx, n, true)
			if err != nil {
				return nil, err
			}
			maps.Copy(sets, found)
		}
		pending = slices.DeleteFunc(pending, func(start string) bool {
			for _, rs := range sets[at[start]] {
				if rs.Type == types.RRTypeCname && len(rs.ResourceRecords) > 0 {
					at[start] = canonical(aws.ToString(rs.ResourceRecords[0].Value))
					return false
				}
			}
			return true
		})
		if len(pending) == 0 {
			byZone := map[*route53Zone][]txtValue{}
			for _, r := range records {
				name := at[canonical(r.FQDN)]
				z, v := s.zoneFor(name), txtValue{name, r.Value}
				if !slices.Contains(byZone[z], v) {
					byZone[z] = append(byZone[z], v)
				}
			}
			return byZone, nil
		}
	}
	return nil, fmt.Errorf("too many CNAMEs from %s", display(pending[0]))
}

func (s *Route53Solver) zoneFor(name string) *route53Zone {
	var best *route53Zone
	for i, z := range s.zones {
		if (name == z.domain || strings.HasSuffix(name, "."+z.domain)) && (best == nil || len(z.domain) > len(best.domain)) {
			best = &s.zones[i]
		}
	}
	return best
}

// recordSets returns every record set at each of the names. With skim set, one page can answer
// for several names; otherwise each is listed on its own.
func (z *route53Zone) recordSets(ctx context.Context, names []string, skim bool) (map[string][]types.ResourceRecordSet, error) {
	found := map[string][]types.ResourceRecordSet{}
	names = slices.Clone(names)
	slices.SortFunc(names, compareNames)
	names = slices.Compact(names)
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[n] = true
	}
	for len(names) > 0 {
		start := names[0]
		next := &route53.ListResourceRecordSetsInput{HostedZoneId: aws.String(z.id), StartRecordName: aws.String(start), MaxItems: aws.Int32(300)}
		if !skim {
			wanted = map[string]bool{start: true}
		}
		for {
			page, err := call(ctx, false, func(ctx context.Context) (*route53.ListResourceRecordSetsOutput, error) {
				return z.api.ListResourceRecordSets(ctx, next)
			})
			if err != nil {
				return nil, z.wrap("list records", names, err)
			}
			for _, rs := range page.ResourceRecordSets {
				if name := canonical(aws.ToString(rs.Name)); wanted[name] {
					found[name] = append(found[name], rs)
				}
			}
			reached := canonical(aws.ToString(page.NextRecordName))
			// The page can stop between the sets of one name.
			within := page.IsTruncated && reached == start
			names = slices.DeleteFunc(names, func(n string) bool {
				return n == start && !within || skim && (!page.IsTruncated || compareNames(n, reached) < 0)
			})
			if !within {
				break
			}
			next.StartRecordName, next.StartRecordType, next.StartRecordIdentifier = page.NextRecordName, page.NextRecordType, page.NextRecordIdentifier
		}
	}
	return found, nil
}

// compareNames orders names as Route 53 lists them: by their labels in reverse, with a final dot.
func compareNames(a, b string) int {
	key := func(name string) string {
		labels := strings.Split(display(name), ".")
		slices.Reverse(labels)
		return strings.Join(labels, ".") + "."
	}
	return strings.Compare(key(a), key(b))
}

// editTXT replaces the values of the TXT sets at names and returns the change IDs. edit gets a
// set's current quoted values and reports whether to write.
//
// Other processes may edit the same sets, so each write deletes exactly what was read. Route 53
// rejects the whole request if that is out of date; UPSERT would silently drop their values.
func (z *route53Zone) editTXT(ctx context.Context, names []string, edit func(name string, current []string) ([]string, bool)) (changeIDs []string, err error) {
	var failed []error
	for round := range maxRounds {
		if len(names) == 0 {
			break
		}
		if round > 0 {
			if err := sleep(ctx, 50*time.Millisecond<<round); err != nil {
				return changeIDs, err
			}
		}
		// After a rejection, do not rely on the order in which records are listed.
		sets, err := z.recordSets(ctx, names, round == 0)
		if err != nil {
			return changeIDs, err
		}
		var edits []txtEdit
		for _, name := range names {
			e, err := newTXTEdit(name, sets[name], edit)
			if err != nil {
				failed = append(failed, err)
			} else if e.changes != nil {
				edits = append(edits, e)
			}
		}
		var rejected []string
		var reasons []error
		for _, b := range batches(edits, round < batchedRounds) {
			out, err := call(ctx, true, func(ctx context.Context) (*route53.ChangeResourceRecordSetsOutput, error) {
				return z.api.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
					HostedZoneId: aws.String(z.id), ChangeBatch: &types.ChangeBatch{Changes: b.changes},
				})
			})
			if err == nil {
				changeIDs = append(changeIDs, aws.ToString(out.ChangeInfo.Id))
				continue
			}
			var stale *types.InvalidChangeBatch
			if !errors.As(err, &stale) {
				return changeIDs, z.wrap("change TXT records", b.names, err)
			}
			rejected = append(rejected, b.names...)
			// The error's own text leaves out the reasons.
			reasons = append(reasons, z.wrap("change TXT records", b.names, fmt.Errorf("%w: %s", err, strings.Join(stale.Messages, "; "))))
		}
		names = rejected
		if round == maxRounds-1 {
			failed = append(failed, reasons...)
		}
	}
	return changeIDs, errors.Join(failed...)
}

// txtEdit holds the changes to one or more TXT sets. No changes means nothing to do.
type txtEdit struct {
	names         []string
	changes       []types.Change
	values, chars int
}

func newTXTEdit(name string, sets []types.ResourceRecordSet, edit func(string, []string) ([]string, bool)) (txtEdit, error) {
	e := txtEdit{names: []string{name}}
	add := func(action types.ChangeAction, set types.ResourceRecordSet) {
		e.changes = append(e.changes, types.Change{Action: action, ResourceRecordSet: &set})
		e.values += len(set.ResourceRecords)
		for _, rr := range set.ResourceRecords {
			e.chars += len(aws.ToString(rr.Value))
		}
	}
	var current []string
	ttl := aws.Int64(challengeTTL)
	if i := slices.IndexFunc(sets, func(rs types.ResourceRecordSet) bool { return rs.Type == types.RRTypeTxt }); i >= 0 {
		old := sets[i]
		if old.SetIdentifier != nil || old.TTL == nil {
			return e, fmt.Errorf("the TXT record at %s is an alias or has a routing policy; only a simple record can be used", display(name))
		}
		for _, rr := range old.ResourceRecords {
			current = append(current, aws.ToString(rr.Value))
		}
		ttl = old.TTL
		add(types.ChangeActionDelete, old)
	}
	values, write := edit(name, current)
	if !write {
		return txtEdit{}, nil
	}
	if len(values) > 0 {
		set := types.ResourceRecordSet{Name: aws.String(name), Type: types.RRTypeTxt, TTL: ttl}
		for _, v := range values {
			set.ResourceRecords = append(set.ResourceRecords, types.ResourceRecord{Value: aws.String(v)})
		}
		add(types.ChangeActionCreate, set)
	}
	return e, nil
}

// batches joins edits into as few requests as the limits allow, if join is set. The changes to
// one name stay together.
func batches(edits []txtEdit, join bool) []txtEdit {
	var out []txtEdit
	for _, e := range edits {
		if n := len(out); join && n > 0 && out[n-1].values+e.values <= maxBatchValues && out[n-1].chars+e.chars <= maxBatchChars {
			b := &out[n-1]
			b.names, b.changes = append(b.names, e.names...), append(b.changes, e.changes...)
			b.values, b.chars = b.values+e.values, b.chars+e.chars
			continue
		}
		out = append(out, e)
	}
	return out
}

// waitInSync waits until all of Route 53's name servers have the change.
func (z *route53Zone) waitInSync(ctx context.Context, changeID string, interval, maxInterval time.Duration) error {
	for {
		out, err := call(ctx, false, func(ctx context.Context) (*route53.GetChangeOutput, error) {
			return z.api.GetChange(ctx, &route53.GetChangeInput{Id: aws.String(changeID)})
		})
		if err == nil && out.ChangeInfo.Status == types.ChangeStatusInsync {
			return nil
		}
		if err == nil {
			err = sleep(ctx, interval)
		}
		if err != nil {
			return fmt.Errorf("wait for hosted zone %s to reach all name servers: %w", z.id, err)
		}
		interval = min(interval*3/2, maxInterval)
	}
}

func (z *route53Zone) wrap(action string, names []string, err error) error {
	what := display(names[0])
	if len(names) > 1 {
		what = fmt.Sprintf("%s and %d more", what, len(names)-1)
	}
	return fmt.Errorf("%s for %s in hosted zone %s: %w", action, what, z.id, err)
}

// canonical returns name in lower case with one trailing dot.
func canonical(name string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(name), ".")) + "."
}

func display(name string) string { return strings.TrimSuffix(name, ".") }

func quote(value string) string { return `"` + value + `"` }
