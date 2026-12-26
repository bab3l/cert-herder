package dns

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	challengeTTL  = 60
	maxCNAMEs     = 8
	maxEdits      = 6
	apiAttempts   = 8 // per call, for throttling and network errors
	changeTimeout = 15 * time.Second
	inSyncTimeout = 5 * time.Minute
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
		pollMin: 2 * time.Second, pollMax: 5 * time.Second,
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
	return route53.NewFromConfig(cfg, func(o *route53.Options) { o.RetryMaxAttempts = apiAttempts })
}

// Present adds value to the TXT set at fqdn, keeping any values already there, and returns once
// the CA can see it. Call CleanUp even if it fails: the value may have been written.
func (s *Route53Solver) Present(ctx context.Context, fqdn, value string) error {
	z, name, err := s.locate(ctx, fqdn)
	if err != nil {
		return err
	}
	set, unlock, err := lockTXT(ctx, z.id+"/"+name)
	if err != nil {
		return err
	}
	set.uses[value]++
	changeID, err := z.editTXT(ctx, name, func(values []string) ([]string, bool) {
		// Written again even if already there: only a change of our own can be waited for.
		if slices.Contains(values, quote(value)) {
			return values, true
		}
		return append(slices.Clone(values), quote(value)), true
	})
	unlock()
	if err != nil {
		return err
	}

	waiter := route53.NewResourceRecordSetsChangedWaiter(z.api, func(o *route53.ResourceRecordSetsChangedWaiterOptions) {
		o.MinDelay, o.MaxDelay = s.pollMin, s.pollMax
	})
	if err := waiter.Wait(ctx, &route53.GetChangeInput{Id: aws.String(changeID)}, inSyncTimeout); err != nil {
		return z.wrap("wait for the change to reach all name servers", name, err)
	}
	if !s.checkDNS {
		return nil
	}
	if err := s.resolver.waitTXT(ctx, canonical(fqdn), value, s.pollMin); err != nil {
		return fmt.Errorf("the record is in hosted zone %s but not in public DNS; check that %s is delegated to that zone's name servers: %w",
			z.id, display(z.domain), err)
	}
	return nil
}

// CleanUp removes value from the TXT set at fqdn, and the set itself once empty. Values it did
// not write are kept. It succeeds if the value is already gone.
func (s *Route53Solver) CleanUp(ctx context.Context, fqdn, value string) error {
	z, name, err := s.locate(ctx, fqdn)
	if err != nil {
		return err
	}
	set, unlock, err := lockTXT(ctx, z.id+"/"+name)
	if err != nil {
		return err
	}
	defer unlock()
	// Two orders can share an authorization, and so a value.
	if set.uses[value] > 1 {
		set.uses[value]--
		return nil
	}
	delete(set.uses, value)
	_, err = z.editTXT(ctx, name, func(values []string) ([]string, bool) {
		i := slices.Index(values, quote(value))
		if i < 0 {
			return nil, false
		}
		return slices.Delete(slices.Clone(values), i, i+1), true
	})
	return err
}

// locate returns the zone and name holding the TXT set for fqdn, following CNAMEs. Within our
// zones it asks Route 53, not DNS: a local resolver may answer differently, and would report a
// wildcard CNAME that no longer applies once the TXT set exists.
func (s *Route53Solver) locate(ctx context.Context, fqdn string) (*route53Zone, string, error) {
	if s == nil || len(s.zones) == 0 {
		return nil, "", ErrNotConfigured
	}
	start := canonical(fqdn)
	if start == "." {
		return nil, "", errors.New("empty fqdn")
	}
	name := start
	for range maxCNAMEs {
		var target string
		if z := s.zoneFor(name); z != nil {
			sets, err := z.recordSets(ctx, name)
			if err != nil {
				return nil, "", err
			}
			i := slices.IndexFunc(sets, func(rs types.ResourceRecordSet) bool {
				return rs.Type == types.RRTypeCname && len(rs.ResourceRecords) > 0
			})
			if i < 0 {
				return z, name, nil
			}
			target = aws.ToString(sets[i].ResourceRecords[0].Value)
		} else {
			var err error
			target, err = s.resolver.cname(ctx, name)
			switch {
			case err != nil:
				return nil, "", fmt.Errorf("no configured zone contains %s, and looking for a CNAME there failed: %w", display(name), err)
			case target == "" && name == start:
				return nil, "", fmt.Errorf("no configured zone contains %s", display(name))
			case target == "":
				return nil, "", fmt.Errorf("%s is an alias for %s, which no configured zone contains", display(start), display(name))
			}
		}
		name = canonical(target)
	}
	return nil, "", fmt.Errorf("too many CNAMEs from %s", display(start))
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

// recordSets returns every record set at name.
func (z *route53Zone) recordSets(ctx context.Context, name string) ([]types.ResourceRecordSet, error) {
	var found []types.ResourceRecordSet
	pages := route53.NewListResourceRecordSetsPaginator(z.api, &route53.ListResourceRecordSetsInput{
		HostedZoneId: aws.String(z.id), StartRecordName: aws.String(name), MaxItems: aws.Int32(10),
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, z.wrap("list records", name, err)
		}
		for _, rs := range page.ResourceRecordSets {
			if canonical(aws.ToString(rs.Name)) != name {
				return found, nil
			}
			found = append(found, rs)
		}
	}
	return found, nil
}

// editTXT replaces the values of the TXT set at name and returns the change ID. edit gets the
// current quoted values and reports whether to write.
//
// Other processes may edit the same set, so each write deletes exactly what was read. Route 53
// rejects the whole batch if that is out of date; UPSERT would silently drop their values.
func (z *route53Zone) editTXT(ctx context.Context, name string, edit func([]string) ([]string, bool)) (string, error) {
	var rejected error
	for attempt := range maxEdits {
		if attempt > 0 {
			if err := sleep(ctx, 50*time.Millisecond<<attempt); err != nil {
				return "", err
			}
		}
		sets, err := z.recordSets(ctx, name)
		if err != nil {
			return "", err
		}
		var changes []types.Change
		var values []string
		ttl := aws.Int64(challengeTTL)
		if i := slices.IndexFunc(sets, func(rs types.ResourceRecordSet) bool { return rs.Type == types.RRTypeTxt }); i >= 0 {
			old := sets[i]
			if old.SetIdentifier != nil || old.TTL == nil {
				return "", fmt.Errorf("the TXT record at %s is an alias or has a routing policy; only a simple record can be used", display(name))
			}
			for _, rr := range old.ResourceRecords {
				values = append(values, aws.ToString(rr.Value))
			}
			ttl = old.TTL
			changes = append(changes, types.Change{Action: types.ChangeActionDelete, ResourceRecordSet: &old})
		}
		values, write := edit(values)
		if !write {
			return "", nil
		}
		if len(values) > 0 {
			set := &types.ResourceRecordSet{Name: aws.String(name), Type: types.RRTypeTxt, TTL: ttl}
			for _, v := range values {
				set.ResourceRecords = append(set.ResourceRecords, types.ResourceRecord{Value: aws.String(v)})
			}
			changes = append(changes, types.Change{Action: types.ChangeActionCreate, ResourceRecordSet: set})
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		out, err := z.change(ctx, changes)
		if err == nil {
			return aws.ToString(out.ChangeInfo.Id), nil
		}
		var stale *types.InvalidChangeBatch
		if !errors.As(err, &stale) {
			return "", z.wrap("change TXT record", name, err)
		}
		// The error's own text leaves out the reasons.
		rejected = z.wrap("change TXT record", name, fmt.Errorf("%w: %s", err, strings.Join(stale.Messages, "; ")))
	}
	return "", rejected
}

// change is not interrupted by ctx: a request abandoned in flight could still be applied, after
// cleanup had looked for its value.
func (z *route53Zone) change(ctx context.Context, changes []types.Change) (*route53.ChangeResourceRecordSetsOutput, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), changeTimeout)
	defer cancel()
	return z.api.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(z.id), ChangeBatch: &types.ChangeBatch{Changes: changes},
	})
}

func (z *route53Zone) wrap(action, name string, err error) error {
	return fmt.Errorf("%s for %s in hosted zone %s: %w", action, display(name), z.id, err)
}

// canonical returns name in lower case with one trailing dot.
func canonical(name string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(name), ".")) + "."
}

func display(name string) string { return strings.TrimSuffix(name, ".") }

func quote(value string) string { return `"` + value + `"` }

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
