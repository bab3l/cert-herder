package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

// stamp sets an object's times, in the precision that is stored, and returns them for the query.
func stamp(created, changed *time.Time) (createdAt, updatedAt int64) {
	now := fromMillis(time.Now().UnixMilli())
	if created.IsZero() {
		*created = now
	}
	*changed = now
	return created.UnixMilli(), now.UnixMilli()
}

// revised counts up the revision after a successful update.
func revised(revision *int64, err error) error {
	if err == nil {
		*revision++
	}
	return err
}

func consumerFromRow(r sqlcgen.Consumer) (domain.Consumer, error) {
	var p reader
	c := domain.Consumer{ID: p.id(r.ID), Name: r.Name, CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt), Revision: r.Revision}
	p.json(r.NamePatternsJson, &c.NamePatterns)
	return c, p.err
}

// addConsumerLinks fills in the allowed profiles and issuers.
func (t *tenantStore) addConsumerLinks(ctx context.Context, list []domain.Consumer) error {
	profiles, err := t.q.ListConsumerProfiles(ctx, t.tenant)
	if err != nil {
		return err
	}
	issuers, err := t.q.ListConsumerIssuers(ctx, t.tenant)
	if err != nil {
		return err
	}
	var p reader
	index := map[uuid.UUID]*domain.Consumer{}
	for i := range list {
		index[list[i].ID] = &list[i]
	}
	for _, l := range profiles {
		if c := index[p.id(l.ConsumerID)]; c != nil {
			c.ProfileIDs = append(c.ProfileIDs, p.id(l.ProfileID))
		}
	}
	for _, l := range issuers {
		if c := index[p.id(l.ConsumerID)]; c != nil {
			c.IssuerIDs = append(c.IssuerIDs, p.id(l.IssuerID))
		}
	}
	return p.err
}

func (t *tenantStore) ListConsumers(ctx context.Context) ([]domain.Consumer, error) {
	rows, err := t.q.ListConsumers(ctx, t.tenant)
	list, err := convert(rows, err, consumerFromRow)
	if err != nil {
		return nil, err
	}
	return list, t.addConsumerLinks(ctx, list)
}

func (t *tenantStore) GetConsumer(ctx context.Context, id uuid.UUID) (*domain.Consumer, error) {
	row, err := t.q.GetConsumer(ctx, sqlcgen.GetConsumerParams{TenantID: t.tenant, ID: id.String()})
	c, err := one(row, err, consumerFromRow)
	if c == nil || err != nil {
		return nil, err
	}
	list := []domain.Consumer{*c}
	return &list[0], t.addConsumerLinks(ctx, list)
}

func (t *tenantStore) CreateConsumer(ctx context.Context, c *domain.Consumer) error {
	patterns, err := toJSON(c.NamePatterns)
	if err != nil {
		return err
	}
	created, changedAt := stamp(&c.CreatedAt, &c.UpdatedAt)
	c.Revision = 1
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := q.InsertConsumer(ctx, sqlcgen.InsertConsumerParams{
			TenantID: t.tenant, ID: newID(&c.ID), Name: c.Name, NamePatternsJson: patterns, CreatedAt: created, UpdatedAt: changedAt,
		}); err != nil {
			return writeError(err)
		}
		return t.insertConsumerLinks(ctx, q, c)
	})
}

func (t *tenantStore) UpdateConsumer(ctx context.Context, c *domain.Consumer) error {
	patterns, err := toJSON(c.NamePatterns)
	if err != nil {
		return err
	}
	_, changedAt := stamp(&c.CreatedAt, &c.UpdatedAt)
	id := c.ID.String()
	return revised(&c.Revision, t.inTx(ctx, func(q *sqlcgen.Queries) error {
		old, err := q.GetConsumer(ctx, sqlcgen.GetConsumerParams{TenantID: t.tenant, ID: id})
		if errors.Is(err, sql.ErrNoRows) {
			return port.ErrChanged
		}
		if err != nil {
			return err
		}
		if err := changed(q.UpdateConsumer(ctx, sqlcgen.UpdateConsumerParams{
			Name: c.Name, NamePatternsJson: patterns, UpdatedAt: changedAt, TenantID: t.tenant, ID: id, Revision: c.Revision,
		})); err != nil {
			return err
		}
		if old.Name != c.Name {
			if err := unusedPaths(q.CountConsumerPaths(ctx, sqlcgen.CountConsumerPathsParams{TenantID: t.tenant, ConsumerID: nullID(&c.ID)})); err != nil {
				return err
			}
		}
		if err := q.DeleteConsumerProfiles(ctx, sqlcgen.DeleteConsumerProfilesParams{TenantID: t.tenant, ConsumerID: id}); err != nil {
			return err
		}
		if err := q.DeleteConsumerIssuers(ctx, sqlcgen.DeleteConsumerIssuersParams{TenantID: t.tenant, ConsumerID: id}); err != nil {
			return err
		}
		return t.insertConsumerLinks(ctx, q, c)
	}))
}

// unusedPaths returns an error if there are delivery paths made from the setting being changed. They
// would leave certificates behind at the old paths. Call it after the update, which makes others wait.
func unusedPaths(n int64, err error) error {
	if err == nil && n > 0 {
		err = fmt.Errorf("%w: certificates have delivery paths made from the old value; remove their destinations first", port.ErrInUse)
	}
	return err
}

func (t *tenantStore) insertConsumerLinks(ctx context.Context, q *sqlcgen.Queries, c *domain.Consumer) error {
	for _, id := range c.ProfileIDs {
		if err := q.InsertConsumerProfile(ctx, sqlcgen.InsertConsumerProfileParams{TenantID: t.tenant, ConsumerID: c.ID.String(), ProfileID: id.String()}); err != nil {
			return writeError(err)
		}
	}
	for _, id := range c.IssuerIDs {
		if err := q.InsertConsumerIssuer(ctx, sqlcgen.InsertConsumerIssuerParams{TenantID: t.tenant, ConsumerID: c.ID.String(), IssuerID: id.String()}); err != nil {
			return writeError(err)
		}
	}
	return nil
}

func (t *tenantStore) DeleteConsumer(ctx context.Context, id uuid.UUID) error {
	return deleted(t.q.DeleteConsumer(ctx, sqlcgen.DeleteConsumerParams{TenantID: t.tenant, ID: id.String()}))
}

func profileFromRow(r sqlcgen.Profile) (domain.Profile, error) {
	var p reader
	out := domain.Profile{
		ID: p.id(r.ID), Name: r.Name, Usage: domain.Usage(r.Usage), KeyType: r.KeyType,
		LifetimeSeconds: fromNullInt(r.LifetimeSeconds), RenewalLeadSeconds: fromNullInt(r.RenewalLeadSeconds),
		ReuseKey: r.ReuseKey != 0, CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt), Revision: r.Revision,
	}
	p.json(r.NamePatternsJson, &out.NamePatterns)
	return out, p.err
}

func (t *tenantStore) ListProfiles(ctx context.Context) ([]domain.Profile, error) {
	rows, err := t.q.ListProfiles(ctx, t.tenant)
	return convert(rows, err, profileFromRow)
}

func (t *tenantStore) GetProfile(ctx context.Context, id uuid.UUID) (*domain.Profile, error) {
	row, err := t.q.GetProfile(ctx, sqlcgen.GetProfileParams{TenantID: t.tenant, ID: id.String()})
	return one(row, err, profileFromRow)
}

func (t *tenantStore) CreateProfile(ctx context.Context, p *domain.Profile) error {
	patterns, err := toJSON(p.NamePatterns)
	if err != nil {
		return err
	}
	created, changedAt := stamp(&p.CreatedAt, &p.UpdatedAt)
	p.Revision = 1
	return writeError(t.q.InsertProfile(ctx, sqlcgen.InsertProfileParams{
		TenantID: t.tenant, ID: newID(&p.ID), Name: p.Name, Usage: string(p.Usage), KeyType: p.KeyType,
		LifetimeSeconds: nullInt(p.LifetimeSeconds), RenewalLeadSeconds: nullInt(p.RenewalLeadSeconds),
		ReuseKey: boolInt(p.ReuseKey), NamePatternsJson: patterns, CreatedAt: created, UpdatedAt: changedAt,
	}))
}

func (t *tenantStore) UpdateProfile(ctx context.Context, p *domain.Profile) error {
	patterns, err := toJSON(p.NamePatterns)
	if err != nil {
		return err
	}
	_, changedAt := stamp(&p.CreatedAt, &p.UpdatedAt)
	return revised(&p.Revision, changed(t.q.UpdateProfile(ctx, sqlcgen.UpdateProfileParams{
		Name: p.Name, Usage: string(p.Usage), KeyType: p.KeyType,
		LifetimeSeconds: nullInt(p.LifetimeSeconds), RenewalLeadSeconds: nullInt(p.RenewalLeadSeconds),
		ReuseKey: boolInt(p.ReuseKey), NamePatternsJson: patterns, UpdatedAt: changedAt, TenantID: t.tenant, ID: p.ID.String(), Revision: p.Revision,
	})))
}

func (t *tenantStore) DeleteProfile(ctx context.Context, id uuid.UUID) error {
	return deleted(t.q.DeleteProfile(ctx, sqlcgen.DeleteProfileParams{TenantID: t.tenant, ID: id.String()}))
}

// sealSecrets encrypts the settings as one JSON object, or returns "" if there are none.
func (t *tenantStore) sealSecrets(ctx context.Context, s domain.Secrets, label, id string) (string, error) {
	if len(s) == 0 {
		return "", nil
	}
	b, err := json.Marshal(map[string]string(s))
	if err != nil {
		return "", err
	}
	return t.sealKey(ctx, b, label, id)
}

func (t *tenantStore) openSecrets(ctx context.Context, stored, label, id string) (domain.Secrets, error) {
	if stored == "" {
		return nil, nil
	}
	b, err := t.openKey(ctx, stored, label, id)
	if err != nil {
		return nil, err
	}
	var s domain.Secrets
	return s, json.Unmarshal(b, &s)
}

func (t *tenantStore) issuerFromRow(ctx context.Context) func(sqlcgen.Issuer) (domain.Issuer, error) {
	return func(r sqlcgen.Issuer) (domain.Issuer, error) {
		var p reader
		secrets, err := t.openSecrets(ctx, r.Secrets, labelIssuerSecrets, r.ID)
		p.fail(err)
		return domain.Issuer{
			ID: p.id(r.ID), Name: r.Name, Type: domain.IssuerType(r.Type), Config: json.RawMessage(r.ConfigJson), Secrets: secrets,
			CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt), Revision: r.Revision,
		}, p.err
	}
}

func (t *tenantStore) ListIssuers(ctx context.Context) ([]domain.Issuer, error) {
	rows, err := t.q.ListIssuers(ctx, t.tenant)
	return convert(rows, err, t.issuerFromRow(ctx))
}

func (t *tenantStore) GetIssuer(ctx context.Context, id uuid.UUID) (*domain.Issuer, error) {
	row, err := t.q.GetIssuer(ctx, sqlcgen.GetIssuerParams{TenantID: t.tenant, ID: id.String()})
	return one(row, err, t.issuerFromRow(ctx))
}

func (t *tenantStore) CreateIssuer(ctx context.Context, i *domain.Issuer) error {
	id := newID(&i.ID)
	secrets, err := t.sealSecrets(ctx, i.Secrets, labelIssuerSecrets, id)
	if err != nil {
		return err
	}
	created, changedAt := stamp(&i.CreatedAt, &i.UpdatedAt)
	i.Revision = 1
	return writeError(t.q.InsertIssuer(ctx, sqlcgen.InsertIssuerParams{
		TenantID: t.tenant, ID: id, Name: i.Name, Type: string(i.Type), ConfigJson: string(i.Config), Secrets: secrets,
		CreatedAt: created, UpdatedAt: changedAt,
	}))
}

func (t *tenantStore) UpdateIssuer(ctx context.Context, i *domain.Issuer) error {
	id := i.ID.String()
	secrets, err := t.sealSecrets(ctx, i.Secrets, labelIssuerSecrets, id)
	if err != nil {
		return err
	}
	_, changedAt := stamp(&i.CreatedAt, &i.UpdatedAt)
	return revised(&i.Revision, changed(t.q.UpdateIssuer(ctx, sqlcgen.UpdateIssuerParams{
		Name: i.Name, ConfigJson: string(i.Config), Secrets: secrets, UpdatedAt: changedAt, TenantID: t.tenant, ID: id, Revision: i.Revision,
	})))
}

func (t *tenantStore) DeleteIssuer(ctx context.Context, id uuid.UUID, force bool) error {
	err := t.inTx(ctx, func(q *sqlcgen.Queries) error {
		// No version is stored, and no revocation decided, until this ends.
		if err := t.lockTenant(ctx, q); err != nil {
			return err
		}
		versions, err := q.CountIssuerVersions(ctx, sqlcgen.CountIssuerVersionsParams{TenantID: t.tenant, IssuerID: nullString(id.String()), Now: formatTime(time.Now())})
		if err != nil {
			return err
		}
		// First, as force does not help against what refers to it.
		if err := deleted(q.DeleteIssuer(ctx, sqlcgen.DeleteIssuerParams{TenantID: t.tenant, ID: id.String()})); err != nil {
			return err
		}
		if versions.Total > 0 && !force {
			return fmt.Errorf("%w: certificate versions from it that have not expired and could not be revoked here any more: %d; "+
				"revocations that it has not confirmed yet: %d", port.ErrNeedsForce, versions.Total, versions.Pending)
		}
		return nil
	})
	if errors.Is(err, port.ErrInUse) && !errors.Is(err, port.ErrNeedsForce) {
		if list, lerr := t.q.ListAuthorities(ctx, sqlcgen.ListAuthoritiesParams{TenantID: t.tenant, IssuerID: id.String()}); lerr == nil && len(list) > 0 {
			return fmt.Errorf("%w: it has CAs; delete these first, once their certificates are no longer needed", err)
		}
	}
	return err
}

func (t *tenantStore) destinationFromRow(ctx context.Context) func(sqlcgen.Destination) (domain.Destination, error) {
	return func(r sqlcgen.Destination) (domain.Destination, error) {
		var p reader
		secrets, err := t.openSecrets(ctx, r.Secrets, labelDestinationSecrets, r.ID)
		p.fail(err)
		return domain.Destination{
			ID: p.id(r.ID), Name: r.Name, Type: domain.DestinationType(r.Type), Config: json.RawMessage(r.ConfigJson), Secrets: secrets,
			CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt), Revision: r.Revision,
		}, p.err
	}
}

func (t *tenantStore) ListDestinations(ctx context.Context) ([]domain.Destination, error) {
	rows, err := t.q.ListDestinations(ctx, t.tenant)
	return convert(rows, err, t.destinationFromRow(ctx))
}

func (t *tenantStore) GetDestination(ctx context.Context, id uuid.UUID) (*domain.Destination, error) {
	row, err := t.q.GetDestination(ctx, sqlcgen.GetDestinationParams{TenantID: t.tenant, ID: id.String()})
	return one(row, err, t.destinationFromRow(ctx))
}

func (t *tenantStore) CreateDestination(ctx context.Context, d *domain.Destination) error {
	id := newID(&d.ID)
	secrets, err := t.sealSecrets(ctx, d.Secrets, labelDestinationSecrets, id)
	if err != nil {
		return err
	}
	created, changedAt := stamp(&d.CreatedAt, &d.UpdatedAt)
	d.Revision = 1
	return writeError(t.q.InsertDestination(ctx, sqlcgen.InsertDestinationParams{
		TenantID: t.tenant, ID: id, Name: d.Name, Type: string(d.Type), ConfigJson: string(d.Config), Secrets: secrets,
		CreatedAt: created, UpdatedAt: changedAt,
	}))
}

func (t *tenantStore) UpdateDestination(ctx context.Context, d *domain.Destination) error {
	id := d.ID.String()
	secrets, err := t.sealSecrets(ctx, d.Secrets, labelDestinationSecrets, id)
	if err != nil {
		return err
	}
	_, changedAt := stamp(&d.CreatedAt, &d.UpdatedAt)
	template, err := pathTemplate(string(d.Config))
	if err != nil {
		return err
	}
	return revised(&d.Revision, t.inTx(ctx, func(q *sqlcgen.Queries) error {
		old, err := q.GetDestination(ctx, sqlcgen.GetDestinationParams{TenantID: t.tenant, ID: id})
		if errors.Is(err, sql.ErrNoRows) {
			return port.ErrChanged
		}
		if err != nil {
			return err
		}
		if err := changed(q.UpdateDestination(ctx, sqlcgen.UpdateDestinationParams{
			Name: d.Name, ConfigJson: string(d.Config), Secrets: secrets, UpdatedAt: changedAt, TenantID: t.tenant, ID: id, Revision: d.Revision,
		})); err != nil {
			return err
		}
		if err := q.WakeDestinationJobs(ctx, sqlcgen.WakeDestinationJobsParams{RunAt: time.Now().UnixMilli(), TenantID: t.tenant, DestinationID: id}); err != nil {
			return err
		}
		if before, err := pathTemplate(old.ConfigJson); err != nil || before == template {
			return err
		}
		return unusedPaths(q.CountDestinationPaths(ctx, sqlcgen.CountDestinationPathsParams{TenantID: t.tenant, DestinationID: id}))
	}))
}

// pathTemplate returns the setting that every type of destination has.
func pathTemplate(config string) (string, error) {
	var c struct {
		PathTemplate string `json:"path_template"`
	}
	err := json.Unmarshal([]byte(config), &c)
	return c.PathTemplate, err
}

func (t *tenantStore) DeleteDestination(ctx context.Context, id uuid.UUID) error {
	return deleted(t.q.DeleteDestination(ctx, sqlcgen.DeleteDestinationParams{TenantID: t.tenant, ID: id.String()}))
}

func zoneFromRow(r sqlcgen.DnsZone) (domain.DNSZone, error) {
	var p reader
	return domain.DNSZone{
		ID: p.id(r.ID), Provider: r.Provider, Domain: r.Domain, HostedZoneID: r.HostedZoneID, Region: r.Region, RoleARN: r.RoleArn,
		CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt), Revision: r.Revision,
	}, p.err
}

func (t *tenantStore) ListDNSZones(ctx context.Context) ([]domain.DNSZone, error) {
	rows, err := t.q.ListDNSZones(ctx, t.tenant)
	return convert(rows, err, zoneFromRow)
}

func (t *tenantStore) GetDNSZone(ctx context.Context, id uuid.UUID) (*domain.DNSZone, error) {
	row, err := t.q.GetDNSZone(ctx, sqlcgen.GetDNSZoneParams{TenantID: t.tenant, ID: id.String()})
	return one(row, err, zoneFromRow)
}

func (t *tenantStore) CreateDNSZone(ctx context.Context, z *domain.DNSZone) error {
	created, changedAt := stamp(&z.CreatedAt, &z.UpdatedAt)
	z.Revision = 1
	return writeError(t.q.InsertDNSZone(ctx, sqlcgen.InsertDNSZoneParams{
		TenantID: t.tenant, ID: newID(&z.ID), Provider: z.Provider, Domain: z.Domain, HostedZoneID: z.HostedZoneID,
		Region: z.Region, RoleArn: z.RoleARN, CreatedAt: created, UpdatedAt: changedAt,
	}))
}

func (t *tenantStore) UpdateDNSZone(ctx context.Context, z *domain.DNSZone) error {
	_, changedAt := stamp(&z.CreatedAt, &z.UpdatedAt)
	return revised(&z.Revision, changed(t.q.UpdateDNSZone(ctx, sqlcgen.UpdateDNSZoneParams{
		Domain: z.Domain, HostedZoneID: z.HostedZoneID, Region: z.Region, RoleArn: z.RoleARN,
		UpdatedAt: changedAt, TenantID: t.tenant, ID: z.ID.String(), Revision: z.Revision,
	})))
}

func (t *tenantStore) DeleteDNSZone(ctx context.Context, id uuid.UUID) error {
	return deleted(t.q.DeleteDNSZone(ctx, sqlcgen.DeleteDNSZoneParams{TenantID: t.tenant, ID: id.String()}))
}
