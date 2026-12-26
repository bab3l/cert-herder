package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func certificateFromRow(r sqlcgen.Certificate) (domain.Certificate, error) {
	var p reader
	c := domain.Certificate{
		ID: p.id(r.ID), TenantID: domain.TenantID(r.TenantID), Name: r.Name,
		ProviderKind: domain.ProviderKind(r.ProviderKind), ACMEProvider: domain.ACMEProviderName(r.AcmeProvider.String),
		CustomACMEURL: r.CustomAcmeUrl.String, ChallengeType: domain.ChallengeType(r.ChallengeType.String),
		Status:     domain.CertificateStatus(r.Status),
		ConsumerID: p.nullID(r.ConsumerID), ProfileID: p.nullID(r.ProfileID), IssuerID: p.nullID(r.IssuerID),
		Source: domain.CertificateSource(r.Source), KeyExposed: r.KeyExposed != 0,
		CreatedAt: p.time(r.CreatedAt), UpdatedAt: p.time(r.UpdatedAt),
		RenewalEnabled: r.RenewalEnabled != 0, SunsetAt: p.nullTime(r.SunsetAt), RenewalLeadSeconds: fromNullInt(r.RenewalLeadSeconds),
		RenewalStartedAt: p.nullTime(r.RenewalStartedAt), RenewalFailures: int(r.RenewalFailures),
		RenewalNextAttemptAt: p.nullTime(r.RenewalNextAttemptAt),
	}
	p.json(r.DomainsJson, &c.Domains)
	p.json(r.MetadataJson.String, &c.Metadata)
	return c, p.err
}

func (t *tenantStore) ListCertificates(ctx context.Context) ([]domain.Certificate, error) {
	rows, err := t.q.ListCertificates(ctx, t.tenant)
	list, err := convert(rows, err, certificateFromRow)
	if err != nil {
		return nil, err
	}
	links, err := t.q.ListCertificateDestinations(ctx, t.tenant)
	if err != nil {
		return nil, err
	}
	var p reader
	byCert := map[uuid.UUID][]domain.CertificateDestination{}
	for _, l := range links {
		id := p.id(l.CertificateID)
		byCert[id] = append(byCert[id], domain.CertificateDestination{ID: p.id(l.DestinationID), Path: l.Path})
	}
	for i := range list {
		list[i].Destinations = byCert[list[i].ID]
	}
	return list, p.err
}

func (t *tenantStore) GetCertificate(ctx context.Context, id uuid.UUID) (*domain.Certificate, error) {
	row, err := t.q.GetCertificate(ctx, sqlcgen.GetCertificateParams{TenantID: t.tenant, ID: id.String()})
	c, err := one(row, err, certificateFromRow)
	if c == nil || err != nil {
		return nil, err
	}
	links, err := t.q.ListDestinationsOfCertificate(ctx, sqlcgen.ListDestinationsOfCertificateParams{TenantID: t.tenant, CertificateID: id.String()})
	if err != nil {
		return nil, err
	}
	var p reader
	for _, l := range links {
		c.Destinations = append(c.Destinations, domain.CertificateDestination{ID: p.id(l.DestinationID), Path: l.Path})
	}
	return c, p.err
}

func certificateJSON(c *domain.Certificate) (domains string, metadata sql.NullString, err error) {
	if domains, err = toJSON(c.Domains); err != nil || len(c.Metadata) == 0 {
		return domains, metadata, err
	}
	m, err := toJSON(c.Metadata)
	return domains, nullString(m), err
}

func (t *tenantStore) CreateCertificate(ctx context.Context, c *domain.Certificate) error {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.Source == "" {
		c.Source = domain.CertificateSource(c.ProviderKind)
	}
	c.TenantID, c.UpdatedAt = t.id, now
	domains, metadata, err := certificateJSON(c)
	if err != nil {
		return err
	}
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := q.InsertCertificate(ctx, sqlcgen.InsertCertificateParams{
			TenantID: t.tenant, ID: newID(&c.ID), Name: c.Name, ProviderKind: string(c.ProviderKind),
			AcmeProvider: nullString(string(c.ACMEProvider)), CustomAcmeUrl: nullString(c.CustomACMEURL),
			ChallengeType: nullString(string(c.ChallengeType)), DomainsJson: domains, MetadataJson: metadata,
			ConsumerID: nullID(c.ConsumerID), ProfileID: nullID(c.ProfileID), IssuerID: nullID(c.IssuerID),
			KeyExposed: boolInt(c.KeyExposed), RenewalEnabled: boolInt(c.RenewalEnabled), SunsetAt: nullTime(c.SunsetAt),
			RenewalLeadSeconds: nullInt(c.RenewalLeadSeconds), Status: string(c.Status), Source: string(c.Source),
			CreatedAt: formatTime(c.CreatedAt), UpdatedAt: formatTime(c.UpdatedAt),
		}); err != nil {
			return writeError(err)
		}
		return t.insertDestinations(ctx, q, c)
	})
}

func (t *tenantStore) UpdateCertificate(ctx context.Context, c *domain.Certificate) error {
	c.UpdatedAt = time.Now().UTC()
	domains, metadata, err := certificateJSON(c)
	if err != nil {
		return err
	}
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := updated(q.UpdateCertificate(ctx, sqlcgen.UpdateCertificateParams{
			TenantID: t.tenant, ID: c.ID.String(), Name: c.Name, ProviderKind: string(c.ProviderKind),
			AcmeProvider: nullString(string(c.ACMEProvider)), CustomAcmeUrl: nullString(c.CustomACMEURL),
			ChallengeType: nullString(string(c.ChallengeType)), DomainsJson: domains, MetadataJson: metadata,
			ConsumerID: nullID(c.ConsumerID), ProfileID: nullID(c.ProfileID), IssuerID: nullID(c.IssuerID),
			KeyExposed: boolInt(c.KeyExposed), RenewalEnabled: boolInt(c.RenewalEnabled), SunsetAt: nullTime(c.SunsetAt),
			RenewalLeadSeconds: nullInt(c.RenewalLeadSeconds), UpdatedAt: formatTime(c.UpdatedAt),
		})); err != nil {
			return err
		}
		if err := q.DeleteCertificateDestinations(ctx, sqlcgen.DeleteCertificateDestinationsParams{TenantID: t.tenant, CertificateID: c.ID.String()}); err != nil {
			return err
		}
		return t.insertDestinations(ctx, q, c)
	})
}

func (t *tenantStore) insertDestinations(ctx context.Context, q *sqlcgen.Queries, c *domain.Certificate) error {
	for _, d := range c.Destinations {
		if err := q.InsertCertificateDestination(ctx, sqlcgen.InsertCertificateDestinationParams{
			TenantID: t.tenant, CertificateID: c.ID.String(), DestinationID: d.ID.String(), Path: d.Path,
		}); isUniqueError(err) {
			return fmt.Errorf("%w: another certificate has the path %s at this destination", port.ErrExists, d.Path)
		} else if err != nil {
			return writeError(err)
		}
	}
	return nil
}

func (t *tenantStore) DeleteCertificate(ctx context.Context, id uuid.UUID) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := q.DeleteQueuedJobs(ctx, sqlcgen.DeleteQueuedJobsParams{TenantID: t.tenant, SubjectID: id.String()}); err != nil {
			return err
		}
		_, err := q.GetActiveJob(ctx, sqlcgen.GetActiveJobParams{TenantID: t.tenant, SubjectID: id.String()})
		if err == nil {
			return port.ErrJobRunning
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return deleted(q.DeleteCertificate(ctx, sqlcgen.DeleteCertificateParams{TenantID: t.tenant, ID: id.String()}))
	})
}

func (t *tenantStore) SetStatus(ctx context.Context, id uuid.UUID, status domain.CertificateStatus) error {
	return updated(t.q.SetCertificateStatus(ctx, sqlcgen.SetCertificateStatusParams{
		Status: string(status), UpdatedAt: formatTime(time.Now()), TenantID: t.tenant, ID: id.String(),
	}))
}

func (t *tenantStore) ClaimRenewal(ctx context.Context, id uuid.UUID, startedAt, staleBefore time.Time) (bool, error) {
	n, err := t.q.ClaimCertificateRenewal(ctx, sqlcgen.ClaimCertificateRenewalParams{
		StartedAt: nullTime(&startedAt), UpdatedAt: formatTime(time.Now()),
		TenantID: t.tenant, ID: id.String(), StaleBefore: nullTime(&staleBefore),
	})
	return n == 1, err
}

// FinishRenewal does nothing if the lock has since been taken over by another worker.
func (t *tenantStore) FinishRenewal(ctx context.Context, id uuid.UUID, startedAt time.Time, failures int, nextAttempt *time.Time) error {
	_, err := t.q.FinishCertificateRenewal(ctx, sqlcgen.FinishCertificateRenewalParams{
		Failures: int64(failures), NextAttemptAt: nullTime(nextAttempt), UpdatedAt: formatTime(time.Now()),
		TenantID: t.tenant, ID: id.String(), StartedAt: nullTime(&startedAt),
	})
	return err
}

func (t *tenantStore) CertificateStats(ctx context.Context) (domain.CertificateStatsSnapshot, error) {
	return statsFromRows(t.q.TenantCertificateStats(ctx, t.tenant))
}

// AllCertificateStats counts the certificates of every tenant together.
func (s *Store) AllCertificateStats(ctx context.Context) (domain.CertificateStatsSnapshot, error) {
	rows, err := s.q.AllCertificateStats(ctx)
	same, err := convert(rows, err, func(r sqlcgen.AllCertificateStatsRow) (sqlcgen.TenantCertificateStatsRow, error) {
		return sqlcgen.TenantCertificateStatsRow(r), nil
	})
	return statsFromRows(same, err)
}

func statsFromRows(rows []sqlcgen.TenantCertificateStatsRow, err error) (domain.CertificateStatsSnapshot, error) {
	out := domain.CertificateStatsSnapshot{GeneratedAt: time.Now().UTC()}
	out.Breakdowns, err = convert(rows, err, func(r sqlcgen.TenantCertificateStatsRow) (domain.CertificateStatsBreakdown, error) {
		out.Total += r.Cnt
		return domain.CertificateStatsBreakdown{
			ProviderKind: r.ProviderKind, Status: r.Status, ACMEProvider: r.AcmeProvider, ChallengeType: r.ChallengeType, Count: r.Cnt,
		}, nil
	})
	return out, err
}

// ListRenewalCandidates returns the ACME certificates of every tenant with their latest expiry.
func (s *Store) ListRenewalCandidates(ctx context.Context) ([]domain.RenewalCandidate, error) {
	rows, err := s.q.ListRenewalCandidates(ctx)
	return convert(rows, err, func(r sqlcgen.ListRenewalCandidatesRow) (domain.RenewalCandidate, error) {
		var p reader
		return domain.RenewalCandidate{
			TenantID: domain.TenantID(r.TenantID), CertificateID: p.id(r.ID),
			Status: domain.CertificateStatus(r.Status), ACMEProvider: domain.ACMEProviderName(r.AcmeProvider.String),
			NotBefore: p.time(r.NotBefore), NotAfter: p.time(r.NotAfter), SunsetAt: p.nullTime(r.SunsetAt),
			RenewalLeadSeconds: fromNullInt(r.RenewalLeadSeconds), RenewalStartedAt: p.nullTime(r.RenewalStartedAt),
			NextAttemptAt: p.nullTime(r.RenewalNextAttemptAt),
		}, p.err
	})
}

func versionFromRow(r sqlcgen.CertificateVersion) (domain.CertificateVersion, error) {
	var p reader
	return domain.CertificateVersion{
		ID: p.id(r.ID), CertificateID: p.id(r.CertificateID), NotBefore: p.time(r.NotBefore), NotAfter: p.time(r.NotAfter),
		LeafPEM: []byte(r.LeafPem), ChainPEM: []byte(r.ChainPem), HasPrivateKey: r.PrivateKeyPem != "",
		Fingerprint: r.Fingerprint, Serial: r.Serial, Sequence: r.Sequence, RenewAfter: fromNullMillis(r.RenewAfter),
		ProviderKind: domain.ProviderKind(r.ProviderKind), ACMEProvider: domain.ACMEProviderName(r.AcmeProvider.String),
		CustomACMEURL: r.CustomAcmeUrl.String, ChallengeType: domain.ChallengeType(r.ChallengeType.String),
		CreatedAt: p.time(r.CreatedAt),
	}, p.err
}

func (t *tenantStore) InsertCertificateVersion(ctx context.Context, v *domain.CertificateVersion) error {
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	id := newID(&v.ID)
	key, err := t.sealKey(ctx, v.PrivateKeyPEM, labelVersionKey, id)
	if err != nil {
		return err
	}
	v.HasPrivateKey = key != ""
	v.Fingerprint, v.Serial = domain.LeafIdentity(v.LeafPEM)
	certificate := v.CertificateID.String()
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		n, err := q.LockCertificate(ctx, sqlcgen.LockCertificateParams{TenantID: t.tenant, ID: certificate})
		if err != nil {
			return err
		}
		if n == 0 {
			return port.ErrBadReference
		}
		v.Sequence, err = q.NextVersionSequence(ctx, sqlcgen.NextVersionSequenceParams{TenantID: t.tenant, CertificateID: certificate})
		if err != nil {
			return err
		}
		return writeError(q.InsertCertificateVersion(ctx, sqlcgen.InsertCertificateVersionParams{
			TenantID: t.tenant, ID: id, CertificateID: certificate, Sequence: v.Sequence,
			NotBefore: formatTime(v.NotBefore), NotAfter: formatTime(v.NotAfter),
			LeafPem: string(v.LeafPEM), ChainPem: string(v.ChainPEM), PrivateKeyPem: key,
			ProviderKind: string(v.ProviderKind), AcmeProvider: nullString(string(v.ACMEProvider)),
			CustomAcmeUrl: nullString(v.CustomACMEURL), ChallengeType: nullString(string(v.ChallengeType)),
			Fingerprint: v.Fingerprint, Serial: v.Serial, RenewAfter: nullMillis(v.RenewAfter), CreatedAt: formatTime(v.CreatedAt),
		}))
	})
}

func (t *tenantStore) ListVersions(ctx context.Context, certificateID uuid.UUID) ([]domain.CertificateVersion, error) {
	rows, err := t.q.ListCertificateVersions(ctx, sqlcgen.ListCertificateVersionsParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	return convert(rows, err, versionFromRow)
}

func (t *tenantStore) GetLatestVersion(ctx context.Context, certificateID uuid.UUID) (*domain.CertificateVersion, error) {
	row, err := t.q.GetLatestVersion(ctx, sqlcgen.GetLatestVersionParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	return one(row, err, versionFromRow)
}

func (t *tenantStore) versionRow(ctx context.Context, certificateID, versionID uuid.UUID) (sqlcgen.CertificateVersion, error) {
	return t.q.GetCertificateVersion(ctx, sqlcgen.GetCertificateVersionParams{
		TenantID: t.tenant, CertificateID: certificateID.String(), ID: versionID.String(),
	})
}

func (t *tenantStore) GetVersion(ctx context.Context, certificateID, versionID uuid.UUID) (*domain.CertificateVersion, error) {
	row, err := t.versionRow(ctx, certificateID, versionID)
	return one(row, err, versionFromRow)
}

func (t *tenantStore) GetVersionKey(ctx context.Context, certificateID, versionID uuid.UUID) ([]byte, error) {
	row, err := t.versionRow(ctx, certificateID, versionID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && row.PrivateKeyPem == "") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t.openKey(ctx, row.PrivateKeyPem, labelVersionKey, row.ID)
}

func (t *tenantStore) SetVersionRenewAfter(ctx context.Context, versionID uuid.UUID, at *time.Time) error {
	return updated(t.q.SetVersionRenewAfter(ctx, sqlcgen.SetVersionRenewAfterParams{
		RenewAfter: nullMillis(at), TenantID: t.tenant, ID: versionID.String(),
	}))
}

func (t *tenantStore) SaveDelivery(ctx context.Context, d *domain.Delivery) error {
	now := time.Now().UTC()
	if err := t.q.UpsertDelivery(ctx, sqlcgen.UpsertDeliveryParams{
		TenantID: t.tenant, ID: uuid.NewString(), VersionID: d.VersionID.String(), DestinationID: d.DestinationID.String(),
		State: string(d.State), Revision: d.Revision, LastError: d.LastError, DeliveredAt: nullMillis(d.DeliveredAt),
		CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli(),
	}); err != nil {
		return writeError(err)
	}
	row, err := t.q.GetDelivery(ctx, sqlcgen.GetDeliveryParams{TenantID: t.tenant, VersionID: d.VersionID.String(), DestinationID: d.DestinationID.String()})
	if err != nil {
		return err
	}
	*d, err = deliveryFromRow(row)
	return err
}

func (t *tenantStore) ListDeliveries(ctx context.Context, certificateID uuid.UUID) ([]domain.Delivery, error) {
	rows, err := t.q.ListDeliveries(ctx, sqlcgen.ListDeliveriesParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	return convert(rows, err, deliveryFromRow)
}

func deliveryFromRow(r sqlcgen.Delivery) (domain.Delivery, error) {
	var p reader
	return domain.Delivery{
		ID: p.id(r.ID), VersionID: p.id(r.VersionID), DestinationID: p.id(r.DestinationID),
		State: domain.DeliveryState(r.State), Revision: r.Revision, LastError: r.LastError,
		DeliveredAt: fromNullMillis(r.DeliveredAt), CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt),
	}, p.err
}
