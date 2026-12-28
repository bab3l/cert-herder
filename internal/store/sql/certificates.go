package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func certificateFromRow(r sqlcgen.Certificate) (domain.Certificate, error) {
	var p reader
	c := domain.Certificate{
		ID: p.id(r.ID), TenantID: domain.TenantID(r.TenantID), Name: r.Name, Revision: r.Revision,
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
	return c, p.named("certificate", r.ID)
}

func (t *tenantStore) ListCertificates(ctx context.Context) ([]domain.Certificate, error) {
	rows, err := t.q.ListCertificates(ctx, t.tenant)
	list, err := convert(rows, err, keepDamaged(certificateFromRow))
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
	c, err := one(row, err, keepDamaged(certificateFromRow))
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
	insert, err := t.prepareCertificate(ctx, c)
	if err != nil {
		return err
	}
	return t.inTx(ctx, insert)
}

// prepareCertificate returns what stores a new certificate, to be run in a transaction.
func (t *tenantStore) prepareCertificate(ctx context.Context, c *domain.Certificate) (func(q *sqlcgen.Queries) error, error) {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.Source == "" {
		c.Source = domain.CertificateSource(c.ProviderKind)
	}
	if err := domain.CheckTime("sunset_at", c.SunsetAt); err != nil {
		return nil, err
	}
	c.TenantID, c.UpdatedAt, c.Revision = t.id, now, 1
	domains, metadata, err := certificateJSON(c)
	if err != nil {
		return nil, err
	}
	id := newID(&c.ID)
	return func(q *sqlcgen.Queries) error {
		if err := q.InsertCertificate(ctx, sqlcgen.InsertCertificateParams{
			TenantID: t.tenant, ID: id, Name: c.Name, ProviderKind: string(c.ProviderKind),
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
	}, nil
}

func (t *tenantStore) UpdateCertificate(ctx context.Context, c *domain.Certificate) error {
	if err := domain.CheckTime("sunset_at", c.SunsetAt); err != nil {
		return err
	}
	c.UpdatedAt = time.Now().UTC()
	domains, metadata, err := certificateJSON(c)
	if err != nil {
		return err
	}
	return revised(&c.Revision, t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := changed(q.UpdateCertificate(ctx, sqlcgen.UpdateCertificateParams{
			TenantID: t.tenant, ID: c.ID.String(), Name: c.Name, ProviderKind: string(c.ProviderKind),
			AcmeProvider: nullString(string(c.ACMEProvider)), CustomAcmeUrl: nullString(c.CustomACMEURL),
			ChallengeType: nullString(string(c.ChallengeType)), DomainsJson: domains, MetadataJson: metadata,
			ConsumerID: nullID(c.ConsumerID), ProfileID: nullID(c.ProfileID), IssuerID: nullID(c.IssuerID),
			KeyExposed: boolInt(c.KeyExposed), RenewalEnabled: boolInt(c.RenewalEnabled), SunsetAt: nullTime(c.SunsetAt),
			RenewalLeadSeconds: nullInt(c.RenewalLeadSeconds), UpdatedAt: formatTime(c.UpdatedAt), Revision: c.Revision,
		})); err != nil {
			return err
		}
		if err := q.DeleteCertificateDestinations(ctx, sqlcgen.DeleteCertificateDestinationsParams{TenantID: t.tenant, CertificateID: c.ID.String()}); err != nil {
			return err
		}
		return t.insertDestinations(ctx, q, c)
	}))
}

// insertDestinations also makes sure that the paths' ingredients cannot change until the paths are
// visible to [tenantStore.UpdateConsumer] and [tenantStore.UpdateDestination].
func (t *tenantStore) insertDestinations(ctx context.Context, q *sqlcgen.Queries, c *domain.Certificate) error {
	if c.ConsumerID != nil && c.ConsumerRevision != 0 && len(c.Destinations) > 0 {
		if err := changed(q.LockConsumer(ctx, sqlcgen.LockConsumerParams{
			TenantID: t.tenant, ID: c.ConsumerID.String(), Revision: c.ConsumerRevision,
		})); err != nil {
			return err
		}
	}
	// In a fixed order, so that two certificates cannot wait for each other.
	list := slices.SortedFunc(slices.Values(c.Destinations), func(a, b domain.CertificateDestination) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	for _, d := range list {
		if d.Revision != 0 {
			if err := changed(q.LockDestination(ctx, sqlcgen.LockDestinationParams{
				TenantID: t.tenant, ID: d.ID.String(), Revision: d.Revision,
			})); err != nil {
				return err
			}
		}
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
		// Before its jobs, like everything else that needs both.
		if _, err := q.LockCertificate(ctx, sqlcgen.LockCertificateParams{TenantID: t.tenant, ID: id.String()}); err != nil {
			return err
		}
		if err := q.DeleteQueuedJobs(ctx, sqlcgen.DeleteQueuedJobsParams{TenantID: t.tenant, SubjectID: id.String()}); err != nil {
			return err
		}
		n, err := q.CountActiveJobs(ctx, sqlcgen.CountActiveJobsParams{TenantID: t.tenant, SubjectID: id.String()})
		if err != nil {
			return err
		}
		if n > 0 {
			return port.ErrJobRunning
		}
		return deleted(q.DeleteCertificate(ctx, sqlcgen.DeleteCertificateParams{TenantID: t.tenant, ID: id.String()}))
	})
}

func (t *tenantStore) SetStatus(ctx context.Context, id uuid.UUID, status domain.CertificateStatus) error {
	n, err := t.q.SetCertificateStatus(ctx, sqlcgen.SetCertificateStatusParams{
		Status: string(status), UpdatedAt: formatTime(time.Now()), TenantID: t.tenant, ID: id.String(),
	})
	if err != nil || n > 0 {
		return err
	}
	_, err = t.q.GetCertificate(ctx, sqlcgen.GetCertificateParams{TenantID: t.tenant, ID: id.String()})
	if errors.Is(err, sql.ErrNoRows) {
		return port.ErrNotFound
	}
	if err != nil {
		return err
	}
	return port.ErrRevoked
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

// RepairAbandonedRenewals releases locks older than staleBefore and ends the status "renewing" that they
// were for.
func (s *Store) RepairAbandonedRenewals(ctx context.Context, staleBefore time.Time) (int64, error) {
	return s.q.RepairAbandonedRenewals(ctx, sqlcgen.RepairAbandonedRenewalsParams{UpdatedAt: formatTime(time.Now()), StaleBefore: nullTime(&staleBefore)})
}

// ListRenewalCandidates returns the automatically issued certificates of every tenant with their latest expiry. One
// that cannot be read must not stop the renewal of the others.
func (s *Store) ListRenewalCandidates(ctx context.Context) ([]domain.RenewalCandidate, error) {
	rows, err := s.q.ListRenewalCandidates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.RenewalCandidate, 0, len(rows))
	for _, r := range rows {
		var p reader
		c := domain.RenewalCandidate{
			TenantID: domain.TenantID(r.TenantID), CertificateID: p.id(r.ID),
			Status: domain.CertificateStatus(r.Status), ProviderKind: domain.ProviderKind(r.ProviderKind), ACMEProvider: domain.ACMEProviderName(r.AcmeProvider.String),
			CustomACMEURL: r.CustomAcmeUrl.String, IssuerID: p.nullID(r.IssuerID), SunsetAt: p.nullTime(r.SunsetAt),
			RenewalLeadSeconds: fromNullInt(r.RenewalLeadSeconds), ProfileLeadSeconds: fromNullInt(r.ProfileLeadSeconds),
			RenewalStartedAt: p.nullTime(r.RenewalStartedAt), NextAttemptAt: p.nullTime(r.RenewalNextAttemptAt),
			VersionID: p.id(r.VersionID), NotBefore: p.time(r.NotBefore), NotAfter: p.time(r.NotAfter),
			RenewAfter: fromNullMillis(r.RenewAfter), RenewCheckAt: fromNullMillis(r.RenewCheckAt),
			VersionKind:     domain.ProviderKind(r.VersionKind),
			VersionProvider: domain.ACMEProviderName(r.VersionProvider.String), VersionURL: r.VersionUrl.String,
			VersionCreatedAt: p.time(r.VersionCreatedAt),
		}
		if err := p.named("certificate", r.ID); err != nil {
			slog.Error("certificate left out of renewal", "tenant_id", r.TenantID, "error", err)
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func versionFromRow(r sqlcgen.CertificateVersion) (domain.CertificateVersion, error) {
	var p reader
	return domain.CertificateVersion{
		ID: p.id(r.ID), CertificateID: p.id(r.CertificateID), NotBefore: p.time(r.NotBefore), NotAfter: p.time(r.NotAfter),
		LeafPEM: []byte(r.LeafPem), ChainPEM: []byte(r.ChainPem), HasPrivateKey: r.PrivateKeyPem != "",
		Fingerprint: r.Fingerprint, Serial: r.Serial, PublicKeyHash: r.PublicKeyHash, Sequence: r.Sequence, RenewAfter: fromNullMillis(r.RenewAfter), RenewCheckAt: fromNullMillis(r.RenewCheckAt),
		ProviderKind: domain.ProviderKind(r.ProviderKind), ACMEProvider: domain.ACMEProviderName(r.AcmeProvider.String),
		CustomACMEURL: r.CustomAcmeUrl.String, ChallengeType: domain.ChallengeType(r.ChallengeType.String),
		CreatedAt: p.time(r.CreatedAt), RevokedAt: fromNullMillis(r.RevokedAt), RevocationReason: domain.RevocationReason(r.RevocationReason),
	}, p.err
}

func (t *tenantStore) MarkVersionRevoked(ctx context.Context, fingerprint string, reason domain.RevocationReason, at time.Time) error {
	rows, err := t.q.ListVersionsByFingerprint(ctx, sqlcgen.ListVersionsByFingerprintParams{TenantID: t.tenant, Fingerprint: fingerprint})
	if err != nil || len(rows) == 0 {
		return err
	}
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		return t.markRevoked(ctx, q, fingerprint, rows[0].PublicKeyHash, reason, at)
	})
}

// markRevoked does what [port.CertificateRepository] says about MarkVersionRevoked.
func (t *tenantStore) markRevoked(ctx context.Context, q *sqlcgen.Queries, fingerprint, keyHash string, reason domain.RevocationReason, at time.Time) error {
	compromised := reason == domain.RevokedKeyCompromise && keyHash != ""
	if compromised {
		if err := q.InsertCompromisedKey(ctx, sqlcgen.InsertCompromisedKeyParams{TenantID: t.tenant, PublicKeyHash: keyHash, CreatedAt: at.UnixMilli()}); err != nil {
			return err
		}
	}
	certificates, err := q.ListCertificatesWith(ctx, sqlcgen.ListCertificatesWithParams{TenantID: t.tenant, Fingerprint: fingerprint, PublicKeyHash: keyHash})
	if err != nil {
		return err
	}
	for _, id := range certificates {
		// With the lock, no other version can become the newest meanwhile.
		if _, err := q.LockCertificate(ctx, sqlcgen.LockCertificateParams{TenantID: t.tenant, ID: id}); err != nil {
			return err
		}
		newest, err := q.GetLatestVersion(ctx, sqlcgen.GetLatestVersionParams{TenantID: t.tenant, CertificateID: id})
		if err != nil {
			return err
		}
		if compromised && newest.PublicKeyHash == keyHash {
			if err := q.SetKeyExposed(ctx, sqlcgen.SetKeyExposedParams{TenantID: t.tenant, ID: id}); err != nil {
				return err
			}
		}
		if newest.Fingerprint != fingerprint {
			continue
		}
		if err := q.DeleteQueuedCertificateJobs(ctx, sqlcgen.DeleteQueuedCertificateJobsParams{TenantID: t.tenant, SubjectID: id}); err != nil {
			return err
		}
		if _, err := q.SetCertificateStatus(ctx, sqlcgen.SetCertificateStatusParams{
			Status: string(domain.StatusRevoked), UpdatedAt: formatTime(time.Now()), TenantID: t.tenant, ID: id,
		}); err != nil {
			return err
		}
	}
	return q.MarkVersionRevoked(ctx, sqlcgen.MarkVersionRevokedParams{
		RevokedAt: nullMillis(&at), RevocationReason: string(reason), TenantID: t.tenant, Fingerprint: fingerprint,
	})
}

func (t *tenantStore) KeyCompromised(ctx context.Context, publicKeyHash string) (bool, error) {
	return t.keyCompromised(ctx, t.q, publicKeyHash)
}

func (t *tenantStore) keyCompromised(ctx context.Context, q *sqlcgen.Queries, hash string) (bool, error) {
	n, err := q.CountCompromisedKeys(ctx, sqlcgen.CountCompromisedKeysParams{TenantID: t.tenant, PublicKeyHash: hash})
	return n > 0, err
}

func (t *tenantStore) InsertCertificateVersion(ctx context.Context, v *domain.CertificateVersion) error {
	insert, err := t.prepareVersion(ctx, v)
	if err != nil {
		return err
	}
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		// Much can have happened since the version was ordered.
		id := v.CertificateID.String()
		if n, err := q.LockCertificate(ctx, sqlcgen.LockCertificateParams{TenantID: t.tenant, ID: id}); err != nil {
			return err
		} else if n == 0 {
			return port.ErrBadReference
		}
		c, err := q.GetCertificate(ctx, sqlcgen.GetCertificateParams{TenantID: t.tenant, ID: id})
		if err != nil {
			return err
		}
		if c.Status == string(domain.StatusRevoked) && !v.Reopen {
			return port.ErrRevoked
		}
		compromised, err := t.keyCompromised(ctx, q, v.PublicKeyHash)
		if err != nil {
			return err
		}
		if compromised {
			return port.ErrCompromisedKey
		}
		return insert(q)
	})
}

// prepareVersion returns what stores a new version, to be run in a transaction.
func (t *tenantStore) prepareVersion(ctx context.Context, v *domain.CertificateVersion) (func(q *sqlcgen.Queries) error, error) {
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	if err := errors.Join(domain.CheckTime("not_before", &v.NotBefore), domain.CheckTime("not_after", &v.NotAfter)); err != nil {
		return nil, err
	}
	id := newID(&v.ID)
	key, err := t.sealKey(ctx, v.PrivateKeyPEM, labelVersionKey, id)
	if err != nil {
		return nil, err
	}
	v.HasPrivateKey = key != ""
	v.Fingerprint, v.Serial = domain.LeafIdentity(v.LeafPEM)
	v.PublicKeyHash = crypto.CertificateKeyHash(v.LeafPEM)
	certificate := v.CertificateID.String()
	return func(q *sqlcgen.Queries) error {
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
		if v.NewKey {
			if err := q.ClearKeyExposed(ctx, sqlcgen.ClearKeyExposedParams{TenantID: t.tenant, ID: certificate}); err != nil {
				return err
			}
		}
		// In the same transaction, so that a crash cannot leave a stored version with the status "renewing".
		if err := q.MarkCertificateIssued(ctx, sqlcgen.MarkCertificateIssuedParams{UpdatedAt: formatTime(time.Now()), TenantID: t.tenant, ID: certificate}); err != nil {
			return err
		}
		return writeError(q.InsertCertificateVersion(ctx, sqlcgen.InsertCertificateVersionParams{
			TenantID: t.tenant, ID: id, CertificateID: certificate, Sequence: v.Sequence,
			NotBefore: formatTime(v.NotBefore), NotAfter: formatTime(v.NotAfter),
			LeafPem: string(v.LeafPEM), ChainPem: string(v.ChainPEM), PrivateKeyPem: key,
			ProviderKind: string(v.ProviderKind), AcmeProvider: nullString(string(v.ACMEProvider)),
			CustomAcmeUrl: nullString(v.CustomACMEURL), ChallengeType: nullString(string(v.ChallengeType)),
			Fingerprint: v.Fingerprint, Serial: v.Serial, PublicKeyHash: v.PublicKeyHash, RenewAfter: nullMillis(v.RenewAfter), CreatedAt: formatTime(v.CreatedAt),
		}))
	}, nil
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

func (t *tenantStore) SetVersionRenewAfter(ctx context.Context, versionID uuid.UUID, at, checkAgainAt *time.Time) error {
	if err := errors.Join(domain.CheckTime("renew_after", at), domain.CheckTime("renew_check_at", checkAgainAt)); err != nil {
		return err
	}
	return updated(t.q.SetVersionRenewAfter(ctx, sqlcgen.SetVersionRenewAfterParams{
		RenewAfter: nullMillis(at), RenewCheckAt: nullMillis(checkAgainAt), TenantID: t.tenant, ID: versionID.String(),
	}))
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
		Path: r.Path, DestinationRevision: r.DestinationRevision, CheckedAt: fromNullMillis(r.CheckedAt),
		DeliveredAt: fromNullMillis(r.DeliveredAt), CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt),
	}, p.err
}
