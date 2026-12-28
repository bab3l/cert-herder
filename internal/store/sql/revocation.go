package sqlstore

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

// Everything here holds the tenant's lock, as does whatever stores a version. So each version is either seen by a
// revocation, or stored after it and checked against it.

func (t *tenantStore) StartRevocation(ctx context.Context, r port.RevocationRequest) (out *domain.Revocation, err error) {
	err = t.inTx(ctx, func(q *sqlcgen.Queries) error {
		out, err = t.startRevocation(ctx, q, r)
		return err
	})
	return out, err
}

func (t *tenantStore) startRevocation(ctx context.Context, q *sqlcgen.Queries, r port.RevocationRequest) (*domain.Revocation, error) {
	if err := t.lockTenant(ctx, q); err != nil {
		return nil, err
	}
	out := &domain.Revocation{}
	var fingerprint, keyHash, first string // first is the certificate that was asked for
	if r.Issued != nil {
		fingerprint, keyHash = r.Issued.Fingerprint, r.Issued.PublicKeyHash
	} else {
		first = r.CertificateID.String()
		rows, err := q.ListCertificateVersions(ctx, sqlcgen.ListCertificateVersionsParams{TenantID: t.tenant, CertificateID: first})
		list, err := convert(rows, err, versionFromRow)
		if err != nil {
			return nil, err
		}
		i := 0
		if r.VersionID != nil {
			i = slices.IndexFunc(list, func(v domain.CertificateVersion) bool { return v.ID == *r.VersionID })
		}
		if i < 0 || len(list) == 0 {
			return nil, port.ErrNotFound
		}
		out.Version = &list[i]
		fingerprint, keyHash = list[i].Fingerprint, list[i].PublicKeyHash
		same := r.Reason == domain.RevokedKeyCompromise && keyHash != "" && list[0].PublicKeyHash == keyHash
		if r.Check != nil {
			if err := r.Check(&list[i], &list[0], same); err != nil {
				return nil, err
			}
		}
	}
	rows, err := q.ListIssuedWithKey(ctx, sqlcgen.ListIssuedWithKeyParams{TenantID: t.tenant, PublicKeyHash: keyHash, Now: r.At.UnixMilli()})
	issued, err := convert(rows, err, issuedFromRow)
	if err != nil {
		return nil, err
	}

	compromised := r.Reason == domain.RevokedKeyCompromise && keyHash != ""
	wantedKey := ""
	if compromised {
		wantedKey = keyHash
		if err := t.recordCompromised(ctx, q, keyHash, r.At); err != nil {
			return nil, err
		}
	}
	certificates, err := q.ListCertificatesWith(ctx, sqlcgen.ListCertificatesWithParams{TenantID: t.tenant, Fingerprint: fingerprint, PublicKeyHash: wantedKey})
	if err != nil {
		return nil, err
	}
	if first != "" {
		certificates = slices.Insert(slices.DeleteFunc(certificates, func(id string) bool { return id == first }), 0, first)
	}
	issuers, err := q.ListIssuers(ctx, t.tenant)
	if err != nil {
		return nil, err
	}
	stored := map[string]bool{} // fingerprints
	for _, id := range certificates {
		if _, err := q.LockCertificate(ctx, sqlcgen.LockCertificateParams{TenantID: t.tenant, ID: id}); err != nil {
			return nil, err
		}
		c, err := q.GetCertificate(ctx, sqlcgen.GetCertificateParams{TenantID: t.tenant, ID: id})
		if err != nil {
			return nil, err
		}
		rows, err := q.ListCertificateVersions(ctx, sqlcgen.ListCertificateVersionsParams{TenantID: t.tenant, CertificateID: id})
		versions, err := convert(rows, err, versionFromRow)
		if err != nil {
			return nil, err
		}
		var p reader
		a := domain.AffectedCertificate{ID: p.id(c.ID), Name: c.Name}
		if p.err != nil {
			return nil, p.err
		}
		asked := func(v *domain.CertificateVersion) bool {
			if out.Version != nil && v.ID == out.Version.ID {
				return true
			}
			return fingerprint != "" && v.Fingerprint == fingerprint
		}
		own := slices.ContainsFunc(versions, func(v domain.CertificateVersion) bool { return asked(&v) })
		for i := range versions {
			v := &versions[i]
			withKey := compromised && v.PublicKeyHash == keyHash
			// A built-in CA knows what it signed. Others can be asked while their issuer is here.
			canAsk := v.ProviderKind == domain.ProviderKindInternal && (v.RevokedAt != nil || v.IssuerID != nil &&
				slices.ContainsFunc(issuers, func(i sqlcgen.Issuer) bool { return i.ID == v.IssuerID.String() })) ||
				slices.ContainsFunc(issued, func(i domain.IssuedCertificate) bool { return i.Fingerprint == v.Fingerprint })
			if out.Version != nil && v.ID == out.Version.ID && !canAsk {
				return nil, port.ErrNotSupported
			}
			if i == 0 && withKey {
				if err := q.SetKeyExposed(ctx, sqlcgen.SetKeyExposedParams{TenantID: t.tenant, ID: id}); err != nil {
					return nil, err
				}
			}
			if !r.At.Before(v.NotAfter) {
				continue
			}
			wanted := (asked(v) || withKey) && canAsk
			// For a version that was revoked before, only a new request for just that one cancels what was ordered since.
			if i == 0 && wanted && (v.RevokedAt == nil || asked(v)) {
				if err := t.setRevoked(ctx, q, id); err != nil {
					return nil, err
				}
			}
			if v.RevokedAt != nil {
				continue
			}
			switch {
			case wanted:
				if err := q.SetRevocationPending(ctx, sqlcgen.SetRevocationPendingParams{
					TenantID: t.tenant, ID: v.ID.String(), RevocationReason: string(r.Reason),
				}); err != nil {
					return nil, err
				}
				// Whoever asked tells the CA now, so this is for later. One that waits already keeps its time.
				if _, err := t.enqueueIfNone(ctx, q, &domain.Job{
					Kind: domain.JobCertRevoke, SubjectID: v.ID, MaxAttempts: math.MaxInt32, RequestedBy: r.RequestedBy,
					RunAt: r.At.Add(domain.RevocationRetryDelay(0)),
				}); err != nil {
					return nil, err
				}
				stored[v.Fingerprint] = true
				a.Revoke = append(a.Revoke, *v)
			case own || withKey:
				a.StillValid = append(a.StillValid, *v)
			}
		}
		out.Certificates = append(out.Certificates, a)
	}
	for _, i := range issued {
		if i.RevokedAt == nil && !stored[i.Fingerprint] && (compromised || i.Fingerprint == fingerprint) {
			out.Issued = append(out.Issued, i)
		}
	}
	return out, nil
}

func (t *tenantStore) recordCompromised(ctx context.Context, q *sqlcgen.Queries, keyHash string, at time.Time) error {
	return q.InsertCompromisedKey(ctx, sqlcgen.InsertCompromisedKeyParams{TenantID: t.tenant, PublicKeyHash: keyHash, CreatedAt: at.UnixMilli()})
}

func (t *tenantStore) setRevoked(ctx context.Context, q *sqlcgen.Queries, certificate string) error {
	if err := q.DeleteQueuedCertificateJobs(ctx, sqlcgen.DeleteQueuedCertificateJobsParams{TenantID: t.tenant, SubjectID: certificate}); err != nil {
		return err
	}
	_, err := q.SetCertificateStatus(ctx, sqlcgen.SetCertificateStatusParams{
		Status: string(domain.StatusRevoked), UpdatedAt: formatTime(time.Now()), TenantID: t.tenant, ID: certificate,
	})
	return err
}

func (t *tenantStore) PendingRevocation(ctx context.Context, versionID uuid.UUID) (*domain.CertificateVersion, error) {
	row, err := t.q.GetPendingRevocation(ctx, sqlcgen.GetPendingRevocationParams{TenantID: t.tenant, ID: versionID.String()})
	return one(row, err, versionFromRow)
}

func (s *Store) CountPendingRevocations(ctx context.Context, now time.Time) (int64, error) {
	return s.q.CountPendingRevocations(ctx, formatTime(now))
}

func (t *tenantStore) MarkVersionRevoked(ctx context.Context, fingerprint string, reason domain.RevocationReason, at time.Time) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := t.lockTenant(ctx, q); err != nil {
			return err
		}
		rows, err := q.ListVersionsByFingerprint(ctx, sqlcgen.ListVersionsByFingerprintParams{TenantID: t.tenant, Fingerprint: fingerprint})
		if err != nil || len(rows) == 0 {
			return err
		}
		return t.markRevoked(ctx, q, fingerprint, rows[0].PublicKeyHash, reason, at)
	})
}

// markRevoked does what [port.CertificateRepository] says about MarkVersionRevoked. It needs the tenant's lock.
func (t *tenantStore) markRevoked(ctx context.Context, q *sqlcgen.Queries, fingerprint, keyHash string, reason domain.RevocationReason, at time.Time) error {
	compromised := reason == domain.RevokedKeyCompromise && keyHash != ""
	if compromised {
		if err := t.recordCompromised(ctx, q, keyHash, at); err != nil {
			return err
		}
	}
	certificates, err := q.ListCertificatesWith(ctx, sqlcgen.ListCertificatesWithParams{TenantID: t.tenant, Fingerprint: fingerprint, PublicKeyHash: keyHash})
	if err != nil {
		return err
	}
	for _, id := range certificates {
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
		// If it was revoked before, a replacement may have been ordered since.
		if newest.Fingerprint == fingerprint && !newest.RevokedAt.Valid {
			if err := t.setRevoked(ctx, q, id); err != nil {
				return err
			}
		}
	}
	if err := q.DeleteQueuedRevocationJobs(ctx, sqlcgen.DeleteQueuedRevocationJobsParams{TenantID: t.tenant, Fingerprint: fingerprint}); err != nil {
		return err
	}
	return q.MarkVersionRevoked(ctx, sqlcgen.MarkVersionRevokedParams{
		RevokedAt: nullMillis(&at), RevocationReason: string(reason), TenantID: t.tenant, Fingerprint: fingerprint,
	})
}
