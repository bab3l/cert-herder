package sqlstore

import (
	"context"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func (t *tenantStore) ImportCertificate(ctx context.Context, c *domain.Certificate, v *domain.CertificateVersion) error {
	insertCertificate, err := t.prepareCertificate(ctx, c)
	if err != nil {
		return err
	}
	v.CertificateID = c.ID
	insertVersion, err := t.prepareVersion(ctx, v)
	if err != nil {
		return err
	}
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		// Without the lock, two imports at the same moment would both find nothing.
		if err := t.lockTenant(ctx, q); err != nil {
			return err
		}
		if v.Fingerprint != "" {
			n, err := q.CountVersionsByFingerprint(ctx, sqlcgen.CountVersionsByFingerprintParams{TenantID: t.tenant, Fingerprint: v.Fingerprint})
			if err != nil {
				return err
			}
			if n > 0 {
				return port.ErrStored
			}
		}
		if err := insertCertificate(q); err != nil {
			return err
		}
		return insertVersion(q)
	})
}

func (t *tenantStore) lockTenant(ctx context.Context, q *sqlcgen.Queries) error {
	n, err := q.LockTenant(ctx, t.tenant)
	if err == nil && n == 0 {
		return port.ErrBadReference
	}
	return err
}

func (t *tenantStore) AddVersion(ctx context.Context, c *domain.Certificate, v *domain.CertificateVersion, latest int64) error {
	v.CertificateID = c.ID
	insert, err := t.prepareVersion(ctx, v)
	if err != nil {
		return err
	}
	return revised(&c.Revision, t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := t.lockTenant(ctx, q); err != nil {
			return err
		}
		if err := changed(q.SetCertificateUploaded(ctx, sqlcgen.SetCertificateUploadedParams{
			Status: string(c.Status), KeyExposed: boolInt(c.KeyExposed), UpdatedAt: formatTime(v.CreatedAt),
			TenantID: t.tenant, ID: c.ID.String(), Revision: c.Revision,
		})); err != nil {
			return err
		}
		if err := insert(q); err != nil {
			return err
		}
		if v.Sequence != latest+1 {
			return port.ErrChanged
		}
		return nil
	}))
}

func (t *tenantStore) FindVersions(ctx context.Context, fingerprint string) ([]domain.CertificateVersion, error) {
	rows, err := t.q.ListVersionsByFingerprint(ctx, sqlcgen.ListVersionsByFingerprintParams{TenantID: t.tenant, Fingerprint: fingerprint})
	return convert(rows, err, versionFromRow)
}
