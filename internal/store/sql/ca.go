package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/store/sql/sqlcgen"
)

var _ port.CRLSource = (*Store)(nil)

// crlGrace is how long after its expiry a revoked certificate stays on the CRL, so that it appears on at
// least one that was signed after it expired (RFC 5280, 3.3).
const crlGrace = 7 * 24 * time.Hour

func authorityFromRow(r sqlcgen.CaAuthority) (domain.Authority, error) {
	var p reader
	return domain.Authority{
		ID: p.id(r.ID), IssuerID: p.id(r.IssuerID), Root: r.Root != 0, RootID: p.nullID(r.RootID), State: domain.AuthorityState(r.State),
		PublicKeyHash: r.PublicKeyHash, SubjectKey: r.Subject, Imported: r.Imported != 0, CSRPEM: []byte(r.CsrPem), CertificatePEM: []byte(r.CertificatePem), ChainPEM: []byte(r.ChainPem),
		HasKey: r.PrivateKey != "", NotBefore: fromMillis(r.NotBefore), NotAfter: fromMillis(r.NotAfter), CreatedAt: fromMillis(r.CreatedAt),
		ActivatedAt: fromNullMillis(r.ActivatedAt), RetiredAt: fromNullMillis(r.RetiredAt), RevokedAt: fromNullMillis(r.RevokedAt),
		RevocationReason: domain.RevocationReason(r.RevocationReason), KeyExportedAt: fromNullMillis(r.KeyExportedAt),
		CRLID: r.CrlID, CRLNumber: r.CrlNumber, CRLNextUpdate: fromNullMillis(r.CrlNextUpdate),
	}, p.named("CA", r.ID)
}

func issuedFromRow(r sqlcgen.CaIssued) (domain.IssuedCertificate, error) {
	var p reader
	i := domain.IssuedCertificate{
		AuthorityID: p.id(r.AuthorityID), Serial: r.Serial, Fingerprint: r.Fingerprint, PublicKeyHash: r.PublicKeyHash, CertificateID: p.optionalID(r.CertificateID),
		NotBefore: fromMillis(r.NotBefore), NotAfter: fromMillis(r.NotAfter), CreatedAt: fromMillis(r.CreatedAt),
		RevokedAt: fromNullMillis(r.RevokedAt), RevocationReason: domain.RevocationReason(r.RevocationReason),
	}
	p.json(r.NamesJson, &i.Names)
	return i, p.named("issued certificate", r.Serial)
}

func (t *tenantStore) ListAuthorities(ctx context.Context, issuerID uuid.UUID, now time.Time) ([]domain.Authority, error) {
	rows, err := t.q.ListAuthorities(ctx, sqlcgen.ListAuthoritiesParams{TenantID: t.tenant, IssuerID: issuerID.String()})
	list, err := convert(rows, err, authorityFromRow)
	if err != nil {
		return nil, err
	}
	counts, err := t.q.CountIssuedByAuthority(ctx, sqlcgen.CountIssuedByAuthorityParams{Now: now.UnixMilli(), TenantID: t.tenant, IssuerID: issuerID.String()})
	if err != nil {
		return nil, err
	}
	for _, c := range counts {
		for i := range list {
			if list[i].ID.String() == c.AuthorityID {
				list[i].Issued, list[i].Unexpired = c.Total, c.Unexpired
			}
		}
	}
	return list, nil
}

func (t *tenantStore) GetAuthority(ctx context.Context, id uuid.UUID) (*domain.Authority, error) {
	row, err := t.q.GetAuthority(ctx, sqlcgen.GetAuthorityParams{TenantID: t.tenant, ID: id.String()})
	return one(row, err, authorityFromRow)
}

func (t *tenantStore) GetAuthorityKey(ctx context.Context, id uuid.UUID) ([]byte, error) {
	row, err := t.q.GetAuthority(ctx, sqlcgen.GetAuthorityParams{TenantID: t.tenant, ID: id.String()})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && row.PrivateKey == "") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t.openKey(ctx, row.PrivateKey, labelCAKey, row.ID)
}

func (t *tenantStore) CreateAuthorities(ctx context.Context, list []*domain.Authority, signed []domain.IssuedCertificate) error {
	keys := make([]string, len(list))
	for i, a := range list {
		var err error
		if keys[i], err = t.sealKey(ctx, a.PrivateKeyPEM, labelCAKey, newID(&a.ID)); err != nil {
			return err
		}
		a.HasKey = true
	}
	err := t.inTx(ctx, func(q *sqlcgen.Queries) error {
		for i, a := range list {
			if err := q.InsertAuthority(ctx, sqlcgen.InsertAuthorityParams{
				TenantID: t.tenant, ID: a.ID.String(), IssuerID: a.IssuerID.String(), Root: boolInt(a.Root), RootID: nullID(a.RootID), State: string(a.State),
				PublicKeyHash: a.PublicKeyHash, Subject: a.SubjectKey, Imported: boolInt(a.Imported), PrivateKey: keys[i], CsrPem: string(a.CSRPEM), CertificatePem: string(a.CertificatePEM), ChainPem: string(a.ChainPEM),
				NotBefore: a.NotBefore.UnixMilli(), NotAfter: a.NotAfter.UnixMilli(), CreatedAt: a.CreatedAt.UnixMilli(), CrlID: a.CRLID,
			}); err != nil {
				return writeError(err)
			}
		}
		for i := range signed {
			if err := t.recordIssued(ctx, q, &signed[i]); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, port.ErrExists) {
		return t.whatExists(ctx, list)
	}
	return err
}

// whatExists says why the database refused new CAs.
func (t *tenantStore) whatExists(ctx context.Context, list []*domain.Authority) error {
	for _, a := range list {
		n, err := t.q.CountOwnAuthoritiesWithKey(ctx, sqlcgen.CountOwnAuthoritiesWithKeyParams{PublicKeyHash: a.PublicKeyHash, TenantID: t.tenant})
		if err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: a CA with this key", port.ErrExists)
		}
		if n, err = t.q.CountAuthoritiesWithKey(ctx, sqlcgen.CountAuthoritiesWithKeyParams{PublicKeyHash: a.PublicKeyHash, NotTenantID: t.tenant}); err != nil {
			return err
		}
		if n > 0 {
			slog.WarnContext(ctx, "refused a CA, because another tenant has one with the same key, and each would publish its own CRL", "tenant_id", t.id)
			return fmt.Errorf("%w: this CA's key cannot be used here. Make a new CA; the server's log has the reason", port.ErrExists)
		}
	}
	return errSubjectExists
}

var errSubjectExists = fmt.Errorf("%w: another CA has the same subject; add a year or a number to common_name, or delete the other CA", port.ErrExists)

func (t *tenantStore) CompleteAuthority(ctx context.Context, a *domain.Authority) error {
	err := changed(t.q.CompleteAuthority(ctx, sqlcgen.CompleteAuthorityParams{
		Subject:        a.SubjectKey,
		CertificatePem: string(a.CertificatePEM), ChainPem: string(a.ChainPEM), NotBefore: a.NotBefore.UnixMilli(), NotAfter: a.NotAfter.UnixMilli(),
		TenantID: t.tenant, ID: a.ID.String(),
	}))
	if errors.Is(err, port.ErrExists) {
		return errSubjectExists
	}
	return err
}

func (t *tenantStore) ActivateAuthority(ctx context.Context, issuerID, id uuid.UUID, now time.Time) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := updated(q.LockIssuer(ctx, sqlcgen.LockIssuerParams{TenantID: t.tenant, ID: issuerID.String()})); err != nil {
			return err
		}
		if err := q.RetireActiveAuthority(ctx, sqlcgen.RetireActiveAuthorityParams{RetiredAt: nullMillis(&now), TenantID: t.tenant, IssuerID: issuerID.String()}); err != nil {
			return err
		}
		return changed(q.ActivateAuthority(ctx, sqlcgen.ActivateAuthorityParams{
			ActivatedAt: nullMillis(&now), TenantID: t.tenant, IssuerID: issuerID.String(), ID: id.String(),
		}))
	})
}

func (t *tenantStore) RevokeAuthority(ctx context.Context, a *domain.Authority, reason domain.RevocationReason, now time.Time) error {
	_, serial := domain.LeafIdentity(a.CertificatePEM)
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := changed(q.RevokeAuthority(ctx, sqlcgen.RevokeAuthorityParams{
			RevokedAt: nullMillis(&now), RevocationReason: string(reason), TenantID: t.tenant, ID: a.ID.String(),
		})); err != nil {
			return err
		}
		if a.RootID == nil {
			return nil
		}
		_, err := t.revokeIssued(ctx, q, *a.RootID, serial, reason, now)
		return err
	})
}

func (t *tenantStore) DeleteAuthority(ctx context.Context, issuerID, id uuid.UUID, force bool, now time.Time) error {
	inUse := func(why string) error {
		if force {
			return nil
		}
		return fmt.Errorf("%w: %s", port.ErrInUse, why)
	}
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		// Nothing can be signed, and no authority can be added below the root, until this ends.
		if err := updated(q.LockIssuer(ctx, sqlcgen.LockIssuerParams{TenantID: t.tenant, ID: issuerID.String()})); err != nil {
			return err
		}
		if err := updated(q.LockAuthority(ctx, sqlcgen.LockAuthorityParams{TenantID: t.tenant, ID: id.String()})); err != nil {
			return err
		}
		a, err := q.GetAuthority(ctx, sqlcgen.GetAuthorityParams{TenantID: t.tenant, ID: id.String()})
		if errors.Is(err, sql.ErrNoRows) || err == nil && (a.Root != 0 || a.IssuerID != issuerID.String()) {
			return port.ErrNotFound
		}
		if err != nil {
			return err
		}
		if a.State == string(domain.AuthorityActive) {
			if err := inUse("this CA is active"); err != nil {
				return err
			}
		}
		if a.Imported != 0 && !a.RevokedAt.Valid && a.NotAfter > now.UnixMilli() {
			if err := inUse("this CA was imported, so certificates that are not recorded here may need it in the trust bundle until " + fromMillis(a.NotAfter).Format(time.DateOnly)); err != nil {
				return err
			}
		}
		counts, err := q.CountIssuedByAuthority(ctx, sqlcgen.CountIssuedByAuthorityParams{Now: now.UnixMilli(), TenantID: t.tenant, IssuerID: issuerID.String()})
		if err != nil {
			return err
		}
		for _, c := range counts {
			if c.AuthorityID == a.ID && c.Unexpired > 0 {
				if err := inUse(fmt.Sprintf("%d certificates of this CA have not expired, and could not be revoked any more", c.Unexpired)); err != nil {
					return err
				}
			}
		}
		if err := t.deleteAuthority(ctx, q, a.ID); err != nil || !a.RootID.Valid {
			return err
		}
		others, err := q.CountAuthoritiesOfRoot(ctx, sqlcgen.CountAuthoritiesOfRootParams{TenantID: t.tenant, RootID: a.RootID})
		if err != nil || others > 0 {
			return err
		}
		root, err := q.GetAuthority(ctx, sqlcgen.GetAuthorityParams{TenantID: t.tenant, ID: a.RootID.String})
		if err != nil {
			return err
		}
		if root.PrivateKey != "" {
			if err := inUse("this would also delete the key of its root"); err != nil {
				return err
			}
		}
		revoked, err := q.ListRevoked(ctx, sqlcgen.ListRevokedParams{TenantID: t.tenant, AuthorityID: root.ID, ExpiredBefore: now.UnixMilli()})
		if err != nil {
			return err
		}
		if len(revoked) > 0 {
			if err := inUse("this would also delete the CRL of its root, which says that a CA is revoked that has not expired"); err != nil {
				return err
			}
		}
		return t.deleteAuthority(ctx, q, root.ID)
	})
}

func (t *tenantStore) deleteAuthority(ctx context.Context, q *sqlcgen.Queries, id string) error {
	if err := q.DeleteIssued(ctx, sqlcgen.DeleteIssuedParams{TenantID: t.tenant, AuthorityID: id}); err != nil {
		return err
	}
	return deleted(q.DeleteAuthority(ctx, sqlcgen.DeleteAuthorityParams{TenantID: t.tenant, ID: id}))
}

func (t *tenantStore) MarkKeyExported(ctx context.Context, id uuid.UUID, now time.Time) error {
	return changed(t.q.MarkKeyExported(ctx, sqlcgen.MarkKeyExportedParams{KeyExportedAt: nullMillis(&now), TenantID: t.tenant, ID: id.String()}))
}

func (t *tenantStore) DeleteRootKey(ctx context.Context, id uuid.UUID, now time.Time, sign port.SignCRL) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := changed(q.LockSigningAuthority(ctx, sqlcgen.LockSigningAuthorityParams{TenantID: t.tenant, ID: id.String()})); err != nil {
			return err
		}
		if err := t.signCRL(ctx, q, id, now, sign); err != nil {
			return err
		}
		return changed(q.ClearAuthorityKey(ctx, sqlcgen.ClearAuthorityKeyParams{TenantID: t.tenant, ID: id.String()}))
	})
}

func (t *tenantStore) RecordIssued(ctx context.Context, i *domain.IssuedCertificate) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := t.recordIssued(ctx, q, i); err != nil {
			return err
		}
		// So that a revocation either finds this record or prevents it.
		if err := t.lockTenant(ctx, q); err != nil {
			return err
		}
		compromised, err := t.keyCompromised(ctx, q, i.PublicKeyHash)
		if err == nil && compromised {
			err = port.ErrCompromisedKey
		}
		return err
	})
}

func (t *tenantStore) recordIssued(ctx context.Context, q *sqlcgen.Queries, i *domain.IssuedCertificate) error {
	if err := changed(q.LockSigningAuthority(ctx, sqlcgen.LockSigningAuthorityParams{TenantID: t.tenant, ID: i.AuthorityID.String()})); err != nil {
		return err
	}
	names, err := toJSON(i.Names)
	if err != nil {
		return err
	}
	return writeError(q.InsertIssued(ctx, sqlcgen.InsertIssuedParams{
		TenantID: t.tenant, AuthorityID: i.AuthorityID.String(), Serial: i.Serial, Fingerprint: i.Fingerprint, PublicKeyHash: i.PublicKeyHash, CertificateID: optionalID(i.CertificateID),
		NamesJson: names, NotBefore: i.NotBefore.UnixMilli(), NotAfter: i.NotAfter.UnixMilli(), CreatedAt: i.CreatedAt.UnixMilli(),
	}))
}

func (t *tenantStore) ListIssued(ctx context.Context, issuerID uuid.UUID, expireAfter time.Time) ([]domain.IssuedCertificate, error) {
	rows, err := t.q.ListIssued(ctx, sqlcgen.ListIssuedParams{TenantID: t.tenant, IssuerID: issuerID.String(), Now: expireAfter.UnixMilli()})
	return convert(rows, err, issuedFromRow)
}

func (t *tenantStore) FindIssued(ctx context.Context, serial string) ([]domain.IssuedCertificate, error) {
	rows, err := t.q.FindIssued(ctx, sqlcgen.FindIssuedParams{TenantID: t.tenant, Serial: serial})
	return convert(rows, err, issuedFromRow)
}

func (t *tenantStore) RevokeIssued(ctx context.Context, authorityID uuid.UUID, serial string, reason domain.RevocationReason, now time.Time) (done bool, err error) {
	err = t.inTx(ctx, func(q *sqlcgen.Queries) error {
		done, err = t.revokeIssued(ctx, q, authorityID, serial, reason, now)
		return err
	})
	return done, err
}

func (t *tenantStore) revokeIssued(ctx context.Context, q *sqlcgen.Queries, authorityID uuid.UUID, serial string, reason domain.RevocationReason, now time.Time) (bool, error) {
	// Takes the CA's lock first, as signing a CRL does, so that the revocation is on that CRL or makes another due.
	if err := q.MarkCRLDue(ctx, sqlcgen.MarkCRLDueParams{TenantID: t.tenant, ID: authorityID.String()}); err != nil {
		return false, err
	}
	if err := t.lockTenant(ctx, q); err != nil {
		return false, err
	}
	issued, err := q.GetIssued(ctx, sqlcgen.GetIssuedParams{TenantID: t.tenant, AuthorityID: authorityID.String(), Serial: serial})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := q.RevokeIssued(ctx, sqlcgen.RevokeIssuedParams{
		RevokedAt: nullMillis(&now), RevocationReason: string(reason), TenantID: t.tenant, AuthorityID: authorityID.String(), Serial: serial,
	})
	if err != nil {
		return false, err
	}
	return n > 0, t.markRevoked(ctx, q, issued.Fingerprint, issued.PublicKeyHash, reason, now)
}

func (t *tenantStore) PublishCRL(ctx context.Context, authorityID uuid.UUID, now time.Time, sign port.SignCRL) (done bool, err error) {
	err = t.inTx(ctx, func(q *sqlcgen.Queries) error {
		n, err := q.ClaimCRL(ctx, sqlcgen.ClaimCRLParams{TenantID: t.tenant, ID: authorityID.String(), Now: now.UnixMilli()})
		if err != nil || n == 0 {
			return err
		}
		done = true
		return t.signCRL(ctx, q, authorityID, now, sign)
	})
	return done && err == nil, err
}

// signCRL needs the lock on the CA.
func (t *tenantStore) signCRL(ctx context.Context, q *sqlcgen.Queries, id uuid.UUID, now time.Time, sign port.SignCRL) error {
	a, err := q.GetAuthority(ctx, sqlcgen.GetAuthorityParams{TenantID: t.tenant, ID: id.String()})
	if err != nil {
		return err
	}
	rows, err := q.ListRevoked(ctx, sqlcgen.ListRevokedParams{TenantID: t.tenant, AuthorityID: a.ID, ExpiredBefore: now.Add(-crlGrace).UnixMilli()})
	revoked, err := convert(rows, err, func(r sqlcgen.ListRevokedRow) (domain.IssuedCertificate, error) {
		return domain.IssuedCertificate{AuthorityID: id, Serial: r.Serial, RevokedAt: fromNullMillis(r.RevokedAt), RevocationReason: domain.RevocationReason(r.RevocationReason)}, nil
	})
	if err != nil {
		return err
	}
	crl, err := sign(a.CrlNumber, revoked)
	if err != nil {
		return err
	}
	if crl.Number <= a.CrlNumber {
		return fmt.Errorf("CRL number %d does not follow %d", crl.Number, a.CrlNumber)
	}
	return q.StoreCRL(ctx, sqlcgen.StoreCRLParams{
		CrlNumber: crl.Number, CrlDer: base64.StdEncoding.EncodeToString(crl.DER), CrlNextUpdate: nullMillis(&crl.NextUpdate), CrlDueAt: crl.RenewAt.UnixMilli(),
		TenantID: t.tenant, ID: a.ID,
	})
}

// ListDueCRLs leaves out CAs that have expired.
func (s *Store) ListDueCRLs(ctx context.Context, now time.Time) ([]domain.DueCRL, error) {
	rows, err := s.q.ListDueCRLs(ctx, now.UnixMilli())
	return convert(rows, err, func(r sqlcgen.ListDueCRLsRow) (domain.DueCRL, error) {
		var p reader
		return domain.DueCRL{TenantID: domain.TenantID(r.TenantID), AuthorityID: p.id(r.ID)}, p.err
	})
}

func (s *Store) GetCRL(ctx context.Context, crlID string) ([]byte, error) {
	if _, err := uuid.Parse(crlID); err != nil {
		return nil, nil //nolint:nilerr // anybody can ask, and there is no such list
	}
	der, err := s.q.GetCRL(ctx, crlID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && der == "") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(der)
}

// CountAuthorities covers the CAs of every tenant that have a certificate.
func (s *Store) CountAuthorities(ctx context.Context) ([]domain.AuthorityCount, error) {
	rows, err := s.q.CountAuthorities(ctx)
	return convert(rows, err, func(r sqlcgen.CountAuthoritiesRow) (domain.AuthorityCount, error) {
		var p reader
		c := domain.AuthorityCount{ID: p.id(r.ID), Root: r.Root != 0, State: domain.AuthorityState(r.State), NotBefore: fromMillis(r.NotBefore), NotAfter: fromMillis(r.NotAfter), Issued: r.Issued}
		if r.HasKey {
			c.CRLNextUpdate = fromNullMillis(r.CrlNextUpdate)
		}
		return c, p.err
	})
}
