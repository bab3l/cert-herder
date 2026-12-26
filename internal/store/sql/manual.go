package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func (t *tenantStore) SaveCSR(ctx context.Context, certificateID uuid.UUID, csrPEM, keyPEM []byte) error {
	id := certificateID.String()
	key, err := t.sealKey(ctx, keyPEM, labelManualCSRKey, id)
	if err != nil {
		return err
	}
	return writeError(t.q.UpsertManualCSR(ctx, sqlcgen.UpsertManualCSRParams{
		TenantID: t.tenant, CertificateID: id, CsrPem: string(csrPEM), PrivateKeyPem: key, UpdatedAt: formatTime(time.Now()),
	}))
}

func (t *tenantStore) GetCSR(ctx context.Context, certificateID uuid.UUID) ([]byte, error) {
	row, err := t.q.GetManualCSR(ctx, sqlcgen.GetManualCSRParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return []byte(row.CsrPem), err
}

// GetCSRKey returns the CSR with its private key.
func (t *tenantStore) GetCSRKey(ctx context.Context, certificateID uuid.UUID) (csrPEM, keyPEM []byte, err error) {
	row, err := t.q.GetManualCSR(ctx, sqlcgen.GetManualCSRParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = t.openKey(ctx, row.PrivateKeyPem, labelManualCSRKey, row.CertificateID)
	return []byte(row.CsrPem), keyPEM, err
}

func (t *tenantStore) SaveManualCert(ctx context.Context, certificateID uuid.UUID, art domain.ManualCertArtifacts) error {
	id := certificateID.String()
	key, err := t.sealKey(ctx, art.PrivateKeyPEM, labelManualCertKey, id)
	if err != nil {
		return err
	}
	return writeError(t.q.UpsertManualCert(ctx, sqlcgen.UpsertManualCertParams{
		TenantID: t.tenant, CertificateID: id, CertPem: string(art.CertificatePEM), ChainPem: string(art.ChainPEM),
		KeyPem: key, UpdatedAt: formatTime(time.Now()),
	}))
}

func (t *tenantStore) GetManualCert(ctx context.Context, certificateID uuid.UUID) (*domain.ManualCertArtifacts, error) {
	row, err := t.q.GetManualCert(ctx, sqlcgen.GetManualCertParams{TenantID: t.tenant, CertificateID: certificateID.String()})
	return one(row, err, func(r sqlcgen.ManualCert) (domain.ManualCertArtifacts, error) {
		key, err := t.openKey(ctx, r.KeyPem, labelManualCertKey, r.CertificateID)
		return domain.ManualCertArtifacts{CertificatePEM: []byte(r.CertPem), ChainPEM: []byte(r.ChainPem), PrivateKeyPEM: key}, err
	})
}

// ACME account ciphertext is stored in a TEXT column; PostgreSQL requires valid UTF-8 there,
// so we persist base64. decodeACMEAccountKeyPEMEnc accepts legacy rows written as raw string(bytes).
func encodeACMEAccountKeyPEMEnc(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func decodeACMEAccountKeyPEMEnc(s string) []byte {
	if s == "" {
		return nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b
	}
	return []byte(s)
}

// GetACMEAccountKeyEnc returns the stored account key for a directory + EAB kid (empty kid if none).
func (t *tenantStore) GetACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string) (id uuid.UUID, enc []byte, err error) {
	row, err := t.q.GetACMEAccount(ctx, sqlcgen.GetACMEAccountParams{TenantID: t.tenant, DirectoryUrl: directoryURL, EabKid: eabKID})
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, nil, nil
	}
	if err != nil {
		return uuid.Nil, nil, err
	}
	if id, err = uuid.Parse(row.ID); err != nil {
		return uuid.Nil, nil, err
	}
	stored, err := t.openKey(ctx, row.AccountKeyPemEnc, labelACMEAccountKey, row.ID)
	if err != nil {
		return uuid.Nil, nil, err
	}
	return id, decodeACMEAccountKeyPEMEnc(string(stored)), nil
}

// SaveACMEAccountKeyEnc inserts or updates an ACME account's private key.
func (t *tenantStore) SaveACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string, enc []byte) error {
	id, _, err := t.GetACMEAccountKeyEnc(ctx, directoryURL, eabKID)
	if err != nil {
		return err
	}
	isNew := id == uuid.Nil
	idStr := newID(&id)
	sealed, err := t.sealKey(ctx, []byte(encodeACMEAccountKeyPEMEnc(enc)), labelACMEAccountKey, idStr)
	if err != nil {
		return err
	}
	now := formatTime(time.Now())
	if isNew {
		return writeError(t.q.InsertACMEAccount(ctx, sqlcgen.InsertACMEAccountParams{
			TenantID: t.tenant, ID: idStr, DirectoryUrl: directoryURL, EabKid: eabKID,
			AccountKeyPemEnc: sealed, CreatedAt: now, UpdatedAt: now,
		}))
	}
	return updated(t.q.UpdateACMEAccountKey(ctx, sqlcgen.UpdateACMEAccountKeyParams{
		AccountKeyPemEnc: sealed, UpdatedAt: now, TenantID: t.tenant, ID: idStr,
	}))
}
