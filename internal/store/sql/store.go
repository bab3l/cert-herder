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
)

// Store implements repositories on top of database/sql.
type Store struct {
	db      *sql.DB
	dialect string
}

func New(db *sql.DB, dialect string) *Store {
	return &Store{db: db, dialect: dialect}
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("empty time")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Parse(time.RFC3339, s)
	}
	return t, nil
}

func (s *Store) ListCertRequests(ctx context.Context) ([]domain.CertRequest, error) {
	q := s.rebind(`
		SELECT id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
		       status, domains_json, metadata_json, created_at, updated_at
		FROM cert_requests ORDER BY created_at DESC`)
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []domain.CertRequest
	for rows.Next() {
		r, err := s.scanCertRequest(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type scanner func(dest ...any) error

func (s *Store) scanCertRequest(scan scanner) (domain.CertRequest, error) {
	var r domain.CertRequest
	var idStr, domainsJSON string
	var metaJSON, acmeProv, customURL, chal sql.NullString
	var createdStr, updatedStr string
	if err := scan(&idStr, &r.Name, &r.ProviderKind, &acmeProv, &customURL, &chal,
		&r.Status, &domainsJSON, &metaJSON, &createdStr, &updatedStr); err != nil {
		return r, err
	}
	id, err := uuid.Parse(idStr)
	if err != nil {
		return r, err
	}
	r.ID = id
	if acmeProv.Valid {
		r.ACMEProvider = domain.ACMEProviderName(acmeProv.String)
	}
	if customURL.Valid {
		r.CustomACMEURL = customURL.String
	}
	if chal.Valid {
		r.ChallengeType = domain.ChallengeType(chal.String)
	}
	if err := json.Unmarshal([]byte(domainsJSON), &r.Domains); err != nil {
		return r, err
	}
	if metaJSON.Valid && metaJSON.String != "" {
		r.Metadata = map[string]string{}
		if err := json.Unmarshal([]byte(metaJSON.String), &r.Metadata); err != nil {
			return r, err
		}
	}
	r.CreatedAt, err = parseTime(createdStr)
	if err != nil {
		return r, err
	}
	r.UpdatedAt, err = parseTime(updatedStr)
	return r, err
}

func (s *Store) GetCertRequest(ctx context.Context, id uuid.UUID) (*domain.CertRequest, error) {
	q := s.rebind(`
		SELECT id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
		       status, domains_json, metadata_json, created_at, updated_at
		FROM cert_requests WHERE id = ?`)
	row := s.db.QueryRowContext(ctx, q, id.String())
	r, err := s.scanCertRequest(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &r, nil
}

func (s *Store) CreateCertRequest(ctx context.Context, req *domain.CertRequest) error {
	if req.ID == uuid.Nil {
		req.ID = uuid.New()
	}
	now := time.Now().UTC()
	if req.CreatedAt.IsZero() {
		req.CreatedAt = now
	}
	req.UpdatedAt = now

	domainsJSON, err := json.Marshal(req.Domains)
	if err != nil {
		return err
	}
	var metaJSON []byte
	if len(req.Metadata) > 0 {
		metaJSON, err = json.Marshal(req.Metadata)
		if err != nil {
			return err
		}
	}

	var acme, custom, chal any
	if req.ACMEProvider != "" {
		acme = string(req.ACMEProvider)
	}
	if req.CustomACMEURL != "" {
		custom = req.CustomACMEURL
	}
	if req.ChallengeType != "" {
		chal = string(req.ChallengeType)
	}

	q := s.rebind(`
		INSERT INTO cert_requests (id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
			status, domains_json, metadata_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
	_, err = s.db.ExecContext(ctx, q,
		req.ID.String(), req.Name, string(req.ProviderKind), acme, custom, chal,
		string(req.Status), string(domainsJSON), nullableString(metaJSON),
		req.CreatedAt.Format(time.RFC3339Nano), req.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) UpdateCertRequest(ctx context.Context, req *domain.CertRequest) error {
	req.UpdatedAt = time.Now().UTC()
	domainsJSON, err := json.Marshal(req.Domains)
	if err != nil {
		return err
	}
	var metaJSON []byte
	if len(req.Metadata) > 0 {
		metaJSON, err = json.Marshal(req.Metadata)
		if err != nil {
			return err
		}
	}
	var acme, custom, chal any
	if req.ACMEProvider != "" {
		acme = string(req.ACMEProvider)
	}
	if req.CustomACMEURL != "" {
		custom = req.CustomACMEURL
	}
	if req.ChallengeType != "" {
		chal = string(req.ChallengeType)
	}
	q := s.rebind(`
		UPDATE cert_requests SET
			name=?, provider_kind=?, acme_provider=?, custom_acme_url=?, challenge_type=?,
			status=?, domains_json=?, metadata_json=?, updated_at=?
		WHERE id=?`)
	res, err := s.db.ExecContext(ctx, q,
		req.Name, string(req.ProviderKind), acme, custom, chal,
		string(req.Status), string(domainsJSON), nullableString(metaJSON),
		req.UpdatedAt.Format(time.RFC3339Nano), req.ID.String())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("cert request not found")
	}
	return nil
}

func (s *Store) Append(ctx context.Context, ev *domain.AuditEvent) error {
	if ev.ID == uuid.Nil {
		ev.ID = uuid.New()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	var details []byte
	var err error
	if len(ev.Details) > 0 {
		details, err = json.Marshal(ev.Details)
		if err != nil {
			return err
		}
	}
	q := s.rebind(`
		INSERT INTO audit_events (id, actor, action, resource_type, resource_id, details_json, created_at)
		VALUES (?,?,?,?,?,?,?)`)
	_, err = s.db.ExecContext(ctx, q,
		ev.ID.String(), ev.Actor, string(ev.Action), ev.ResourceType, ev.ResourceID,
		nullableString(details), ev.CreatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) ListRecent(ctx context.Context, limit int) ([]domain.AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := s.rebind(`
		SELECT id, actor, action, resource_type, resource_id, details_json, created_at
		FROM audit_events ORDER BY created_at DESC LIMIT ?`)
	rows, err := s.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []domain.AuditEvent
	for rows.Next() {
		var ev domain.AuditEvent
		var idStr, act, createdStr string
		var details sql.NullString
		if err := rows.Scan(&idStr, &ev.Actor, &act, &ev.ResourceType, &ev.ResourceID, &details, &createdStr); err != nil {
			return nil, err
		}
		parsed, err := uuid.Parse(idStr)
		if err != nil {
			return nil, err
		}
		ev.ID = parsed
		ev.Action = domain.AuditAction(act)
		if details.Valid && details.String != "" {
			ev.Details = map[string]string{}
			if err := json.Unmarshal([]byte(details.String), &ev.Details); err != nil {
				return nil, err
			}
		}
		ev.CreatedAt, err = parseTime(createdStr)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// SaveCSR persists CSR and generated private key for manual renewal flows.
func (s *Store) SaveCSR(ctx context.Context, requestID uuid.UUID, csrPEM, keyPEM []byte) error {
	q := s.rebind(`
		INSERT INTO manual_csrs (request_id, csr_pem, private_key_pem, updated_at)
		VALUES (?,?,?,?)
		ON CONFLICT(request_id) DO UPDATE SET
			csr_pem=excluded.csr_pem,
			private_key_pem=excluded.private_key_pem,
			updated_at=excluded.updated_at`)
	_, err := s.db.ExecContext(ctx, q,
		requestID.String(), string(csrPEM), string(keyPEM), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) GetCSR(ctx context.Context, requestID uuid.UUID) ([]byte, error) {
	q := s.rebind(`SELECT csr_pem FROM manual_csrs WHERE request_id = ?`)
	row := s.db.QueryRowContext(ctx, q, requestID.String())
	var pemStr string
	if err := row.Scan(&pemStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return []byte(pemStr), nil
}

// GetCSRKey returns CSR PEM and private key PEM if stored.
func (s *Store) GetCSRKey(ctx context.Context, requestID uuid.UUID) (csrPEM, keyPEM []byte, err error) {
	q := s.rebind(`SELECT csr_pem, private_key_pem FROM manual_csrs WHERE request_id = ?`)
	row := s.db.QueryRowContext(ctx, q, requestID.String())
	var c, k string
	if err := row.Scan(&c, &k); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return []byte(c), []byte(k), nil
}

func (s *Store) SaveManualCert(ctx context.Context, requestID uuid.UUID, art domain.ManualCertArtifacts) error {
	q := s.rebind(`
		INSERT INTO manual_certs (request_id, cert_pem, chain_pem, key_pem, updated_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(request_id) DO UPDATE SET
			cert_pem=excluded.cert_pem,
			chain_pem=excluded.chain_pem,
			key_pem=excluded.key_pem,
			updated_at=excluded.updated_at`)
	_, err := s.db.ExecContext(ctx, q,
		requestID.String(), string(art.CertificatePEM), string(art.ChainPEM), string(art.PrivateKeyPEM),
		time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) GetManualCert(ctx context.Context, requestID uuid.UUID) (*domain.ManualCertArtifacts, error) {
	q := s.rebind(`
		SELECT cert_pem, chain_pem, key_pem FROM manual_certs WHERE request_id = ?`)
	row := s.db.QueryRowContext(ctx, q, requestID.String())
	var c, ch, k string
	if err := row.Scan(&c, &ch, &k); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &domain.ManualCertArtifacts{
		CertificatePEM: []byte(c),
		ChainPEM:       []byte(ch),
		PrivateKeyPEM:  []byte(k),
	}, nil
}

func nullableString(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}
