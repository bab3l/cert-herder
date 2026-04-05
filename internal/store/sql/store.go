package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/pgc"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/sqlitec"
)

// Store implements repositories using sqlx + sqlc-generated queries.
type Store struct {
	db      *sqlx.DB
	dialect string
	qs      *sqlitec.Queries
	qp      *pgc.Queries
}

// New wraps a sqlx DB with the appropriate sqlc querier for the driver name.
func New(db *sqlx.DB, dialect string) *Store {
	s := &Store{db: db, dialect: dialect}
	switch dialect {
	case dialectSQLite:
		s.qs = sqlitec.New(db)
	case dialectPostgres:
		s.qp = pgc.New(db)
	}
	return s
}

func (s *Store) ListCertRequests(ctx context.Context) ([]domain.CertRequest, error) {
	switch s.dialect {
	case dialectSQLite:
		rows, err := s.qs.ListCertRequests(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]domain.CertRequest, 0, len(rows))
		for _, r := range rows {
			d, err := certFromSQLite(r)
			if err != nil {
				return nil, err
			}
			out = append(out, d)
		}
		return out, nil
	default:
		rows, err := s.qp.ListCertRequests(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]domain.CertRequest, 0, len(rows))
		for _, r := range rows {
			d, err := certFromPG(r)
			if err != nil {
				return nil, err
			}
			out = append(out, d)
		}
		return out, nil
	}
}

func (s *Store) GetCertRequest(ctx context.Context, id uuid.UUID) (*domain.CertRequest, error) {
	switch s.dialect {
	case dialectSQLite:
		r, err := s.qs.GetCertRequest(ctx, id.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		d, err := certFromSQLite(r)
		if err != nil {
			return nil, err
		}
		return &d, nil
	default:
		r, err := s.qp.GetCertRequest(ctx, id.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		d, err := certFromPG(r)
		if err != nil {
			return nil, err
		}
		return &d, nil
	}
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
	var meta []byte
	if len(req.Metadata) > 0 {
		meta, err = json.Marshal(req.Metadata)
		if err != nil {
			return err
		}
	}
	p := sqlitec.CreateCertRequestParams{
		ID:            req.ID.String(),
		Name:          req.Name,
		ProviderKind:  string(req.ProviderKind),
		AcmeProvider:  nullString(string(req.ACMEProvider)),
		CustomAcmeUrl: nullString(req.CustomACMEURL),
		ChallengeType: nullString(string(req.ChallengeType)),
		Status:        string(req.Status),
		DomainsJson:   string(domainsJSON),
		MetadataJson:  metaNull(meta),
		CreatedAt:     req.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt:     req.UpdatedAt.Format(time.RFC3339Nano),
	}
	switch s.dialect {
	case dialectSQLite:
		return s.qs.CreateCertRequest(ctx, p)
	default:
		return s.qp.CreateCertRequest(ctx, pgc.CreateCertRequestParams{
			ID:            p.ID,
			Name:          p.Name,
			ProviderKind:  p.ProviderKind,
			AcmeProvider:  p.AcmeProvider,
			CustomAcmeUrl: p.CustomAcmeUrl,
			ChallengeType: p.ChallengeType,
			Status:        p.Status,
			DomainsJson:   p.DomainsJson,
			MetadataJson:  p.MetadataJson,
			CreatedAt:     p.CreatedAt,
			UpdatedAt:     p.UpdatedAt,
		})
	}
}

func metaNull(b []byte) sql.NullString {
	if len(b) == 0 {
		return sql.NullString{}
	}
	return sql.NullString{String: string(b), Valid: true}
}

func (s *Store) UpdateCertRequest(ctx context.Context, req *domain.CertRequest) error {
	req.UpdatedAt = time.Now().UTC()
	domainsJSON, err := json.Marshal(req.Domains)
	if err != nil {
		return err
	}
	var meta []byte
	if len(req.Metadata) > 0 {
		meta, err = json.Marshal(req.Metadata)
		if err != nil {
			return err
		}
	}
	up := sqlitec.UpdateCertRequestParams{
		Name:          req.Name,
		ProviderKind:  string(req.ProviderKind),
		AcmeProvider:  nullString(string(req.ACMEProvider)),
		CustomAcmeUrl: nullString(req.CustomACMEURL),
		ChallengeType: nullString(string(req.ChallengeType)),
		Status:        string(req.Status),
		DomainsJson:   string(domainsJSON),
		MetadataJson:  metaNull(meta),
		UpdatedAt:     req.UpdatedAt.Format(time.RFC3339Nano),
		ID:            req.ID.String(),
	}
	var n int64
	switch s.dialect {
	case dialectSQLite:
		n, err = s.qs.UpdateCertRequest(ctx, up)
	default:
		n, err = s.qp.UpdateCertRequest(ctx, pgc.UpdateCertRequestParams{
			Name: up.Name, ProviderKind: up.ProviderKind, AcmeProvider: up.AcmeProvider,
			CustomAcmeUrl: up.CustomAcmeUrl, ChallengeType: up.ChallengeType, Status: up.Status,
			DomainsJson: up.DomainsJson, MetadataJson: up.MetadataJson, UpdatedAt: up.UpdatedAt, ID: up.ID,
		})
	}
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
	p := sqlitec.InsertAuditEventParams{
		ID:           ev.ID.String(),
		Actor:        ev.Actor,
		Action:       string(ev.Action),
		ResourceType: ev.ResourceType,
		ResourceID:   ev.ResourceID,
		DetailsJson:  metaNull(details),
		CreatedAt:    ev.CreatedAt.Format(time.RFC3339Nano),
	}
	switch s.dialect {
	case dialectSQLite:
		return s.qs.InsertAuditEvent(ctx, p)
	default:
		return s.qp.InsertAuditEvent(ctx, pgc.InsertAuditEventParams{
			ID: p.ID, Actor: p.Actor, Action: p.Action, ResourceType: p.ResourceType,
			ResourceID: p.ResourceID, DetailsJson: p.DetailsJson, CreatedAt: p.CreatedAt,
		})
	}
}

func (s *Store) ListRecent(ctx context.Context, limit int) ([]domain.AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	switch s.dialect {
	case dialectSQLite:
		rows, err := s.qs.ListRecentAuditEvents(ctx, int64(limit))
		if err != nil {
			return nil, err
		}
		out := make([]domain.AuditEvent, 0, len(rows))
		for _, e := range rows {
			ev, err := auditFromSQLite(e)
			if err != nil {
				return nil, err
			}
			out = append(out, ev)
		}
		return out, nil
	default:
		// limit is clamped to ≤500 above; safe for PostgreSQL int32 parameter.
		rows, err := s.qp.ListRecentAuditEvents(ctx, int32(limit)) // #nosec G115
		if err != nil {
			return nil, err
		}
		out := make([]domain.AuditEvent, 0, len(rows))
		for _, e := range rows {
			ev, err := auditFromPG(e)
			if err != nil {
				return nil, err
			}
			out = append(out, ev)
		}
		return out, nil
	}
}

func (s *Store) SaveCSR(ctx context.Context, requestID uuid.UUID, csrPEM, keyPEM []byte) error {
	p := sqlitec.UpsertManualCSRParams{
		RequestID:     requestID.String(),
		CsrPem:        string(csrPEM),
		PrivateKeyPem: string(keyPEM),
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	switch s.dialect {
	case dialectSQLite:
		return s.qs.UpsertManualCSR(ctx, p)
	default:
		return s.qp.UpsertManualCSR(ctx, pgc.UpsertManualCSRParams{
			RequestID: p.RequestID, CsrPem: p.CsrPem, PrivateKeyPem: p.PrivateKeyPem, UpdatedAt: p.UpdatedAt,
		})
	}
}

func (s *Store) GetCSR(ctx context.Context, requestID uuid.UUID) ([]byte, error) {
	switch s.dialect {
	case dialectSQLite:
		pemStr, err := s.qs.GetCSRPEM(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		return []byte(pemStr), nil
	default:
		pemStr, err := s.qp.GetCSRPEM(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		return []byte(pemStr), nil
	}
}

func (s *Store) GetCSRKey(ctx context.Context, requestID uuid.UUID) (csrPEM, keyPEM []byte, err error) {
	switch s.dialect {
	case dialectSQLite:
		row, err := s.qs.GetCSRKeyPEM(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
		return []byte(row.CsrPem), []byte(row.PrivateKeyPem), nil
	default:
		row, err := s.qp.GetCSRKeyPEM(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
		return []byte(row.CsrPem), []byte(row.PrivateKeyPem), nil
	}
}

func (s *Store) SaveManualCert(ctx context.Context, requestID uuid.UUID, art domain.ManualCertArtifacts) error {
	p := sqlitec.UpsertManualCertParams{
		RequestID: requestID.String(),
		CertPem:   string(art.CertificatePEM),
		ChainPem:  string(art.ChainPEM),
		KeyPem:    string(art.PrivateKeyPEM),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	switch s.dialect {
	case dialectSQLite:
		return s.qs.UpsertManualCert(ctx, p)
	default:
		return s.qp.UpsertManualCert(ctx, pgc.UpsertManualCertParams{
			RequestID: p.RequestID, CertPem: p.CertPem, ChainPem: p.ChainPem, KeyPem: p.KeyPem, UpdatedAt: p.UpdatedAt,
		})
	}
}

func (s *Store) GetManualCert(ctx context.Context, requestID uuid.UUID) (*domain.ManualCertArtifacts, error) {
	switch s.dialect {
	case dialectSQLite:
		row, err := s.qs.GetManualCert(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		return &domain.ManualCertArtifacts{
			CertificatePEM: []byte(row.CertPem),
			ChainPEM:       []byte(row.ChainPem),
			PrivateKeyPEM:  []byte(row.KeyPem),
		}, nil
	default:
		row, err := s.qp.GetManualCert(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		return &domain.ManualCertArtifacts{
			CertificatePEM: []byte(row.CertPem),
			ChainPEM:       []byte(row.ChainPem),
			PrivateKeyPEM:  []byte(row.KeyPem),
		}, nil
	}
}

// CertRequestStats returns aggregated cert request counts for monitoring.
func (s *Store) CertRequestStats(ctx context.Context) (domain.CertRequestStatsSnapshot, error) {
	switch s.dialect {
	case dialectSQLite:
		rows, err := s.qs.CertRequestStats(ctx)
		if err != nil {
			return domain.CertRequestStatsSnapshot{}, err
		}
		return statsFromRows(rows)
	default:
		rows, err := s.qp.CertRequestStats(ctx)
		if err != nil {
			return domain.CertRequestStatsSnapshot{}, err
		}
		return statsFromRowsPG(rows)
	}
}

func statsFromRows(rows []sqlitec.CertRequestStatsRow) (domain.CertRequestStatsSnapshot, error) {
	var total int64
	out := make([]domain.CertRequestStatsBreakdown, 0, len(rows))
	for _, r := range rows {
		total += r.Cnt
		out = append(out, domain.CertRequestStatsBreakdown{
			ProviderKind:  r.ProviderKind,
			Status:        r.Status,
			ACMEProvider:  r.AcmeProvider,
			ChallengeType: r.ChallengeType,
			Count:         r.Cnt,
		})
	}
	return domain.CertRequestStatsSnapshot{
		GeneratedAt: time.Now().UTC(),
		Total:       total,
		Breakdowns:  out,
	}, nil
}

func statsFromRowsPG(rows []pgc.CertRequestStatsRow) (domain.CertRequestStatsSnapshot, error) {
	var total int64
	out := make([]domain.CertRequestStatsBreakdown, 0, len(rows))
	for _, r := range rows {
		total += r.Cnt
		out = append(out, domain.CertRequestStatsBreakdown{
			ProviderKind:  r.ProviderKind,
			Status:        r.Status,
			ACMEProvider:  r.AcmeProvider,
			ChallengeType: r.ChallengeType,
			Count:         r.Cnt,
		})
	}
	return domain.CertRequestStatsSnapshot{
		GeneratedAt: time.Now().UTC(),
		Total:       total,
		Breakdowns:  out,
	}, nil
}
