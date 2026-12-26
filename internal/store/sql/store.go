package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/keystore"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/pgc"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/sqlitec"
)

// ACME account ciphertext is stored in a TEXT column; PostgreSQL requires valid UTF-8 there,
// so we persist base64. decodeACMEAccountKeyPEMEnc accepts legacy rows written as raw string(bytes).
func encodeACMEAccountKeyPEMEnc(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

func decodeACMEAccountKeyPEMEnc(s string) []byte {
	if s == "" {
		return nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b
	}
	return []byte(s)
}

// Store implements repositories using sqlx + sqlc-generated queries.
type Store struct {
	db      *sqlx.DB
	dialect string
	qs      *sqlitec.Queries
	qp      *pgc.Queries
	sealer  *keystore.Sealer // nil stores keys unencrypted; see EnableEncryption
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
	re := int64(1)
	if !req.RenewalEnabled {
		re = 0
	}
	p := sqlitec.CreateCertRequestParams{
		ID:                 req.ID.String(),
		Name:               req.Name,
		ProviderKind:       string(req.ProviderKind),
		AcmeProvider:       nullString(string(req.ACMEProvider)),
		CustomAcmeUrl:      nullString(req.CustomACMEURL),
		ChallengeType:      nullString(string(req.ChallengeType)),
		Status:             string(req.Status),
		DomainsJson:        string(domainsJSON),
		MetadataJson:       metaNull(meta),
		CreatedAt:          req.CreatedAt.Format(time.RFC3339Nano),
		UpdatedAt:          req.UpdatedAt.Format(time.RFC3339Nano),
		RenewalEnabled:     re,
		SunsetAt:           timePtrToNullString(req.SunsetAt),
		RenewalLeadSeconds: intPtrToNullInt64(req.RenewalLeadSeconds),
	}
	switch s.dialect {
	case dialectSQLite:
		return s.qs.CreateCertRequest(ctx, p)
	default:
		return s.qp.CreateCertRequest(ctx, pgc.CreateCertRequestParams{
			ID:                 p.ID,
			Name:               p.Name,
			ProviderKind:       p.ProviderKind,
			AcmeProvider:       p.AcmeProvider,
			CustomAcmeUrl:      p.CustomAcmeUrl,
			ChallengeType:      p.ChallengeType,
			Status:             p.Status,
			DomainsJson:        p.DomainsJson,
			MetadataJson:       p.MetadataJson,
			CreatedAt:          p.CreatedAt,
			UpdatedAt:          p.UpdatedAt,
			RenewalEnabled:     p.RenewalEnabled,
			SunsetAt:           p.SunsetAt,
			RenewalLeadSeconds: p.RenewalLeadSeconds,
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
	re := int64(1)
	if !req.RenewalEnabled {
		re = 0
	}
	up := sqlitec.UpdateCertRequestParams{
		Name:               req.Name,
		ProviderKind:       string(req.ProviderKind),
		AcmeProvider:       nullString(string(req.ACMEProvider)),
		CustomAcmeUrl:      nullString(req.CustomACMEURL),
		ChallengeType:      nullString(string(req.ChallengeType)),
		Status:             string(req.Status),
		DomainsJson:        string(domainsJSON),
		MetadataJson:       metaNull(meta),
		UpdatedAt:          req.UpdatedAt.Format(time.RFC3339Nano),
		RenewalEnabled:     re,
		SunsetAt:           timePtrToNullString(req.SunsetAt),
		RenewalLeadSeconds: intPtrToNullInt64(req.RenewalLeadSeconds),
		ID:                 req.ID.String(),
	}
	var n int64
	switch s.dialect {
	case dialectSQLite:
		n, err = s.qs.UpdateCertRequest(ctx, up)
	default:
		n, err = s.qp.UpdateCertRequest(ctx, pgc.UpdateCertRequestParams{
			Name: up.Name, ProviderKind: up.ProviderKind, AcmeProvider: up.AcmeProvider,
			CustomAcmeUrl: up.CustomAcmeUrl, ChallengeType: up.ChallengeType, Status: up.Status,
			DomainsJson: up.DomainsJson, MetadataJson: up.MetadataJson, UpdatedAt: up.UpdatedAt,
			RenewalEnabled: up.RenewalEnabled, SunsetAt: up.SunsetAt, RenewalLeadSeconds: up.RenewalLeadSeconds,
			ID: up.ID,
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
	key, err := s.sealKey(keyPEM, labelManualCSRKey, requestID.String())
	if err != nil {
		return err
	}
	p := sqlitec.UpsertManualCSRParams{
		RequestID:     requestID.String(),
		CsrPem:        string(csrPEM),
		PrivateKeyPem: key,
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
		keyPEM, err := s.openKey(row.PrivateKeyPem, labelManualCSRKey, requestID.String())
		return []byte(row.CsrPem), keyPEM, err
	default:
		row, err := s.qp.GetCSRKeyPEM(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
		keyPEM, err := s.openKey(row.PrivateKeyPem, labelManualCSRKey, requestID.String())
		return []byte(row.CsrPem), keyPEM, err
	}
}

func (s *Store) SaveManualCert(ctx context.Context, requestID uuid.UUID, art domain.ManualCertArtifacts) error {
	key, err := s.sealKey(art.PrivateKeyPEM, labelManualCertKey, requestID.String())
	if err != nil {
		return err
	}
	p := sqlitec.UpsertManualCertParams{
		RequestID: requestID.String(),
		CertPem:   string(art.CertificatePEM),
		ChainPem:  string(art.ChainPEM),
		KeyPem:    key,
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
		return s.manualCertFromRow(requestID, row.CertPem, row.ChainPem, row.KeyPem)
	default:
		row, err := s.qp.GetManualCert(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		return s.manualCertFromRow(requestID, row.CertPem, row.ChainPem, row.KeyPem)
	}
}

func (s *Store) manualCertFromRow(requestID uuid.UUID, cert, chain, key string) (*domain.ManualCertArtifacts, error) {
	keyPEM, err := s.openKey(key, labelManualCertKey, requestID.String())
	if err != nil {
		return nil, err
	}
	return &domain.ManualCertArtifacts{
		CertificatePEM: []byte(cert),
		ChainPEM:       []byte(chain),
		PrivateKeyPEM:  keyPEM,
	}, nil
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

func timePtrToNullString(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: t.UTC().Format(time.RFC3339Nano), Valid: true}
}

func intPtrToNullInt64(p *int) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}

// InsertCertificateIssuance stores a successful issuance row.
func (s *Store) InsertCertificateIssuance(ctx context.Context, iss *domain.CertificateIssuance) error {
	if iss.ID == uuid.Nil {
		iss.ID = uuid.New()
	}
	if iss.CreatedAt.IsZero() {
		iss.CreatedAt = time.Now().UTC()
	}
	key, err := s.sealKey(iss.PrivateKeyPEM, labelIssuanceKey, iss.ID.String())
	if err != nil {
		return err
	}
	p := sqlitec.InsertCertIssuanceParams{
		ID:            iss.ID.String(),
		RequestID:     iss.RequestID.String(),
		NotBefore:     iss.NotBefore.UTC().Format(time.RFC3339Nano),
		NotAfter:      iss.NotAfter.UTC().Format(time.RFC3339Nano),
		LeafPem:       string(iss.LeafPEM),
		ChainPem:      string(iss.ChainPEM),
		PrivateKeyPem: key,
		ProviderKind:  string(iss.ProviderKind),
		AcmeProvider:  nullString(string(iss.ACMEProvider)),
		CustomAcmeUrl: nullString(iss.CustomACMEURL),
		ChallengeType: nullString(string(iss.ChallengeType)),
		CreatedAt:     iss.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	switch s.dialect {
	case dialectSQLite:
		return s.qs.InsertCertIssuance(ctx, p)
	default:
		return s.qp.InsertCertIssuance(ctx, pgc.InsertCertIssuanceParams{
			ID: p.ID, RequestID: p.RequestID, NotBefore: p.NotBefore, NotAfter: p.NotAfter,
			LeafPem: p.LeafPem, ChainPem: p.ChainPem, PrivateKeyPem: p.PrivateKeyPem,
			ProviderKind: p.ProviderKind, AcmeProvider: p.AcmeProvider, CustomAcmeUrl: p.CustomAcmeUrl,
			ChallengeType: p.ChallengeType, CreatedAt: p.CreatedAt,
		})
	}
}

// GetLatestIssuance returns the newest issuance for a request, or nil if none.
func (s *Store) GetLatestIssuance(ctx context.Context, requestID uuid.UUID) (*domain.CertificateIssuance, error) {
	switch s.dialect {
	case dialectSQLite:
		row, err := s.qs.GetLatestIssuanceForRequest(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		out, err := issuanceFromSQLite(row)
		if err != nil {
			return nil, err
		}
		out.PrivateKeyPEM, err = s.openKey(row.PrivateKeyPem, labelIssuanceKey, row.ID)
		if err != nil {
			return nil, err
		}
		return &out, nil
	default:
		row, err := s.qp.GetLatestIssuanceForRequest(ctx, requestID.String())
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		out, err := issuanceFromPG(row)
		if err != nil {
			return nil, err
		}
		out.PrivateKeyPEM, err = s.openKey(row.PrivateKeyPem, labelIssuanceKey, row.ID)
		if err != nil {
			return nil, err
		}
		return &out, nil
	}
}

// ListACMERenewalScanRows returns ACME requests with latest issuance expiry for renewal scheduling.
func (s *Store) ListACMERenewalScanRows(ctx context.Context) ([]domain.ACMERenewalScanRow, error) {
	var rows []sqlitec.ListACMERenewalScanRowsRow
	var err error
	switch s.dialect {
	case dialectSQLite:
		rows, err = s.qs.ListACMERenewalScanRows(ctx)
	default:
		pgRows, e := s.qp.ListACMERenewalScanRows(ctx)
		err = e
		if err == nil {
			rows = make([]sqlitec.ListACMERenewalScanRowsRow, len(pgRows))
			for i, r := range pgRows {
				rows[i] = sqlitec.ListACMERenewalScanRowsRow{
					ID: r.ID, SunsetAt: r.SunsetAt, RenewalLeadSeconds: r.RenewalLeadSeconds,
					RenewalStartedAt: r.RenewalStartedAt, RenewalNextAttemptAt: r.RenewalNextAttemptAt,
					NotBefore: r.NotBefore, NotAfter: r.NotAfter,
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	out := make([]domain.ACMERenewalScanRow, 0, len(rows))
	for _, r := range rows {
		id, err := uuid.Parse(r.ID)
		if err != nil {
			return nil, err
		}
		na, err := parseTime(r.NotAfter)
		if err != nil {
			return nil, err
		}
		nb, err := parseTime(r.NotBefore)
		if err != nil {
			return nil, err
		}
		row := domain.ACMERenewalScanRow{RequestID: id, NotBefore: nb, NotAfter: na}
		if r.SunsetAt.Valid && r.SunsetAt.String != "" {
			t, err := parseTime(r.SunsetAt.String)
			if err != nil {
				return nil, err
			}
			row.SunsetAt = &t
		}
		if r.RenewalLeadSeconds.Valid {
			v := int(r.RenewalLeadSeconds.Int64)
			row.RenewalLeadSeconds = &v
		}
		if r.RenewalStartedAt.Valid && r.RenewalStartedAt.String != "" {
			t, err := parseTime(r.RenewalStartedAt.String)
			if err != nil {
				return nil, err
			}
			row.RenewalStartedAt = &t
		}
		if r.RenewalNextAttemptAt.Valid && r.RenewalNextAttemptAt.String != "" {
			t, err := parseTime(r.RenewalNextAttemptAt.String)
			if err != nil {
				return nil, err
			}
			row.NextAttemptAt = &t
		}
		out = append(out, row)
	}
	return out, nil
}

// SetStatus changes only the status, so it cannot undo an edit made while work was running.
func (s *Store) SetStatus(ctx context.Context, requestID uuid.UUID, status domain.CertRequestStatus) error {
	p := sqlitec.SetCertRequestStatusParams{
		Status:    string(status),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ID:        requestID.String(),
	}
	var n int64
	var err error
	switch s.dialect {
	case dialectSQLite:
		n, err = s.qs.SetCertRequestStatus(ctx, p)
	default:
		n, err = s.qp.SetCertRequestStatus(ctx, pgc.SetCertRequestStatusParams(p))
	}
	if err == nil && n == 0 {
		err = fmt.Errorf("cert request not found")
	}
	return err
}

// ClaimRenewal takes the per-request issuance lock. It returns false when another worker
// holds a lock taken at or after staleBefore.
func (s *Store) ClaimRenewal(ctx context.Context, requestID uuid.UUID, startedAt, staleBefore time.Time) (bool, error) {
	p := sqlitec.ClaimCertRequestRenewalParams{
		StartedAt:   timePtrToNullString(&startedAt),
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		ID:          requestID.String(),
		StaleBefore: timePtrToNullString(&staleBefore),
	}
	var n int64
	var err error
	switch s.dialect {
	case dialectSQLite:
		n, err = s.qs.ClaimCertRequestRenewal(ctx, p)
	default:
		n, err = s.qp.ClaimCertRequestRenewal(ctx, pgc.ClaimCertRequestRenewalParams(p))
	}
	return n == 1, err
}

// FinishRenewal releases the lock taken at startedAt and records retry state. It does nothing
// if the lock has since been taken over by another worker.
func (s *Store) FinishRenewal(ctx context.Context, requestID uuid.UUID, startedAt time.Time, failures int, nextAttempt *time.Time) error {
	p := sqlitec.FinishCertRequestRenewalParams{
		Failures:      int64(failures),
		NextAttemptAt: timePtrToNullString(nextAttempt),
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		ID:            requestID.String(),
		StartedAt:     timePtrToNullString(&startedAt),
	}
	var err error
	switch s.dialect {
	case dialectSQLite:
		_, err = s.qs.FinishCertRequestRenewal(ctx, p)
	default:
		_, err = s.qp.FinishCertRequestRenewal(ctx, pgc.FinishCertRequestRenewalParams(p))
	}
	return err
}

// GetACMEAccountKeyEnc returns stored encrypted account key PEM for a directory + EAB kid (empty kid if none).
func (s *Store) GetACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string) (id uuid.UUID, enc []byte, err error) {
	arg := sqlitec.GetACMEAccountByDirectoryParams{DirectoryUrl: directoryURL, EabKid: eabKID}
	switch s.dialect {
	case dialectSQLite:
		row, err := s.qs.GetACMEAccountByDirectory(ctx, arg)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return uuid.Nil, nil, nil
			}
			return uuid.Nil, nil, err
		}
		uid, err := uuid.Parse(row.ID)
		if err != nil {
			return uuid.Nil, nil, err
		}
		stored, err := s.openKey(row.AccountKeyPemEnc, labelACMEAccountKey, row.ID)
		if err != nil {
			return uuid.Nil, nil, err
		}
		return uid, decodeACMEAccountKeyPEMEnc(string(stored)), nil
	default:
		row, err := s.qp.GetACMEAccountByDirectory(ctx, pgc.GetACMEAccountByDirectoryParams{
			DirectoryUrl: arg.DirectoryUrl,
			EabKid:       arg.EabKid,
		})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return uuid.Nil, nil, nil
			}
			return uuid.Nil, nil, err
		}
		uid, err := uuid.Parse(row.ID)
		if err != nil {
			return uuid.Nil, nil, err
		}
		stored, err := s.openKey(row.AccountKeyPemEnc, labelACMEAccountKey, row.ID)
		if err != nil {
			return uuid.Nil, nil, err
		}
		return uid, decodeACMEAccountKeyPEMEnc(string(stored)), nil
	}
}

// SaveACMEAccountKeyEnc inserts or updates encrypted ACME account private key material.
func (s *Store) SaveACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string, enc []byte) error {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	id, _, err := s.GetACMEAccountKeyEnc(ctx, directoryURL, eabKID)
	if err != nil {
		return err
	}
	isNew := id == uuid.Nil
	if isNew {
		id = uuid.New()
	}
	sealed, err := s.sealKey([]byte(encodeACMEAccountKeyPEMEnc(enc)), labelACMEAccountKey, id.String())
	if err != nil {
		return err
	}
	if isNew {
		ins := sqlitec.InsertACMEAccountParams{
			ID:               id.String(),
			DirectoryUrl:     directoryURL,
			EabKid:           eabKID,
			AccountKeyPemEnc: sealed,
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
		}
		switch s.dialect {
		case dialectSQLite:
			return s.qs.InsertACMEAccount(ctx, ins)
		default:
			return s.qp.InsertACMEAccount(ctx, pgc.InsertACMEAccountParams{
				ID: ins.ID, DirectoryUrl: ins.DirectoryUrl, EabKid: ins.EabKid,
				AccountKeyPemEnc: ins.AccountKeyPemEnc, CreatedAt: ins.CreatedAt, UpdatedAt: ins.UpdatedAt,
			})
		}
	}
	up := sqlitec.UpdateACMEAccountKeyParams{
		AccountKeyPemEnc: sealed,
		UpdatedAt:        nowStr,
		DirectoryUrl:     directoryURL,
		EabKid:           eabKID,
	}
	switch s.dialect {
	case dialectSQLite:
		_, err = s.qs.UpdateACMEAccountKey(ctx, up)
	default:
		_, err = s.qp.UpdateACMEAccountKey(ctx, pgc.UpdateACMEAccountKeyParams{
			AccountKeyPemEnc: up.AccountKeyPemEnc,
			UpdatedAt:        up.UpdatedAt,
			DirectoryUrl:     up.DirectoryUrl,
			EabKid:           up.EabKid,
		})
	}
	return err
}
