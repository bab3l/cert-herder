package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/apikey"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/pgc"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/sqlitec"
)

// CreateAPIKey inserts a new key and returns the one-time plaintext and stored metadata.
func (s *Store) CreateAPIKey(ctx context.Context, name string, expiresAt time.Time) (plaintext string, meta domain.APIKey, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", meta, fmt.Errorf("name required")
	}
	now := time.Now().UTC()
	if !expiresAt.After(now) {
		return "", meta, fmt.Errorf("expires_at must be in the future")
	}
	full, kid, secret, err := apikey.Generate()
	if err != nil {
		return "", meta, err
	}
	hash, err := apikey.HashSecret(secret)
	if err != nil {
		return "", meta, err
	}
	id := uuid.New()
	p := sqlitec.InsertAPIKeyParams{
		ID:         id.String(),
		Name:       name,
		KeyID:      kid,
		SecretHash: hash,
		ExpiresAt:  expiresAt.UTC().Format(time.RFC3339Nano),
		RevokedAt:  sql.NullString{},
		CreatedAt:  now.Format(time.RFC3339Nano),
	}
	switch s.dialect {
	case dialectSQLite:
		err = s.qs.InsertAPIKey(ctx, p)
	default:
		err = s.qp.InsertAPIKey(ctx, pgc.InsertAPIKeyParams{
			ID: p.ID, Name: p.Name, KeyID: p.KeyID, SecretHash: p.SecretHash,
			ExpiresAt: p.ExpiresAt, RevokedAt: p.RevokedAt, CreatedAt: p.CreatedAt,
		})
	}
	if err != nil {
		return "", meta, err
	}
	meta = domain.APIKey{
		ID:        id,
		Name:      name,
		KeyID:     kid,
		ExpiresAt: expiresAt.UTC(),
		CreatedAt: now,
	}
	return full, meta, nil
}

// ListAPIKeys returns all keys newest first (secrets are never included).
func (s *Store) ListAPIKeys(ctx context.Context) ([]domain.APIKey, error) {
	switch s.dialect {
	case dialectSQLite:
		rows, err := s.qs.ListAPIKeys(ctx)
		if err != nil {
			return nil, err
		}
		return listAPIKeysFromSQLite(rows)
	default:
		rows, err := s.qp.ListAPIKeys(ctx)
		if err != nil {
			return nil, err
		}
		return listAPIKeysFromPG(rows)
	}
}

func listAPIKeysFromSQLite(rows []sqlitec.ListAPIKeysRow) ([]domain.APIKey, error) {
	out := make([]domain.APIKey, 0, len(rows))
	for _, r := range rows {
		k, err := domainAPIKeyFromList(r.ID, r.Name, r.KeyID, r.ExpiresAt, r.RevokedAt, r.CreatedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func listAPIKeysFromPG(rows []pgc.ListAPIKeysRow) ([]domain.APIKey, error) {
	out := make([]domain.APIKey, 0, len(rows))
	for _, r := range rows {
		k, err := domainAPIKeyFromList(r.ID, r.Name, r.KeyID, r.ExpiresAt, r.RevokedAt, r.CreatedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// RevokeAPIKey marks a key revoked (idempotent if already revoked).
func (s *Store) RevokeAPIKey(ctx context.Context, id uuid.UUID) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rev := sql.NullString{String: now, Valid: true}
	p := sqlitec.RevokeAPIKeyParams{RevokedAt: rev, ID: id.String()}
	var n int64
	var err error
	switch s.dialect {
	case dialectSQLite:
		n, err = s.qs.RevokeAPIKey(ctx, p)
	default:
		n, err = s.qp.RevokeAPIKey(ctx, pgc.RevokeAPIKeyParams{RevokedAt: p.RevokedAt, ID: p.ID})
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("api key not found or already revoked")
	}
	return nil
}

// ValidateAPIKey checks the raw key and returns the principal, or nil with err != nil if invalid.
func (s *Store) ValidateAPIKey(ctx context.Context, raw string) (*domain.APIKeyPrincipal, error) {
	kid, secret, ok := apikey.Parse(raw)
	if !ok {
		return nil, ErrInvalidAPIKey
	}
	switch s.dialect {
	case dialectSQLite:
		row, err := s.qs.GetAPIKeyByKeyID(ctx, kid)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrInvalidAPIKey
			}
			return nil, err
		}
		return validateAPIKeyRow(row.ID, row.Name, row.SecretHash, row.ExpiresAt, row.RevokedAt, secret)
	default:
		row, err := s.qp.GetAPIKeyByKeyID(ctx, kid)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrInvalidAPIKey
			}
			return nil, err
		}
		return validateAPIKeyRow(row.ID, row.Name, row.SecretHash, row.ExpiresAt, row.RevokedAt, secret)
	}
}

func validateAPIKeyRow(idStr, name, hash, expStr string, revoked sql.NullString, secret string) (*domain.APIKeyPrincipal, error) {
	if revoked.Valid && revoked.String != "" {
		return nil, ErrInvalidAPIKey
	}
	exp, err := parseTime(expStr)
	if err != nil {
		return nil, err
	}
	if !time.Now().UTC().Before(exp) {
		return nil, ErrInvalidAPIKey
	}
	if !apikey.SecretMatches(hash, secret) {
		return nil, ErrInvalidAPIKey
	}
	uid, err := uuid.Parse(idStr)
	if err != nil {
		return nil, err
	}
	return &domain.APIKeyPrincipal{ID: uid, Name: name}, nil
}

// ErrInvalidAPIKey means the credential was missing, malformed, expired, revoked, or not found.
var ErrInvalidAPIKey = errors.New("invalid API key")

// BootstrapAPIKeys inserts keys from a JSON array (skips key_id already present).
func BootstrapAPIKeys(ctx context.Context, s *Store, jsonBlob string) error {
	jsonBlob = strings.TrimSpace(jsonBlob)
	if jsonBlob == "" {
		return nil
	}
	var rows []struct {
		Name      string `json:"name"`
		Key       string `json:"key"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(jsonBlob), &rows); err != nil {
		return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON: %w", err)
	}
	for i, r := range rows {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON: entry %d: name required", i)
		}
		exp, err := time.Parse(time.RFC3339, r.ExpiresAt)
		if err != nil {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON entry %d expires_at: %w", i, err)
		}
		kid, sec, ok := apikey.Parse(r.Key)
		if !ok {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON entry %d: invalid key format", i)
		}
		var n int64
		switch s.dialect {
		case dialectSQLite:
			n, err = s.qs.CountAPIKeysByKeyID(ctx, kid)
		default:
			n, err = s.qp.CountAPIKeysByKeyID(ctx, kid)
		}
		if err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		h, err := apikey.HashSecret(sec)
		if err != nil {
			return err
		}
		id := uuid.New()
		now := time.Now().UTC()
		p := sqlitec.InsertAPIKeyParams{
			ID:         id.String(),
			Name:       name,
			KeyID:      kid,
			SecretHash: h,
			ExpiresAt:  exp.UTC().Format(time.RFC3339Nano),
			RevokedAt:  sql.NullString{},
			CreatedAt:  now.Format(time.RFC3339Nano),
		}
		switch s.dialect {
		case dialectSQLite:
			err = s.qs.InsertAPIKey(ctx, p)
		default:
			err = s.qp.InsertAPIKey(ctx, pgc.InsertAPIKeyParams{
				ID: p.ID, Name: p.Name, KeyID: p.KeyID, SecretHash: p.SecretHash,
				ExpiresAt: p.ExpiresAt, RevokedAt: p.RevokedAt, CreatedAt: p.CreatedAt,
			})
		}
		if err != nil {
			return fmt.Errorf("bootstrap api key %q: %w", name, err)
		}
	}
	return nil
}
