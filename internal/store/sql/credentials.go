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
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func (t *tenantStore) CreateCredential(ctx context.Context, c *domain.Credential) (string, error) {
	if err := c.Validate(time.Now()); err != nil {
		return "", err
	}
	full, keyID, secret, err := apikey.Generate()
	if err != nil {
		return "", err
	}
	if err := t.insertCredential(ctx, c, keyID, secret); err != nil {
		return "", err
	}
	return full, nil
}

func (t *tenantStore) insertCredential(ctx context.Context, c *domain.Credential, keyID, secret string) error {
	hash, err := apikey.HashSecret(secret)
	if err != nil {
		return err
	}
	c.KeyID, c.CreatedAt, c.ExpiresAt = keyID, time.Now().UTC(), c.ExpiresAt.UTC()
	return writeError(t.q.InsertCredential(ctx, sqlcgen.InsertCredentialParams{
		TenantID: t.tenant, ID: newID(&c.ID), Name: c.Name, KeyID: keyID, SecretHash: hash, Role: string(c.Role),
		ConsumerID: nullID(c.ConsumerID), ExpiresAt: formatTime(c.ExpiresAt), CreatedAt: formatTime(c.CreatedAt),
	}))
}

func credentialFromRow(r sqlcgen.Credential) (domain.Credential, error) {
	var p reader
	return domain.Credential{
		ID: p.id(r.ID), Name: r.Name, KeyID: r.KeyID, Role: domain.Role(r.Role), ConsumerID: p.nullID(r.ConsumerID),
		ExpiresAt: p.time(r.ExpiresAt), RevokedAt: p.nullTime(r.RevokedAt), CreatedAt: p.time(r.CreatedAt),
	}, p.err
}

func (t *tenantStore) ListCredentials(ctx context.Context) ([]domain.Credential, error) {
	rows, err := t.q.ListCredentials(ctx, t.tenant)
	return convert(rows, err, credentialFromRow)
}

func (t *tenantStore) RevokeCredential(ctx context.Context, id uuid.UUID) error {
	now := time.Now()
	return updated(t.q.RevokeCredential(ctx, sqlcgen.RevokeCredentialParams{RevokedAt: nullTime(&now), TenantID: t.tenant, ID: id.String()}))
}

func (t *tenantStore) DeleteCredential(ctx context.Context, id uuid.UUID) error {
	return deleted(t.q.DeleteCredential(ctx, sqlcgen.DeleteCredentialParams{TenantID: t.tenant, ID: id.String()}))
}

func (s *Store) ValidateCredential(ctx context.Context, raw string) (*domain.Principal, error) {
	keyID, secret, ok := apikey.Parse(raw)
	if !ok {
		return nil, port.ErrInvalidCredential
	}
	row, err := s.q.GetCredentialByKeyID(ctx, keyID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, port.ErrInvalidCredential
	}
	if err != nil {
		return nil, err
	}
	c, err := credentialFromRow(row)
	if err != nil {
		return nil, err
	}
	if c.RevokedAt != nil || !time.Now().Before(c.ExpiresAt) || !apikey.SecretMatches(row.SecretHash, secret) {
		return nil, port.ErrInvalidCredential
	}
	return &domain.Principal{
		TenantID: domain.TenantID(row.TenantID), Role: c.Role, ConsumerID: c.ConsumerID, Actor: "apikey:" + c.Name,
	}, nil
}

// BootstrapAPIKeys inserts administrator keys for the default tenant from a JSON array. It skips
// keys already present.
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
	t := &tenantStore{Store: s, id: domain.DefaultTenant, tenant: string(domain.DefaultTenant)}
	for i, r := range rows {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON: entry %d: name required", i)
		}
		exp, err := time.Parse(time.RFC3339, r.ExpiresAt)
		if err != nil {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON entry %d expires_at: %w", i, err)
		}
		keyID, secret, ok := apikey.Parse(r.Key)
		if !ok {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON entry %d: invalid key format", i)
		}
		if _, err := s.q.GetCredentialByKeyID(ctx, keyID); err == nil {
			continue
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		c := &domain.Credential{Name: name, Role: domain.RoleAdmin, ExpiresAt: exp}
		if err := t.insertCredential(ctx, c, keyID, secret); err != nil {
			return fmt.Errorf("bootstrap api key %q: %w", name, err)
		}
	}
	return nil
}
