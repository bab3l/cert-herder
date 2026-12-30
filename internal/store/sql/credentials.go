package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/apikey"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/store/sql/sqlcgen"
)

func (t *tenantStore) CreateCredential(ctx context.Context, c *domain.Credential) (string, error) {
	key, _, _, err := apikey.Generate()
	if err != nil {
		return "", err
	}
	if err := t.CreateCredentialWithKey(ctx, c, key); err != nil {
		return "", err
	}
	return key, nil
}

func (t *tenantStore) CreateCredentialWithKey(ctx context.Context, c *domain.Credential, key string) error {
	if err := c.Validate(time.Now()); err != nil {
		return err
	}
	keyID, secret, ok := apikey.Parse(key)
	if !ok {
		return errors.New("malformed API key")
	}
	return t.insertCredential(ctx, t.q, c, keyID, secret)
}

func (t *tenantStore) insertCredential(ctx context.Context, q *sqlcgen.Queries, c *domain.Credential, keyID, secret string) error {
	hash, err := apikey.HashSecret(secret)
	if err != nil {
		return err
	}
	c.KeyID, c.CreatedAt, c.ExpiresAt = keyID, time.Now().UTC(), c.ExpiresAt.UTC()
	return writeError(q.InsertCredential(ctx, sqlcgen.InsertCredentialParams{
		TenantID: t.tenant, ID: newID(&c.ID), Name: c.Name, KeyID: keyID, SecretHash: hash, Role: string(c.Role),
		ConsumerID: nullID(c.ConsumerID), ExpiresAt: formatTime(c.ExpiresAt), CreatedAt: formatTime(c.CreatedAt),
	}))
}

func credentialFromRow(r sqlcgen.Credential) (domain.Credential, error) {
	var p reader
	c := domain.Credential{
		ID: p.id(r.ID), Name: r.Name, KeyID: r.KeyID, Role: domain.Role(r.Role), ConsumerID: p.nullID(r.ConsumerID),
		ExpiresAt: p.time(r.ExpiresAt), RevokedAt: p.nullTime(r.RevokedAt), CreatedAt: p.time(r.CreatedAt),
	}
	return c, p.named("credential", r.ID)
}

func (t *tenantStore) ListCredentials(ctx context.Context) ([]domain.Credential, error) {
	rows, err := t.q.ListCredentials(ctx, t.tenant)
	return convert(rows, err, keepDamaged(credentialFromRow))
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
	if !ok || !utf8.ValidString(keyID) {
		return nil, port.ErrInvalidCredential
	}
	row, err := s.q.GetCredentialByKeyID(ctx, keyID)
	if errors.Is(err, sql.ErrNoRows) {
		_, _ = apikey.SecretMatches(ctx, keyID, "", secret) // as much work as for a key that exists
		return nil, port.ErrInvalidCredential
	}
	if err != nil {
		return nil, err
	}
	c, err := credentialFromRow(row)
	if err != nil {
		return nil, err
	}
	if c.RevokedAt != nil || !time.Now().Before(c.ExpiresAt) {
		return nil, port.ErrInvalidCredential
	}
	if ok, err := apikey.SecretMatches(ctx, keyID, row.SecretHash, secret); err != nil {
		return nil, err
	} else if !ok {
		return nil, port.ErrInvalidCredential
	}
	if apikey.Outdated(row.SecretHash, secret) {
		s.rehash(ctx, row, secret)
	}
	return &domain.Principal{
		TenantID: domain.TenantID(row.TenantID), CredentialID: c.ID, Role: c.Role, ConsumerID: c.ConsumerID, Actor: "apikey:" + c.Name,
	}, nil
}

// rehash replaces the hash of a key that was just used. If that fails, the old one keeps working.
func (s *Store) rehash(ctx context.Context, row sqlcgen.Credential, secret string) {
	hash, err := apikey.HashSecret(secret)
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		err = s.q.ReplaceSecretHash(ctx, sqlcgen.ReplaceSecretHashParams{NewHash: hash, TenantID: row.TenantID, ID: row.ID, OldHash: row.SecretHash})
	}
	if err != nil {
		slog.WarnContext(ctx, "could not store a faster hash of an API key; its next use tries again", "credential_id", row.ID, "error", err)
	}
}

// BootstrapAPIKeys inserts administrator keys for the default tenant from a JSON array. Each key is
// created only once, so that one deleted since does not return at the next start.
func BootstrapAPIKeys(ctx context.Context, s *Store, jsonBlob string) error {
	jsonBlob = strings.TrimSpace(jsonBlob)
	if jsonBlob == "" {
		return nil
	}
	var rows []bootstrapKey
	if err := json.Unmarshal([]byte(jsonBlob), &rows); err != nil {
		return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON: %w", err)
	}
	return s.exclusive(ctx, func() error { return s.bootstrapKeys(ctx, rows) })
}

type bootstrapKey struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	ExpiresAt string `json:"expires_at"`
}

func (s *Store) bootstrapKeys(ctx context.Context, rows []bootstrapKey) error {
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
		if err := domain.CheckTime("expires_at", &exp); err != nil {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON entry %d: %w", i, err)
		}
		keyID, secret, ok := apikey.Parse(r.Key)
		if !ok {
			return fmt.Errorf("CERT_HERDER_API_BOOTSTRAP_JSON entry %d: invalid key format", i)
		}
		c := &domain.Credential{Name: name, Role: domain.RoleAdmin, ExpiresAt: exp}
		if err := s.inTx(ctx, func(q *sqlcgen.Queries) error {
			first, err := q.InsertBootstrappedKey(ctx, sqlcgen.InsertBootstrappedKeyParams{TenantID: t.tenant, KeyID: keyID})
			if err != nil {
				return err
			}
			_, err = q.GetCredentialByKeyID(ctx, keyID)
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if first == 0 {
				slog.Warn("a key in CERT_HERDER_API_BOOTSTRAP_JSON was deleted and is not created again; remove it there too", "name", name)
				return nil
			}
			return t.insertCredential(ctx, q, c, keyID, secret)
		}); err != nil {
			return fmt.Errorf("bootstrap api key %q: %w", name, err)
		}
	}
	return nil
}
