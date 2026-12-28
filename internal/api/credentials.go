package api

import (
	"net/http"
	"regexp"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apikey"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

const resourceCredential = "credential"

type credentialInput struct {
	Name       string      `json:"name"`
	Role       domain.Role `json:"role"`
	ConsumerID *uuid.UUID  `json:"consumer_id,omitempty"`
	ExpiresAt  string      `json:"expires_at"`
}

type credentialDTO struct {
	ID string `json:"id"`
	credentialInput
	KeyID     string  `json:"key_id"`
	RevokedAt *string `json:"revoked_at,omitempty"`
	CreatedAt string  `json:"created_at"`
	// Key is the API key itself, returned only when it is created.
	Key string `json:"key,omitempty"`
}

// apiSecret is what the caller chose as the secret part of a new key, or nil. It must never be in an answer.
type apiSecret struct {
	Secret *string `json:"secret"`
}

type newCredentialInput struct {
	credentialInput
	apiSecret
}

var secretFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{43,64}$`)

func (s apiSecret) check() error {
	if s.Secret != nil && !secretFormat.MatchString(*s.Secret) {
		return domain.InvalidError("secret must have 43 to 64 characters, which can be letters, digits, _ and -")
	}
	return nil
}

func toCredentialDTO(c domain.Credential) credentialDTO {
	return credentialDTO{
		ID: c.ID.String(), credentialInput: credentialInput{c.Name, c.Role, c.ConsumerID, formatTime(c.ExpiresAt)},
		KeyID: c.KeyID, RevokedAt: formatTimePtr(c.RevokedAt), CreatedAt: formatTime(c.CreatedAt),
	}
}

func (h *Handlers) listCredentials(c *call) error {
	list, err := c.store.ListCredentials(c.Context())
	if err != nil {
		return err
	}
	list = only(c, "name", list, func(cred *domain.Credential) string { return cred.Name })
	if list, err = paged(c, list, func(cred *domain.Credential) string { return newestFirst(cred.CreatedAt, cred.ID.String()) }); err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toCredentialDTO))
}

func (h *Handlers) getCredential(c *call) error {
	id, err := c.id("id")
	if err != nil {
		return err
	}
	cred, err := findCredential(c, c.store, id)
	if err != nil {
		return err
	}
	if cred == nil {
		return apierr.ErrNotFound
	}
	return c.json(http.StatusOK, toCredentialDTO(*cred))
}

func (h *Handlers) createCredential(c *call) error {
	var in newCredentialInput
	if err := c.decode(&in); err != nil {
		return err
	}
	dto, err := h.newCredential(c, c.caller.TenantID, in.credentialInput, in.apiSecret)
	if err != nil {
		return err
	}
	return sendNewCredential(c, dto)
}

func sendNewCredential(c *call, dto credentialDTO) error {
	c.w.Header().Set("Cache-Control", "no-store")
	return c.json(http.StatusCreated, dto)
}

func (h *Handlers) newCredential(c *call, tenant domain.TenantID, in credentialInput, secret apiSecret) (credentialDTO, error) {
	if err := secret.check(); err != nil {
		return credentialDTO{}, err
	}
	expires, err := parseTime("expires_at", &in.ExpiresAt)
	if err != nil {
		return credentialDTO{}, err
	}
	if expires == nil {
		return credentialDTO{}, domain.InvalidError("expires_at is required")
	}
	store := h.Stores.Tenant(tenant)
	// done is for a credential that this or an earlier attempt has made.
	done := func(cred *domain.Credential, key string) credentialDTO {
		details := map[string]string{"name": cred.Name, "role": string(cred.Role)}
		if cred.ConsumerID != nil {
			details["consumer_id"] = cred.ConsumerID.String()
		}
		_ = h.auditIn(c, tenant, domain.AuditCredentialCreate, resourceCredential, cred.ID.String(), details)
		dto := toCredentialDTO(*cred)
		if secret.Secret == nil {
			dto.Key = key
		}
		return dto
	}
	if cred, err := before(c, func(id uuid.UUID) (*domain.Credential, error) { return findCredential(c, store, id) }); err != nil {
		return credentialDTO{}, err
	} else if cred != nil {
		return done(cred, c.attempt.APIKey), nil
	}
	var key string
	if c.attempt != nil {
		key = c.attempt.APIKey
	} else if key, _, _, err = apikey.Generate(); err != nil {
		return credentialDTO{}, err
	}
	if secret.Secret != nil {
		key = apikey.Prefix(key) + *secret.Secret
	}
	cred := &domain.Credential{ID: c.newID(), Name: in.Name, Role: in.Role, ConsumerID: in.ConsumerID, ExpiresAt: *expires}
	if err := store.CreateCredentialWithKey(c.Context(), cred, key); err != nil {
		return credentialDTO{}, err
	}
	c.created()
	return done(cred, key), nil
}

func findCredential(c *call, store port.TenantStore, id uuid.UUID) (*domain.Credential, error) {
	list, err := store.ListCredentials(c.Context())
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, err
}

func (h *Handlers) revokeCredential(c *call) error {
	id, err := c.id("id")
	if err != nil {
		return err
	}
	if err := c.store.RevokeCredential(c.Context(), id); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCredentialRevoke, resourceCredential, id.String(), nil)
	return c.noContent()
}

func (h *Handlers) deleteCredential(c *call) error {
	id, err := c.id("id")
	if err != nil {
		return err
	}
	if err := c.store.DeleteCredential(c.Context(), id); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCredentialDelete, resourceCredential, id.String(), nil)
	return c.noContent()
}

type tenantDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at,omitempty"`
}

func toTenantDTO(t domain.Tenant) tenantDTO {
	d := tenantDTO{ID: string(t.ID), Name: t.Name}
	if !t.CreatedAt.IsZero() {
		d.CreatedAt = formatTime(t.CreatedAt)
	}
	return d
}

func (h *Handlers) listTenants(c *call) error {
	list, err := h.Tenants.ListTenants(c.Context())
	if err != nil {
		return err
	}
	list = only(c, "name", list, func(t *domain.Tenant) string { return t.Name })
	if list, err = paged(c, list, func(t *domain.Tenant) string { return oldestFirst(t.CreatedAt, string(t.ID)) }); err != nil {
		return err
	}
	return c.json(http.StatusOK, mapSlice(list, toTenantDTO))
}

type tenantInput struct {
	Name string `json:"name"`
}

func (h *Handlers) createTenant(c *call) error {
	var in tenantInput
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := domain.CheckObjectName(in.Name); err != nil {
		return err
	}
	t, err := before(c, func(id uuid.UUID) (*domain.Tenant, error) {
		return h.Tenants.GetTenant(c.Context(), domain.TenantID(id.String()))
	})
	if err != nil {
		return err
	}
	if t == nil {
		t = &domain.Tenant{ID: domain.TenantID(c.newID().String()), Name: in.Name}
		if err := h.Tenants.CreateTenant(c.Context(), t); err != nil {
			return err
		}
		c.created()
	}
	_ = h.audit(c, domain.AuditTenantCreate, "tenant", string(t.ID), map[string]string{"name": t.Name})
	return c.json(http.StatusCreated, toTenantDTO(*t))
}

type tenantCredentialInput struct {
	Name      string `json:"name"`
	ExpiresAt string `json:"expires_at"`
	apiSecret
}

// createTenantCredential creates an administrator key for another tenant. Only this and the routes in
// tenant_zones.go take a tenant from the request, and only the default tenant's administrators may use it.
func (h *Handlers) createTenantCredential(c *call) error {
	var in tenantCredentialInput
	if err := c.decode(&in); err != nil {
		return err
	}
	id := domain.TenantID(chi.URLParam(c.Request, "id"))
	t, err := h.Tenants.GetTenant(c.Context(), id)
	if err != nil {
		return err
	}
	if t == nil {
		return apierr.ErrNotFound
	}
	dto, err := h.newCredential(c, id, credentialInput{Name: in.Name, Role: domain.RoleAdmin, ExpiresAt: in.ExpiresAt}, in.apiSecret)
	if err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCredentialCreate, "tenant", string(id), map[string]string{"name": in.Name, "credential_id": dto.ID})
	return sendNewCredential(c, dto)
}
