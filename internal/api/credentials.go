package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/domain"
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
	return c.json(http.StatusOK, mapSlice(list, toCredentialDTO))
}

func (h *Handlers) createCredential(c *call) error {
	var in credentialInput
	if err := c.decode(&in); err != nil {
		return err
	}
	dto, err := h.newCredential(c, c.caller.TenantID, in)
	if err != nil {
		return err
	}
	return sendNewCredential(c, dto)
}

func sendNewCredential(c *call, dto credentialDTO) error {
	c.w.Header().Set("Cache-Control", "no-store")
	return c.json(http.StatusCreated, dto)
}

func (h *Handlers) newCredential(c *call, tenant domain.TenantID, in credentialInput) (credentialDTO, error) {
	expires, err := parseTime("expires_at", &in.ExpiresAt)
	if err != nil {
		return credentialDTO{}, err
	}
	if expires == nil {
		return credentialDTO{}, domain.InvalidError("expires_at is required")
	}
	cred := &domain.Credential{Name: in.Name, Role: in.Role, ConsumerID: in.ConsumerID, ExpiresAt: *expires}
	key, err := h.Stores.Tenant(tenant).CreateCredential(c.Context(), cred)
	if err != nil {
		return credentialDTO{}, err
	}
	details := map[string]string{"name": cred.Name, "role": string(cred.Role)}
	if cred.ConsumerID != nil {
		details["consumer_id"] = cred.ConsumerID.String()
	}
	_ = h.Audit.Log(c.Context(), tenant, domain.AuditEvent{
		Actor: c.caller.Actor, Action: domain.AuditCredentialCreate, ResourceType: resourceCredential, ResourceID: cred.ID.String(), Details: details,
	})
	dto := toCredentialDTO(*cred)
	dto.Key = key
	return dto, nil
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
	return c.json(http.StatusOK, mapSlice(list, toTenantDTO))
}

func (h *Handlers) createTenant(c *call) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	if err := domain.CheckObjectName(in.Name); err != nil {
		return err
	}
	t := &domain.Tenant{Name: in.Name}
	if err := h.Tenants.CreateTenant(c.Context(), t); err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditTenantCreate, "tenant", string(t.ID), map[string]string{"name": t.Name})
	return c.json(http.StatusCreated, toTenantDTO(*t))
}

// createTenantCredential creates an administrator key for another tenant. Only this and the routes in
// tenant_zones.go take a tenant from the request, and only the default tenant's administrators may use it.
func (h *Handlers) createTenantCredential(c *call) error {
	var in struct {
		Name      string `json:"name"`
		ExpiresAt string `json:"expires_at"`
	}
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
	dto, err := h.newCredential(c, id, credentialInput{Name: in.Name, Role: domain.RoleAdmin, ExpiresAt: in.ExpiresAt})
	if err != nil {
		return err
	}
	_ = h.audit(c, domain.AuditCredentialCreate, "tenant", string(id), map[string]string{"name": in.Name, "credential_id": dto.ID})
	return sendNewCredential(c, dto)
}
