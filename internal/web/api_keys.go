package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// webRoles are the roles offered for new keys. A consumer's key is created through the API, which can
// say for which consumer.
var webRoles = []domain.Role{domain.RoleViewer, domain.RoleOperator, domain.RoleAdmin}

// ListAPIKeys renders the API key management page.
func (h *Handlers) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	store := h.begin(w, r, apiauth.CredentialsManage)
	if store == nil {
		return
	}
	list, err := store.ListCredentials(r.Context())
	if err != nil {
		fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := APIKeysPage(list).Render(r.Context(), w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// CreateAPIKey handles new key creation (plaintext shown once in the response).
func (h *Handlers) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	store := h.begin(w, r, apiauth.CredentialsManage)
	if store == nil {
		return
	}
	exp, err := parseExpiresAt(strings.TrimSpace(r.FormValue("expires_at")))
	if err != nil {
		http.Error(w, "valid expires_at required (RFC3339 or datetime-local UTC)", http.StatusBadRequest)
		return
	}
	c := &domain.Credential{Name: strings.TrimSpace(r.FormValue("name")), Role: domain.Role(r.FormValue("role")), ExpiresAt: exp}
	plain, err := store.CreateCredential(r.Context(), c)
	if err != nil {
		fail(w, r, err)
		return
	}
	h.audit(r, domain.AuditCredentialCreate, "credential", c.ID.String(), map[string]string{"name": c.Name, "role": string(c.Role)})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := APIKeyCreatedPage(c.Name, "ch_"+c.KeyID+".••••", plain).Render(r.Context(), w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// RevokeAPIKey marks a key as revoked.
func (h *Handlers) RevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	store := h.begin(w, r, apiauth.CredentialsManage)
	if store == nil {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if err := store.RevokeCredential(r.Context(), id); err != nil {
		fail(w, r, err)
		return
	}
	h.audit(r, domain.AuditCredentialRevoke, "credential", id.String(), nil)
	http.Redirect(w, r, "/web/api-keys", http.StatusSeeOther)
}

func parseExpiresAt(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, errBadExpiry
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04", raw, time.UTC); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.ParseInLocation("2006-01-02", raw, time.UTC); err == nil {
		return t.Add(23*time.Hour + 59*time.Minute + 59*time.Second).UTC(), nil
	}
	return time.Time{}, errBadExpiry
}

var errBadExpiry = errors.New("invalid expires_at")
