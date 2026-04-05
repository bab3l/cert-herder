package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// ListAPIKeys renders the API key management page.
func (h *Handlers) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	if h.Keys == nil {
		http.Error(w, "API key store unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	list, err := h.Keys.ListAPIKeys(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := APIKeysPage(list).Render(ctx, w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// CreateAPIKey handles new key creation (plaintext shown once in the response).
func (h *Handlers) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	if h.Keys == nil {
		http.Error(w, "API key store unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	expRaw := strings.TrimSpace(r.FormValue("expires_at"))
	exp, err := parseExpiresAt(expRaw)
	if err != nil || name == "" {
		http.Error(w, "name and valid expires_at required (RFC3339 or datetime-local UTC)", http.StatusBadRequest)
		return
	}
	plain, meta, err := h.Keys.CreateAPIKey(ctx, name, exp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditAPIKeyCreate,
		ResourceType: "api_key",
		ResourceID:   meta.ID.String(),
		Details:      map[string]string{"name": meta.Name},
	})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := APIKeyCreatedPage(meta.Name, "ch_"+meta.KeyID+".••••", plain).Render(ctx, w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// RevokeAPIKey marks a key as revoked.
func (h *Handlers) RevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	if h.Keys == nil {
		http.Error(w, "API key store unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if err := h.Keys.RevokeAPIKey(ctx, id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditAPIKeyRevoke,
		ResourceType: "api_key",
		ResourceID:   id.String(),
	})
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
