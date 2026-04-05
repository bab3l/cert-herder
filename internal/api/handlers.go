package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/manual"
)

// Handlers exposes JSON management APIs for integrations (e.g. future Terraform provider).
type Handlers struct {
	Repo   port.CertRequestRepository
	Audit  *audit.Logger
	Manual *manual.Service
}

type certRequestDTO struct {
	ID            string            `json:"id,omitempty"`
	Name          string            `json:"name"`
	ProviderKind  string            `json:"provider_kind"`
	ACMEProvider  string            `json:"acme_provider,omitempty"`
	CustomACMEURL string            `json:"custom_acme_url,omitempty"`
	ChallengeType string            `json:"challenge_type,omitempty"`
	Domains       []string          `json:"domains"`
	Status        string            `json:"status,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	CreatedAt     string            `json:"created_at,omitempty"`
	UpdatedAt     string            `json:"updated_at,omitempty"`
}

func (h *Handlers) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/stats", h.getStats)
	r.Get("/cert-requests", h.listCertRequests)
	r.Post("/cert-requests", h.createCertRequest)
	r.Get("/cert-requests/{id}", h.getCertRequest)
	r.Post("/cert-requests/{id}/csr", h.generateCSR)
	return r
}

type statsResponse struct {
	GeneratedAt    string                             `json:"generated_at"`
	Total          int64                              `json:"total"`
	Breakdowns     []domain.CertRequestStatsBreakdown `json:"breakdowns"`
	ByStatus       map[string]int64                   `json:"by_status"`
	ByProviderKind map[string]int64                   `json:"by_provider_kind"`
}

func (h *Handlers) getStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	snap, err := h.Repo.CertRequestStats(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	byStatus := make(map[string]int64)
	byProv := make(map[string]int64)
	for _, b := range snap.Breakdowns {
		byStatus[b.Status] += b.Count
		byProv[b.ProviderKind] += b.Count
	}
	writeJSON(w, http.StatusOK, statsResponse{
		GeneratedAt:    snap.GeneratedAt.UTC().Format(time.RFC3339Nano),
		Total:          snap.Total,
		Breakdowns:     snap.Breakdowns,
		ByStatus:       byStatus,
		ByProviderKind: byProv,
	})
}

func (h *Handlers) listCertRequests(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := h.Repo.ListCertRequests(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]certRequestDTO, 0, len(list))
	for _, c := range list {
		out = append(out, toDTO(c))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handlers) createCertRequest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in certRequestDTO
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Domains) == 0 {
		http.Error(w, "name and domains required", http.StatusBadRequest)
		return
	}
	pk := domain.ProviderKind(in.ProviderKind)
	if pk != domain.ProviderKindACME && pk != domain.ProviderKindManual {
		http.Error(w, "provider_kind must be acme or manual", http.StatusBadRequest)
		return
	}
	req := domain.CertRequest{
		Name:          in.Name,
		ProviderKind:  pk,
		ACMEProvider:  domain.ACMEProviderName(in.ACMEProvider),
		CustomACMEURL: in.CustomACMEURL,
		ChallengeType: domain.ChallengeType(in.ChallengeType),
		Domains:       in.Domains,
		Metadata:      in.Metadata,
	}
	if strings.TrimSpace(in.Status) == "" {
		req.Status = domain.StatusDraft
	} else {
		req.Status = domain.CertRequestStatus(in.Status)
	}
	if err := h.Repo.CreateCertRequest(ctx, &req); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCertCreate,
		ResourceType: "cert_request",
		ResourceID:   req.ID.String(),
		Details:      map[string]string{"name": req.Name, "provider_kind": string(req.ProviderKind)},
	})
	writeJSON(w, http.StatusCreated, toDTO(req))
}

func (h *Handlers) getCertRequest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	req, err := h.Repo.GetCertRequest(ctx, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, toDTO(*req))
}

type csrBody struct {
	KeyType string `json:"key_type"`
}

func (h *Handlers) generateCSR(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if h.Manual == nil {
		http.Error(w, "manual service unavailable", http.StatusServiceUnavailable)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	req, err := h.Repo.GetCertRequest(ctx, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req == nil {
		http.NotFound(w, r)
		return
	}
	var body csrBody
	_ = json.NewDecoder(r.Body).Decode(&body)
	bundle, err := h.Manual.GenerateCSR(ctx, req, body.KeyType)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCSRGenerate,
		ResourceType: "cert_request",
		ResourceID:   id.String(),
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(bundle.PEM)
}

func toDTO(c domain.CertRequest) certRequestDTO {
	return certRequestDTO{
		ID:            c.ID.String(),
		Name:          c.Name,
		ProviderKind:  string(c.ProviderKind),
		ACMEProvider:  string(c.ACMEProvider),
		CustomACMEURL: c.CustomACMEURL,
		ChallengeType: string(c.ChallengeType),
		Domains:       c.Domains,
		Status:        string(c.Status),
		Metadata:      c.Metadata,
		CreatedAt:     c.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:     c.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ErrInvalidID is returned by helpers that parse UUIDs from routes.
var ErrInvalidID = errors.New("invalid id")
