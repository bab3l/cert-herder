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
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/manual"
)

// Handlers exposes JSON management APIs for integrations (e.g. future Terraform provider).
type Handlers struct {
	Repo   port.CertRequestRepository
	Audit  *audit.Logger
	Manual *manual.Service
	ACME   *acmesvc.Service
}

type certRequestDTO struct {
	ID                 string            `json:"id,omitempty"`
	Name               string            `json:"name"`
	ProviderKind       string            `json:"provider_kind"`
	ACMEProvider       string            `json:"acme_provider,omitempty"`
	CustomACMEURL      string            `json:"custom_acme_url,omitempty"`
	ChallengeType      string            `json:"challenge_type,omitempty"`
	Domains            []string          `json:"domains"`
	Status             string            `json:"status,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	RenewalEnabled     bool              `json:"renewal_enabled"`
	SunsetAt           *string           `json:"sunset_at,omitempty"`
	RenewalLeadSeconds *int              `json:"renewal_lead_seconds,omitempty"`
	CreatedAt          string            `json:"created_at,omitempty"`
	UpdatedAt          string            `json:"updated_at,omitempty"`
}

type issuanceDTO struct {
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	CreatedAt string `json:"created_at"`
}

type certRequestDetailDTO struct {
	certRequestDTO
	LatestIssuance *issuanceDTO `json:"latest_issuance,omitempty"`
}

func (h *Handlers) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/stats", h.getStats)
	r.Get("/cert-requests", h.listCertRequests)
	r.Post("/cert-requests", h.createCertRequest)
	r.Get("/cert-requests/{id}", h.getCertRequest)
	r.Patch("/cert-requests/{id}", h.patchCertRequest)
	r.Post("/cert-requests/{id}/issue", h.issueACME)
	r.Post("/cert-requests/{id}/renew", h.renewACME)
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
	var in struct {
		Name               string            `json:"name"`
		ProviderKind       string            `json:"provider_kind"`
		ACMEProvider       string            `json:"acme_provider,omitempty"`
		CustomACMEURL      string            `json:"custom_acme_url,omitempty"`
		ChallengeType      string            `json:"challenge_type,omitempty"`
		Domains            []string          `json:"domains"`
		Status             string            `json:"status,omitempty"`
		Metadata           map[string]string `json:"metadata,omitempty"`
		RenewalEnabled     *bool             `json:"renewal_enabled,omitempty"`
		SunsetAt           *string           `json:"sunset_at,omitempty"`
		RenewalLeadSeconds *int              `json:"renewal_lead_seconds,omitempty"`
	}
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
	sunset, err := parseSunset(in.SunsetAt)
	if err != nil {
		http.Error(w, "invalid sunset_at", http.StatusBadRequest)
		return
	}
	req := domain.CertRequest{
		Name:               in.Name,
		ProviderKind:       pk,
		ACMEProvider:       domain.ACMEProviderName(in.ACMEProvider),
		CustomACMEURL:      in.CustomACMEURL,
		ChallengeType:      domain.ChallengeType(in.ChallengeType),
		Domains:            in.Domains,
		Metadata:           in.Metadata,
		RenewalEnabled:     true,
		SunsetAt:           sunset,
		RenewalLeadSeconds: in.RenewalLeadSeconds,
	}
	if in.RenewalEnabled != nil {
		req.RenewalEnabled = *in.RenewalEnabled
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

// parseSunset reads an optional RFC3339 time; nil or blank means no sunset.
func parseSunset(s *string) (*time.Time, error) {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(*s))
	if err != nil {
		return nil, err
	}
	utc := t.UTC()
	return &utc, nil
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
	dto := certRequestDetailDTO{certRequestDTO: toDTO(*req)}
	iss, err := h.Repo.GetLatestIssuance(ctx, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if iss != nil {
		dto.LatestIssuance = &issuanceDTO{
			NotBefore: iss.NotBefore.UTC().Format(time.RFC3339Nano),
			NotAfter:  iss.NotAfter.UTC().Format(time.RFC3339Nano),
			CreatedAt: iss.CreatedAt.UTC().Format(time.RFC3339Nano),
		}
	}
	writeJSON(w, http.StatusOK, dto)
}

type certRequestPatchDTO struct {
	Name               *string           `json:"name"`
	ProviderKind       *string           `json:"provider_kind"`
	ACMEProvider       *string           `json:"acme_provider"`
	CustomACMEURL      *string           `json:"custom_acme_url"`
	ChallengeType      *string           `json:"challenge_type"`
	Domains            []string          `json:"domains"`
	Status             *string           `json:"status"`
	Metadata           map[string]string `json:"metadata"`
	RenewalEnabled     *bool             `json:"renewal_enabled"`
	SunsetAt           *string           `json:"sunset_at"`
	RenewalLeadSeconds *int              `json:"renewal_lead_seconds"`
}

func (h *Handlers) patchCertRequest(w http.ResponseWriter, r *http.Request) {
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
	var patch certRequestPatchDTO
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if patch.Name != nil {
		req.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.ProviderKind != nil {
		pk := domain.ProviderKind(*patch.ProviderKind)
		if pk != domain.ProviderKindACME && pk != domain.ProviderKindManual {
			http.Error(w, "provider_kind must be acme or manual", http.StatusBadRequest)
			return
		}
		req.ProviderKind = pk
	}
	if patch.ACMEProvider != nil {
		req.ACMEProvider = domain.ACMEProviderName(*patch.ACMEProvider)
	}
	if patch.CustomACMEURL != nil {
		req.CustomACMEURL = *patch.CustomACMEURL
	}
	if patch.ChallengeType != nil {
		req.ChallengeType = domain.ChallengeType(*patch.ChallengeType)
	}
	if patch.Domains != nil {
		if len(patch.Domains) == 0 {
			http.Error(w, "domains must not be empty", http.StatusBadRequest)
			return
		}
		req.Domains = patch.Domains
	}
	if patch.Status != nil {
		req.Status = domain.CertRequestStatus(*patch.Status)
	}
	if patch.Metadata != nil {
		req.Metadata = patch.Metadata
	}
	if patch.RenewalEnabled != nil {
		req.RenewalEnabled = *patch.RenewalEnabled
	}
	if patch.SunsetAt != nil {
		sunset, err := parseSunset(patch.SunsetAt)
		if err != nil {
			http.Error(w, "invalid sunset_at", http.StatusBadRequest)
			return
		}
		req.SunsetAt = sunset
	}
	if patch.RenewalLeadSeconds != nil {
		req.RenewalLeadSeconds = patch.RenewalLeadSeconds
	}
	if err := h.Repo.UpdateCertRequest(ctx, req); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCertUpdate,
		ResourceType: "cert_request",
		ResourceID:   id.String(),
	})
	writeJSON(w, http.StatusOK, toDTO(*req))
}

func (h *Handlers) issueACME(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if h.ACME == nil {
		http.Error(w, "ACME service unavailable", http.StatusServiceUnavailable)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if err := h.ACME.IssueACME(ctx, id); err != nil {
		http.Error(w, err.Error(), acmeErrorStatus(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handlers) renewACME(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if h.ACME == nil {
		http.Error(w, "ACME service unavailable", http.StatusServiceUnavailable)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if err := h.ACME.RenewACME(ctx, id); err != nil {
		http.Error(w, err.Error(), acmeErrorStatus(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func acmeErrorStatus(err error) int {
	if errors.Is(err, acmesvc.ErrInProgress) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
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
	_, _ = w.Write(bundle.PEM) // #nosec G705 -- plain text
}

func toDTO(c domain.CertRequest) certRequestDTO {
	d := certRequestDTO{
		ID:             c.ID.String(),
		Name:           c.Name,
		ProviderKind:   string(c.ProviderKind),
		ACMEProvider:   string(c.ACMEProvider),
		CustomACMEURL:  c.CustomACMEURL,
		ChallengeType:  string(c.ChallengeType),
		Domains:        c.Domains,
		Status:         string(c.Status),
		Metadata:       c.Metadata,
		RenewalEnabled: c.RenewalEnabled,
		CreatedAt:      c.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:      c.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
	if c.SunsetAt != nil {
		s := c.SunsetAt.UTC().Format(time.RFC3339Nano)
		d.SunsetAt = &s
	}
	if c.RenewalLeadSeconds != nil {
		d.RenewalLeadSeconds = c.RenewalLeadSeconds
	}
	return d
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ErrInvalidID is returned by helpers that parse UUIDs from routes.
var ErrInvalidID = errors.New("invalid id")
