package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
)

type jobDTO struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	CertRequestID string `json:"cert_request_id"`
	State         string `json:"state"`
	Attempts      int    `json:"attempts"`
	MaxAttempts   int    `json:"max_attempts"`
	NextAttemptAt string `json:"next_attempt_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	RequestedBy   string `json:"requested_by"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	FinishedAt    string `json:"finished_at,omitempty"`
}

func toJobDTO(j domain.Job) jobDTO {
	d := jobDTO{
		ID: j.ID.String(), Kind: string(j.Kind), CertRequestID: j.SubjectID.String(), State: string(j.State),
		Attempts: j.Attempts, MaxAttempts: j.MaxAttempts, LastError: j.LastError, RequestedBy: j.RequestedBy,
		CreatedAt: j.CreatedAt.Format(time.RFC3339Nano), UpdatedAt: j.UpdatedAt.Format(time.RFC3339Nano),
	}
	if j.State == domain.JobQueued {
		d.NextAttemptAt = j.RunAt.UTC().Format(time.RFC3339Nano)
	}
	if j.FinishedAt != nil {
		d.FinishedAt = j.FinishedAt.Format(time.RFC3339Nano)
	}
	return d
}

func (h *Handlers) enqueueACME(kind domain.JobKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.ACME == nil {
			http.Error(w, "ACME service unavailable", http.StatusServiceUnavailable)
			return
		}
		id, err := uuid.Parse(chi.URLParam(r, "id"))
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		j, err := h.ACME.Enqueue(r.Context(), id, kind)
		if err != nil {
			status := http.StatusInternalServerError
			switch {
			case errors.Is(err, acmesvc.ErrNotFound):
				status = http.StatusNotFound
			case errors.Is(err, acmesvc.ErrNotACME):
				status = http.StatusBadRequest
			case errors.Is(err, acmesvc.ErrInProgress):
				status = http.StatusConflict
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Location", "/api/v1/jobs/"+j.ID.String())
		writeJSON(w, http.StatusAccepted, toJobDTO(*j))
	}
}

func (h *Handlers) getJob(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	j, err := h.Jobs.GetJob(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if j == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, toJobDTO(*j))
}

func (h *Handlers) listJobs(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	req, err := h.Repo.GetCertRequest(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req == nil {
		http.NotFound(w, r)
		return
	}
	list, err := h.Jobs.ListJobs(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]jobDTO, 0, len(list))
	for _, j := range list {
		out = append(out, toJobDTO(j))
	}
	writeJSON(w, http.StatusOK, out)
}
