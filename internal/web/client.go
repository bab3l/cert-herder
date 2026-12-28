package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
)

// The types below are what the pages use of the API's answers, which api/openapi.yaml describes.

type certificate struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	ProviderKind       string            `json:"provider_kind"`
	ACMEProvider       string            `json:"acme_provider"`
	CustomACMEURL      string            `json:"custom_acme_url"`
	ChallengeType      string            `json:"challenge_type"`
	Domains            []string          `json:"domains"`
	ConsumerID         string            `json:"consumer_id"`
	ProfileID          string            `json:"profile_id"`
	IssuerID           string            `json:"issuer_id"`
	DestinationIDs     []string          `json:"destination_ids"`
	RenewalEnabled     bool              `json:"renewal_enabled"`
	SunsetAt           *time.Time        `json:"sunset_at"`
	RenewalLeadSeconds *int              `json:"renewal_lead_seconds"`
	Status             string            `json:"status"`
	Source             string            `json:"source"`
	KeyExposed         bool              `json:"key_exposed"`
	DeliveryPaths      map[string]string `json:"delivery_paths"`
	CreatedAt          time.Time         `json:"created_at"`
	Revision           int64             `json:"revision"`
}

func (c *certificate) manual() bool   { return c.ProviderKind == "manual" }
func (c *certificate) internal() bool { return c.ProviderKind == "internal" }
func (c *certificate) path() string   { return "/web/certificates/" + c.ID }

type version struct {
	ID             string    `json:"id"`
	Sequence       int64     `json:"sequence"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	Fingerprint    string    `json:"fingerprint"`
	Serial         string    `json:"serial"`
	HasPrivateKey  bool      `json:"has_private_key"`
	HasChain       bool      `json:"has_chain"`
	CreatedAt      time.Time `json:"created_at"`
	CertificatePEM string    `json:"certificate_pem"`
	ChainPEM       string    `json:"chain_pem"`
	// RevokedAt is set for a revoked version.
	RevokedAt         *time.Time `json:"revoked_at"`
	RevocationReason  string     `json:"revocation_reason"`
	ProviderKind      string     `json:"provider_kind"`
	RevocationPending bool       `json:"revocation_pending"` // the CA has not confirmed it, so programs still accept it
}

type job struct {
	Kind          string     `json:"kind"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	LastError     string     `json:"last_error"`
	RequestedBy   string     `json:"requested_by"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at"`
}

type delivery struct {
	DestinationID string     `json:"destination_id"`
	Path          string     `json:"path"`
	Current       bool       `json:"current"`
	State         string     `json:"state"`
	Sequence      int64      `json:"sequence"`
	LastError     string     `json:"last_error"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	DeliveredAt   *time.Time `json:"delivered_at"`
	CheckedAt     *time.Time `json:"checked_at"`
}

type apiKey struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	KeyID     string     `json:"key_id"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at"`
	Key       string     `json:"key"`
}

// answer collects what the API sends.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header { return a.header }

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}

// api calls the JSON API as the signed-in user, without the network. path is below /api/v1. in is sent as JSON
// unless it is nil. out gets the decoded answer, or the raw one if it is a *[]byte. The error is an
// [apierr.Error] if the API refused.
func (c *call) api(method, path string, in, out any) error {
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	// The API's router must not take over the state of the one that is running.
	ctx := context.WithValue(c.Context(), chi.RouteCtxKey, nil)
	r, err := http.NewRequestWithContext(ctx, method, path, &body)
	if err != nil {
		return err
	}
	a := &answer{header: http.Header{}}
	c.h.API.ServeHTTP(a, r)
	if a.status >= http.StatusBadRequest {
		if answer, ok := out.(*revokeAnswer); ok { // a revocation that was decided comes with its lists
			_ = json.Unmarshal(a.body.Bytes(), answer)
		}
		var e struct{ Error *apierr.Error }
		if err := json.Unmarshal(a.body.Bytes(), &e); err != nil || e.Error == nil {
			return fmt.Errorf("API answered %s %s with status %d", method, path, a.status)
		}
		e.Error.Status = a.status
		return e.Error
	}
	switch out := out.(type) {
	case nil:
		return nil
	case *[]byte:
		*out = a.body.Bytes()
		return nil
	default:
		return json.Unmarshal(a.body.Bytes(), out)
	}
}

// get reads one object or list from the API.
func get[T any](c *call, path string) (T, error) {
	var v T
	err := c.api(http.MethodGet, path, nil, &v)
	return v, err
}
