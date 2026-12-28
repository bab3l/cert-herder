// Package api serves the JSON API described in api/openapi.yaml.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	"github.com/cert-herder/cert-herder/internal/service/importer"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	"github.com/cert-herder/cert-herder/internal/version"
)

// maxBody is well above any valid request, including CA bundles.
const maxBody = 1 << 20

// Handlers exposes JSON management APIs for integrations (e.g. future Terraform provider).
type Handlers struct {
	Stores  port.Stores
	Tenants port.TenantRepository
	Audit   *audit.Logger
	ACME    *acmesvc.Service
	// Delivery is told about changes. Without it they are found later.
	Delivery *delivery.Service
	// DevMode permits plain HTTP addresses.
	DevMode bool
	// Import stores certificates that were not issued here.
	Import *importer.Service
	CA     *ca.Service
}

// call is one authorized request. All data access goes through store, which is limited to the
// caller's tenant.
type call struct {
	*http.Request
	w      http.ResponseWriter
	caller domain.Principal
	store  port.TenantStore
	// onBehalfOf is the tenant that store belongs to, if that is not the caller's own. See inTenant.
	onBehalfOf domain.TenantID
	// attempt is nil without an idempotency key.
	attempt *attempt
}

type route struct {
	method, path string
	perm         apiauth.Permission
	handle       func(*call) error
}

// Routes returns the API's router. Every route states its permission, and only [Handlers.serve]
// runs handlers, so none can skip authorization.
func (h *Handlers) Routes() chi.Router {
	const (
		cert    = "/certificates/{id}"
		version = cert + "/versions/{version_id}"
	)
	routes := []route{
		{"GET", "/version", apiauth.VersionRead, getVersion},
		{"GET", "/stats", apiauth.InventoryRead, h.getStats},

		{"GET", "/certificates", apiauth.CertificatesRead, h.listCertificates},
		{"POST", "/certificates", apiauth.CertificatesWrite, h.once(h.createCertificate)},
		{"GET", cert, apiauth.CertificatesRead, h.getCertificate},
		{"PATCH", cert, apiauth.CertificatesWrite, h.patchCertificate},
		{"DELETE", cert, apiauth.CertificatesWrite, h.deleteCertificate},
		{"POST", cert + "/issue", apiauth.CertificatesWrite, h.once(h.enqueueACME(domain.JobCertIssue), seesCertificate)},
		{"POST", cert + "/renew", apiauth.CertificatesWrite, h.once(h.enqueueACME(domain.JobCertRenew), seesCertificate)},
		{"POST", cert + "/csr", apiauth.CertificatesWrite, h.generateCSR},
		{"GET", cert + "/jobs", apiauth.CertificatesRead, h.listJobs},
		{"GET", cert + "/deliveries", apiauth.CertificatesRead, h.listDeliveries},
		{"POST", cert + "/deliver", apiauth.CertificatesWrite, h.deliver},
		{"GET", cert + "/versions", apiauth.CertificatesRead, h.listVersions},
		{"GET", version, apiauth.CertificatesRead, h.getVersion},
		{"GET", version + "/private-key", apiauth.PrivateKeysRead, h.getPrivateKey},
		{"GET", version + "/bundle.pem", apiauth.CertificatesRead, h.getBundle},
		{"POST", version + "/pfx", apiauth.PrivateKeysRead, h.getPFX},
		{"GET", "/jobs/{id}", apiauth.CertificatesRead, h.getJob},

		{"GET", "/credentials", apiauth.CredentialsManage, h.listCredentials},
		{"POST", "/credentials", apiauth.CredentialsManage, h.once(h.createCredential)},
		{"GET", "/credentials/{id}", apiauth.CredentialsManage, h.getCredential},
		{"POST", "/credentials/{id}/revoke", apiauth.CredentialsManage, h.revokeCredential},
		{"DELETE", "/credentials/{id}", apiauth.CredentialsManage, h.deleteCredential},

		{"GET", "/tenants", apiauth.TenantsManage, h.listTenants},
		{"POST", "/tenants", apiauth.TenantsManage, h.once(h.createTenant)},
		{"POST", "/tenants/{id}/credentials", apiauth.TenantsManage, h.once(h.createTenantCredential)},
	}
	routes = append(routes, h.importRoutes()...)
	routes = append(routes, consumers.routes(h, "/consumers")...)
	routes = append(routes, profiles.routes(h, "/profiles")...)
	routes = append(routes, issuers.routes(h, "/issuers")...)
	routes = append(routes, zones.routes(h, "/dns-zones")...)
	routes = append(routes, destinations.routes(h, "/destinations")...)
	routes = append(routes, h.tenantZoneRoutes()...)
	routes = append(routes, h.caRoutes()...)

	r := chi.NewRouter()
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) { apierr.Write(w, apierr.ErrNotFound) })
	r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		apierr.Write(w, apierr.New(http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"))
	})
	for _, rt := range routes {
		r.Method(rt.method, rt.path, h.serve(rt))
	}
	return r
}

func (h *Handlers) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer recoverJSON(w, r)
		p, err := apiauth.Authorize(r.Context(), rt.perm)
		if err == nil {
			r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(rt.path))
			err = rt.handle(&call{Request: r, w: w, caller: p, store: h.Stores.Tenant(p.TenantID)})
		}
		if err != nil {
			w.Header().Del("Link") // of a page that could not be sent
			apierr.Write(w, toAPIError(r, err))
		}
	}
}

// recoverJSON gives a panic the same answer as any other failure of the server.
func recoverJSON(w http.ResponseWriter, r *http.Request) {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler { //nolint:errorlint // the server compares it like this too
		panic(v)
	}
	slog.ErrorContext(r.Context(), "API request panicked", "method", r.Method, "path", r.URL.Path, "panic", v, "stack", string(debug.Stack()))
	apierr.Write(w, apierr.ErrInternal)
}

func toAPIError(r *http.Request, err error) *apierr.Error {
	var known *apierr.Error
	var invalid domain.InvalidError
	var tooLarge *http.MaxBytesError
	var ca port.CAError
	switch {
	case errors.As(err, &known):
		return known
	case errors.As(err, &invalid):
		return apierr.New(http.StatusBadRequest, "invalid", invalid.Error())
	case errors.As(err, &tooLarge):
		return apierr.New(http.StatusRequestEntityTooLarge, "too_large", "the request body is too large")
	case errors.Is(err, port.ErrNotFound), errors.Is(err, acmesvc.ErrNotFound):
		return apierr.ErrNotFound
	case errors.Is(err, port.ErrBadReference):
		return apierr.New(http.StatusBadRequest, "bad_reference", err.Error())
	case errors.Is(err, port.ErrExists):
		return apierr.New(http.StatusConflict, "exists", err.Error())
	case errors.Is(err, port.ErrChanged):
		return apierr.New(http.StatusConflict, "changed", err.Error())
	case errors.Is(err, port.ErrInUse):
		return apierr.New(http.StatusConflict, "in_use", err.Error())
	case errors.Is(err, port.ErrJobRunning), errors.Is(err, acmesvc.ErrInProgress):
		return apierr.New(http.StatusConflict, "in_progress", err.Error())
	case errors.Is(err, port.ErrRequestRunning):
		return apierr.New(http.StatusConflict, "in_progress", err.Error())
	case errors.Is(err, port.ErrOtherRequest):
		return apierr.New(http.StatusUnprocessableEntity, "idempotency_mismatch", err.Error())
	case errors.Is(err, acmesvc.ErrNotACME), errors.Is(err, manual.ErrNotManual), errors.Is(err, delivery.ErrNothingToDeliver),
		errors.Is(err, port.ErrNotSupported):
		return apierr.New(http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, port.ErrNoTrustedCA):
		return apierr.New(http.StatusConflict, "no_trusted_ca", port.ErrNoTrustedCA.Error())
	case errors.As(err, &ca):
		slog.WarnContext(r.Context(), "a CA failed", "method", r.Method, "path", r.URL.Path, "error", err)
		if ca.Unavailable {
			return apierr.New(http.StatusServiceUnavailable, "ca_unavailable", ca.Text)
		}
		return apierr.New(http.StatusBadGateway, "ca_failed", ca.Text)
	}
	slog.ErrorContext(r.Context(), "API request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	return apierr.ErrInternal
}

// id reads a UUID from the path.
func (c *call) id(param string) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(c.Request, param))
	if err != nil {
		return id, apierr.New(http.StatusBadRequest, "invalid", param+" is not a UUID")
	}
	return id, nil
}

// decode reads the JSON body over v, so fields that are not sent keep their value.
func (c *call) decode(v any) error {
	return decodeJSON(c.Body, v, "")
}

// decodeJSON is [call.decode] for any JSON. field is what the JSON belongs to, for messages.
func decodeJSON(r io.Reader, v any, field string) error {
	if field != "" {
		field += "."
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if err = dec.Decode(&struct{}{}); errors.Is(err, io.EOF) {
			return nil
		}
	}
	var wrongType *json.UnmarshalTypeError
	msg := "invalid JSON"
	switch known := bodyError(err); {
	case known != err: //nolint:errorlint // whether it was translated
		return known
	case errors.As(err, &wrongType) && wrongType.Field != "":
		msg = field + wrongType.Field + " has the wrong type"
	case err != nil && strings.HasPrefix(err.Error(), "json: unknown field "):
		msg = strings.Replace(strings.TrimPrefix(err.Error(), "json: "), `"`, `"`+field, 1)
	}
	return apierr.New(http.StatusBadRequest, "invalid", msg)
}

// bodyError translates an error from reading a request body.
func bodyError(err error) error {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return apierr.New(http.StatusRequestEntityTooLarge, "too_large", "the request body is too large")
	case errors.Is(err, os.ErrDeadlineExceeded):
		return apierr.New(http.StatusRequestTimeout, "timeout", "the request body took too long to arrive")
	}
	return err
}

func (c *call) json(status int, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.w.Header().Set("Content-Type", "application/json")
	c.w.WriteHeader(status)
	_, _ = c.w.Write(append(b, '\n')) // #nosec G705 -- JSON
	return nil
}

func (c *call) noContent() error {
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

// pem sends PEM text that must not be cached.
func (c *call) pem(b []byte) error {
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = c.w.Write(b) // #nosec G705 -- plain text
	return nil
}

// audit records a change in the caller's tenant.
func (h *Handlers) audit(c *call, action domain.AuditAction, resource, id string, details map[string]string) error {
	return h.auditIn(c, c.caller.TenantID, action, resource, id, details)
}

// auditIn records a change in any tenant. After an interruption, the next attempt at the request must record it again,
// since it cannot know whether it was. Then there is still one entry.
func (h *Handlers) auditIn(c *call, tenant domain.TenantID, action domain.AuditAction, resource, id string, details map[string]string) error {
	ev := domain.AuditEvent{Actor: c.caller.Actor, Action: action, ResourceType: resource, ResourceID: id, Details: details}
	if a := c.attempt; a != nil && (a.found || !a.Resumed) { // otherwise the object was deleted and made again
		ev.ID = domain.AuditEventID(a.ID, string(action)+" "+resource+" "+id)
	}
	return h.Audit.Log(c.Context(), tenant, ev)
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func formatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := formatTime(*t)
	return &s
}

func mapSlice[T, U any](in []T, f func(T) U) []U {
	out := make([]U, 0, len(in))
	for _, v := range in {
		out = append(out, f(v))
	}
	return out
}

// apiVersion grows with every addition to the API.
const apiVersion = "1.0"

func getVersion(c *call) error {
	return c.json(http.StatusOK, struct {
		Version    string `json:"version"`
		APIVersion string `json:"api_version"`
	}{version.Version, apiVersion})
}

type statsResponse struct {
	GeneratedAt    string                             `json:"generated_at"`
	Total          int64                              `json:"total"`
	Breakdowns     []domain.CertificateStatsBreakdown `json:"breakdowns"`
	ByStatus       map[string]int64                   `json:"by_status"`
	ByProviderKind map[string]int64                   `json:"by_provider_kind"`
}

func (h *Handlers) getStats(c *call) error {
	snap, err := c.store.CertificateStats(c.Context())
	if err != nil {
		return err
	}
	byStatus := make(map[string]int64)
	byProv := make(map[string]int64)
	for _, b := range snap.Breakdowns {
		byStatus[b.Status] += b.Count
		byProv[b.ProviderKind] += b.Count
	}
	return c.json(http.StatusOK, statsResponse{
		GeneratedAt:    formatTime(snap.GeneratedAt),
		Total:          snap.Total,
		Breakdowns:     snap.Breakdowns,
		ByStatus:       byStatus,
		ByProviderKind: byProv,
	})
}
