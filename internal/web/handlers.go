// Package web serves the pages for people. They work without JavaScript; htmx adds live search and progress.
//
// The pages have no rules of their own. What they change, and nearly all they show, goes through the JSON API
// inside this process, as the signed-in user: see [call.api]. So validation, permissions, tenants, the audit
// log and the treatment of secrets are the same for both.
package web

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/a-h/templ"
	"github.com/alexedwards/scs/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/api/apierr"
	"github.com/bab3l/cert-herder/internal/apiauth"
	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
)

// Handlers serves the web interface.
type Handlers struct {
	// API is the router of the JSON API, without its check of API keys.
	API    http.Handler
	Stores port.Stores
	Audit  *audit.Logger
	// Session is nil if no login is needed.
	Session  *scs.SessionManager
	AuthCfg  config.AuthConfig
	AuthOpts []auth.MiddlewareOption
	// Limiter restricts failed logins; nil means no limit.
	Limiter *auth.LoginLimiter
	// PublicURL is the address that people use. Requests from its own pages are accepted even if a proxy
	// changes the Host header.
	PublicURL string
	// RenewalLead is how long before expiry to renew when nothing else says so.
	RenewalLead time.Duration
}

const (
	maxForm = 1 << 20
	// maxFiles is what fits in the API's limit once it is written as base64.
	maxFiles = 5 << 20
)

type route struct {
	method, path string
	perm         apiauth.Permission
	handle       func(*call) error
}

// call is one request of a signed-in user who may make it.
type call struct {
	*http.Request
	h   *Handlers
	w   http.ResponseWriter
	who domain.Principal
	now time.Time
}

// Mount adds all pages to r.
func (h *Handlers) Mount(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(secureHeaders, h.sameOriginOnly())
		if h.AuthCfg.Mode == "disabled" {
			r.Use(h.knownHostOnly())
		}
		r.Get("/web/static/{file}", serveStatic)
		r.Group(func(r chi.Router) {
			r.Use(noStore)
			if h.Session != nil {
				r.Use(h.Session.LoadAndSave)
				r.Post("/web/logout", h.LogoutPOST)
			}
			r.Get("/web/login", h.LoginGET)
			r.Post("/web/login", h.LoginPOST)
			r.Group(func(r chi.Router) {
				back := auth.WithFormPage(func(req *http.Request) string { return formPage(r, req) })
				r.Use(auth.WebSessionMiddleware(h.AuthCfg, h.Session, append(slices.Clip(h.AuthOpts), back)...))
				for _, rt := range h.routes() {
					r.Method(rt.method, rt.path, h.serve(rt))
				}
			})
		})
	})
}

// formPage returns the page with the form that r sends: the one it came from, if that can be opened again, else
// the one at the same address.
func formPage(routes chi.Routes, r *http.Request) string {
	isPage := func(path string) bool { return path != "" && routes.Match(chi.NewRouteContext(), http.MethodGet, path) }
	if from, err := url.Parse(r.Referer()); err == nil && isPage(from.Path) {
		return from.RequestURI()
	}
	switch {
	case r.URL.Path == "/web/certificates": // after a refused form, the address of the new one
		return "/web/certificates/new"
	case isPage(r.URL.Path):
		return r.URL.Path
	}
	return "/"
}

func (h *Handlers) routes() []route {
	const (
		cert    = "/web/certificates/{id}"
		version = cert + "/versions/{version_id}"
	)
	list := []route{
		{"GET", "/", apiauth.InventoryRead, overviewPage},

		{"GET", "/web/certificates/new", apiauth.CertificatesWrite, newCertificatePage},
		{"POST", "/web/certificates", apiauth.CertificatesWrite, createCertificate},
		{"GET", "/web/certificates/import", apiauth.CertificatesWrite, importPage},
		{"POST", "/web/certificates/import", apiauth.CertificatesWrite, importFiles},
		{"GET", cert, apiauth.InventoryRead, certificatePage},
		{"POST", cert, apiauth.CertificatesWrite, updateCertificate},
		{"GET", cert + "/edit", apiauth.CertificatesWrite, editCertificatePage},
		{"GET", cert + "/issue", apiauth.CertificatesWrite, issueAgainPage},
		{"POST", cert + "/issue", apiauth.CertificatesWrite, issueCertificate},
		{"POST", cert + "/deliver", apiauth.CertificatesWrite, deliverCertificate},
		{"POST", cert + "/csr", apiauth.CertificatesWrite, createCSR},
		{"GET", cert + "/upload", apiauth.CertificatesWrite, uploadPage},
		{"POST", cert + "/upload", apiauth.CertificatesWrite, uploadVersion},
		{"GET", cert + "/delete", apiauth.CertificatesWrite, deleteCertificatePage},
		{"POST", cert + "/delete", apiauth.CertificatesWrite, deleteCertificate},
		{"GET", version + "/download", apiauth.CertificatesRead, downloadVersion},
		{"GET", version + "/private-key", apiauth.PrivateKeysRead, privateKeyPage},
		{"POST", version + "/private-key", apiauth.PrivateKeysRead, downloadPrivateKey},
		{"GET", version + "/bundle", apiauth.PrivateKeysRead, bundlePage},
		{"POST", version + "/bundle", apiauth.PrivateKeysRead, downloadBundle},
		{"GET", version + "/pfx", apiauth.PrivateKeysRead, pfxPage},
		{"POST", version + "/pfx", apiauth.PrivateKeysRead, downloadPFX},
		{"GET", version + "/revoke", apiauth.CertificatesWrite, revokePage},
		{"POST", version + "/revoke", apiauth.CertificatesWrite, revokeVersion},
		{"GET", cert + "/sign-csr", apiauth.CSRSign, signPage},
		{"POST", cert + "/sign-csr", apiauth.CSRSign, signCSR},

		{"GET", "/web/api-keys", apiauth.CredentialsManage, apiKeysPage},
		{"POST", "/web/api-keys", apiauth.CredentialsManage, createAPIKey},
		{"GET", "/web/api-keys/{id}/revoke", apiauth.CredentialsManage, revokeAPIKeyPage},
		{"POST", "/web/api-keys/{id}/revoke", apiauth.CredentialsManage, revokeAPIKey},

		{"GET", "/web/audit", apiauth.AuditRead, auditPage},
	}
	for _, k := range inventoryKinds {
		list = append(list, k.routes()...)
	}
	list = append(list, authorityRoutes()...)
	return list
}

func (h *Handlers) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := &call{Request: r, h: h, w: w, now: time.Now().UTC()}
		var err error
		if c.who, err = apiauth.Authorize(r.Context(), rt.perm); err == nil {
			if err = c.readForm(); err == nil {
				err = rt.handle(c)
			}
		}
		if err != nil {
			c.fail(err)
		}
	}
}

// readForm keeps uploaded files in memory: they can hold private keys, which must not reach a disk. For that,
// the whole body must fit into the memory given to ParseMultipartForm.
func (c *call) readForm() error {
	if c.Method != http.MethodPost {
		return nil
	}
	const limit = maxFiles + maxForm
	c.Body = http.MaxBytesReader(c.w, c.Body, limit)
	err := c.ParseMultipartForm(limit)
	if errors.Is(err, http.ErrNotMultipart) {
		err = nil // it was an ordinary form, which has been read
	}
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return apierr.New(http.StatusRequestEntityTooLarge, "too_large", "That is too much for one upload. Files may have 5 MB in total.")
	case errors.Is(err, os.ErrDeadlineExceeded):
		return apierr.New(http.StatusRequestTimeout, "timeout", "The form took too long to arrive. Try again.")
	case err != nil:
		return apierr.New(http.StatusBadRequest, "invalid", "The form could not be read. Go back and try again.")
	}
	return nil
}

func (c *call) store() port.TenantStore { return c.h.Stores.Tenant(c.who.TenantID) }

// may reports whether to offer something. Whether it is allowed is decided again when it is asked for.
func (c *call) may(p apiauth.Permission) bool {
	_, err := apiauth.Authorize(c.Context(), p)
	return err == nil
}

// id returns an ID from the path. Anything but a UUID cannot exist.
func (c *call) id(name string) (string, error) {
	id, err := uuid.Parse(chi.URLParam(c.Request, name))
	if err != nil {
		return "", apierr.ErrNotFound
	}
	return id.String(), nil
}

// render sends a page once it is complete, so that an error cannot leave half of one.
func (c *call) render(status int, page templ.Component) error {
	return render(c.w, c.Request, status, page)
}

func render(w http.ResponseWriter, r *http.Request, status int, page templ.Component) error {
	var b bytes.Buffer
	if err := page.Render(r.Context(), &b); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes()) // #nosec G705 -- templ escapes the page's data
	return nil
}

func (c *call) redirect(path string) error {
	http.Redirect(c.w, c.Request, path, http.StatusSeeOther)
	return nil
}

// done redirects to a page that then shows one of the notices.
func (c *call) done(path, notice string) error {
	return c.redirect(path + "?done=" + url.QueryEscape(notice))
}

// attachment sends a file to save.
func (c *call) attachment(name string, content []byte) error {
	return c.file(name, "application/x-pem-file", content)
}

func (c *call) file(name, contentType string, content []byte) error {
	c.w.Header().Set("Content-Type", contentType)
	c.w.Header().Set("Content-Disposition", `attachment; filename="`+fileName(name)+`"`)
	_, _ = c.w.Write(content) // #nosec G705 -- not HTML
	return nil
}

// fileName leaves only characters that are harmless in a header and on every system.
func fileName(s string) string {
	b := []byte(s)
	for i, ch := range b {
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '-' && (ch != '.' || i == 0) {
			b[i] = '_'
		}
	}
	return string(b)
}

// fail shows an error page.
func (c *call) fail(err error) {
	e := c.explain(err)
	if rerr := c.render(e.Status, errorPage(c.page(errorTitle(e.Status), ""), e)); rerr != nil {
		slog.ErrorContext(c.Context(), "render error page", "error", rerr)
		http.Error(c.w, "Internal error", http.StatusInternalServerError)
	}
}

// explain turns an error into one to show. Those that are not made for people may contain internal details,
// so they go to the log only.
func (c *call) explain(err error) *apierr.Error {
	var known *apierr.Error
	var invalid domain.InvalidError
	var ca port.CAError
	switch {
	case errors.As(err, &known):
	case errors.As(err, &invalid):
		known = apierr.New(http.StatusBadRequest, "invalid", invalid.Error())
	case errors.Is(err, port.ErrNotFound):
		known = apierr.ErrNotFound
	case errors.As(err, &ca):
		slog.ErrorContext(c.Context(), "a CA failed", "method", c.Method, "path", c.URL.Path, "error", err)
		status, code := http.StatusBadGateway, "ca_failed"
		if ca.Unavailable {
			status, code = http.StatusServiceUnavailable, "ca_unavailable"
		}
		known = apierr.New(status, code, ca.Text)
	default:
		slog.ErrorContext(c.Context(), "web request failed", "method", c.Method, "path", c.URL.Path, "error", err)
		known = apierr.ErrInternal
	}
	return apierr.New(known.Status, known.Code, plain(known))
}

func errorTitle(status int) string {
	switch status {
	case http.StatusNotFound:
		return "Not found"
	case http.StatusForbidden, http.StatusUnauthorized:
		return "Not allowed"
	case http.StatusInternalServerError:
		return "Something went wrong"
	}
	return "That did not work"
}
