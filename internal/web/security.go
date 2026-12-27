package web

import (
	"log/slog"
	"net/http"
	"net/url"
)

const contentPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY") // for browsers that do not know frame-ancestors
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// sameOriginOnly refuses requests that change something and come from another site's page.
func (h *Handlers) sameOriginOnly() func(http.Handler) http.Handler {
	p := http.NewCrossOriginProtection()
	if u, err := url.Parse(h.PublicURL); err == nil && u.Host != "" {
		if err := p.AddTrustedOrigin(u.Scheme + "://" + u.Host); err != nil {
			slog.Warn("the public URL is not a usable origin", "error", err)
		}
	}
	p.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.WarnContext(r.Context(), "refused a request from another site", "path", r.URL.Path)
		http.Error(w, "This request came from another website, so nothing was done. "+
			"If you sent it from here, CERT_HERDER_PUBLIC_URL does not match the address in your browser.", http.StatusForbidden)
	}))
	return p.Handler
}
