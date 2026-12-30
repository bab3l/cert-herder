package web

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/bab3l/cert-herder/internal/audit"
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
		slog.WarnContext(r.Context(), "refused a request from another site", "path", audit.Text(r.URL.Path))
		http.Error(w, "This request came from another website, so nothing was done. "+
			"If you sent it from here, CERT_HERDER_PUBLIC_URL does not match the address in your browser.", http.StatusForbidden)
	}))
	return p.Handler
}

// knownHostOnly is for pages without a login. Another website can give its own name the address of this service,
// and to the browser its pages and ours are then the same site. Only the name shows the difference.
func (h *Handlers) knownHostOnly() func(http.Handler) http.Handler {
	public := ""
	if u, err := url.Parse(h.PublicURL); err == nil {
		public = strings.ToLower(u.Hostname())
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := strings.ToLower(hostName(r.Host))
			ip, err := netip.ParseAddr(host)
			if host != "localhost" && (err != nil || !ip.Unmap().IsLoopback()) && (public == "" || host != public) {
				slog.WarnContext(r.Context(), "refused a request for a name that is not the public URL's", "path", audit.Text(r.URL.Path))
				http.Error(w, "Login is turned off, so these pages answer only on this computer and at the address in CERT_HERDER_PUBLIC_URL.",
					http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// hostName removes the port, and the brackets of an IPv6 address.
func hostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}
