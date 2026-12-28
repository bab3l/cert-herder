package app

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/port"
)

func newCA(cfg config.Config, data interface {
	port.Stores
	port.CRLSource
},
) *ca.Service {
	return &ca.Service{Stores: data, CRLs: data, PublicURL: cfg.PublicURL, Clock: clock.Real{}}
}

// serveCRL gives a CRL to anybody who knows its name, which is random and is in the certificates.
func serveCRL(find func(context.Context, string) ([]byte, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutSuffix(chi.URLParam(r, "name"), ".crl")
		if !ok {
			http.NotFound(w, r)
			return
		}
		der, err := find(r.Context(), id)
		if err != nil {
			slog.ErrorContext(r.Context(), "read a CRL", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if der == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Header().Set("Content-Length", strconv.Itoa(len(der)))
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = w.Write(der) // #nosec G705 -- not shown by browsers
	}
}
