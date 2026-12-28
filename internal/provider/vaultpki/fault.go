package vaultpki

import (
	"crypto/tls"
	"errors"
	"net/http"

	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// fault makes a [port.CAError] of an error that is due to Vault or the way to it. Others, such as those of the
// database, stay as they are.
func fault(err error) error {
	var e *vaultclient.Error
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, vaultclient.ErrLogin):
		return port.CAError{Text: "the CA's server refused cert-herder's login; check the issuer's credentials", Err: err}
	case errors.As(err, &e) && e.Status == http.StatusServiceUnavailable:
		return port.CAError{Unavailable: true, Text: "the CA's server is sealed or not available; try again later", Err: err}
	case errors.As(err, &e) && vaultclient.Unavailable(err) && e.Status < 500:
		return port.CAError{Unavailable: true, Text: "the CA's server is busy; try again later", Err: err}
	case errors.As(err, &e):
		return port.CAError{Text: "the CA's server failed", Err: err}
	case errors.As(err, &cert):
		return port.CAError{Text: "the TLS certificate of the CA's server is not trusted; check the issuer's ca_pem", Err: err}
	case errors.Is(err, errPaused), vaultclient.Unavailable(err):
		return port.CAError{Unavailable: true, Text: "the CA's server cannot be reached; try again later", Err: err}
	}
	return err
}
