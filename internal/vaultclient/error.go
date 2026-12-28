package vaultclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/cert-herder/cert-herder/internal/port"
)

// ErrLogin means that Vault did not accept the client's own credentials: the login was refused, or
// a fixed token is no longer valid. It does not wrap [port.ErrRejected], because the same request
// succeeds once the credentials are replaced or the role is repaired.
var ErrLogin = errors.New("vault login failed")

// loginError wraps [ErrLogin] only. The cause is reduced to text, so that callers do not mistake
// its status for an answer about the path they asked for.
func loginError(cause error) error {
	return fmt.Errorf("%w: %s", ErrLogin, cause.Error())
}

// Error is an error response from Vault. It wraps [port.ErrRejected] if repeating the request
// cannot help.
type Error struct {
	Status int
	Method string
	Path   string
	// Messages come from the server, with credentials removed.
	Messages []string
	// FromVault says that the body had Vault's form, so it is not the page of a proxy.
	FromVault bool
	// raw is only for Has: removing a short credential can garble a message.
	raw []string
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("vault %s %s: status %d", e.Method, e.Path, e.Status)
	if len(e.Messages) > 0 {
		msg += ": " + strings.Join(e.Messages, "; ")
	}
	return msg
}

func (e *Error) Unwrap() error {
	if e.Status < 400 || e.Status > 499 {
		return nil
	}
	switch e.Status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusPreconditionFailed: // a replica that has not caught up yet
		return nil
	}
	// A KV mount answers 400 for a moment while it is converted to version 2.
	if e.Has("Upgrading from non-versioned") {
		return nil
	}
	return port.ErrRejected
}

// Has reports whether one of the server's messages contains text.
func (e *Error) Has(text string) bool {
	for _, m := range e.raw {
		if strings.Contains(m, text) {
			return true
		}
	}
	return false
}

func isForbidden(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusForbidden
}

// Unavailable reports whether err is a fault of the server or the way to it, so that the same request may
// work later.
func Unavailable(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.Status >= 500 || e.Status == http.StatusTooManyRequests || e.Status == http.StatusRequestTimeout
	}
	var u *url.Error
	return Down(err) || errors.As(err, &u)
}

// Down reports whether err means that no request to the server can work at the moment: it was not reached,
// did not answer in time, or is sealed. Rejecting its certificate is a matter of the client's settings.
func Down(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.Status == http.StatusServiceUnavailable
	}
	var n net.Error
	if (errors.As(err, &n) && n.Timeout()) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var cert *tls.CertificateVerificationError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	var u *url.Error
	return errors.As(err, &u) && !errors.As(err, &cert) && !errors.As(err, &alert) && !errors.As(err, &record)
}

// notSentError means that there was no connection to send the request on.
type notSentError struct{ error }

func (e notSentError) Unwrap() error { return e.error }

// Unprocessed reports whether err shows that Vault did not carry out the request. After a timeout, for example, or an
// error from a proxy, it may have.
func Unprocessed(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		// The last is what a standby server says while there is no active one.
		return e.Status < 400 || e.Has("is sealed") || e.Has("local node not active") ||
			e.Status == http.StatusTooManyRequests && e.Has("quota exceeded")
	}
	var n notSentError
	return errors.As(err, &n)
}

// briefError shortens the text of an error that quotes the server, such as the names in its certificate.
type briefError struct{ error }

func brief(err error) error {
	if len(err.Error()) <= maxErrorLen {
		return err
	}
	return briefError{err}
}

func (e briefError) Error() string {
	return strings.ToValidUTF8(e.error.Error()[:maxErrorLen], "") + "..."
}
func (e briefError) Unwrap() error { return e.error }
