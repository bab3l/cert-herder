package vaultclient

import (
	"errors"
	"fmt"
	"net/http"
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
