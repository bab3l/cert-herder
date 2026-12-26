// Package apierr defines the one form in which the JSON API reports errors.
package apierr

import (
	"encoding/json"
	"net/http"
)

// Error is a failure whose message is safe to show to the caller.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// New returns an error to report with the given HTTP status.
func New(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}

var (
	ErrUnauthenticated = New(http.StatusUnauthorized, "unauthenticated", "missing or invalid API key")
	ErrForbidden       = New(http.StatusForbidden, "forbidden", "this credential does not permit that")
	ErrNotFound        = New(http.StatusNotFound, "not_found", "not found")
	ErrInternal        = New(http.StatusInternalServerError, "internal", "internal error")
)

// Write sends the error as {"error": {"code": ..., "message": ...}}.
func Write(w http.ResponseWriter, e *Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]*Error{"error": e})
}
