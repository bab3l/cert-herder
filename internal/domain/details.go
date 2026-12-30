package domain

import (
	"slices"
	"strings"
)

const detailsMark = "\nDetails: "

type detailedError struct {
	text string
	err  error
}

func (e detailedError) Error() string { return e.text + detailsMark + e.err.Error() }
func (e detailedError) Unwrap() error { return e.err }

// WithDetails returns err with a text for everybody. What err says itself is for administrators and the log, as it
// can tell what is in the server's network.
func WithDetails(text string, err error) error { return detailedError{text, err} }

// connectionErrors are parts of what Go and lego say about failed connections. Versions before [WithDetails] stored
// that without a mark.
var connectionErrors = []string{
	"dial tcp", "read tcp", "write tcp", "lookup ", "tls: ", ": EOF", "unexpected EOF", "http: ", "HTTPS is required",
	"invalid character", "cannot unmarshal", "proper nonce", "context deadline exceeded",
}

// WithoutDetails removes what [WithDetails] added, and all that follows, from an error's text. It replaces a text without
// a mark that tells how a connection failed, unless that is what a CA says about its own.
func WithoutDetails(s string) string {
	s, _, marked := strings.Cut(s, detailsMark)
	if !marked && !strings.Contains(s, "urn:ietf:params:acme:error:") &&
		slices.ContainsFunc(connectionErrors, func(part string) bool { return strings.Contains(s, part) }) {
		return "a connection failed; an administrator can see why"
	}
	return s
}
