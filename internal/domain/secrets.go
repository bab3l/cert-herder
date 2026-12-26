package domain

import (
	"errors"
	"log/slog"
)

// Secrets holds the secret settings of an issuer or destination by name. It never prints or
// marshals its values; the store encrypts them and the API reports only which are set.
type Secrets map[string]string

const redacted = "[redacted]"

func (Secrets) String() string       { return redacted }
func (Secrets) GoString() string     { return redacted }
func (Secrets) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON fails, so that secrets cannot be put in a response by mistake.
func (Secrets) MarshalJSON() ([]byte, error) { return nil, errors.New("secrets cannot be marshalled") }

// checkSecrets reports names other than the allowed ones.
func checkSecrets(s Secrets, allowed ...string) error {
	n := 0
	for _, k := range allowed {
		if _, ok := s[k]; ok {
			n++
		}
	}
	if n != len(s) {
		return invalidf("secrets may contain only %q", allowed)
	}
	for _, v := range s {
		if len(v) > maxText {
			return invalidf("secret too long")
		}
	}
	return nil
}
