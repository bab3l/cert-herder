package crypto

import (
	"encoding/json"
	"errors"
	"strings"
)

// ACMEAccountBlob is JSON stored (optionally encrypted) for ACME account registration state.
type ACMEAccountBlob struct {
	PrivateKeyPEM   string `json:"private_key_pem"`
	RegistrationURI string `json:"registration_uri,omitempty"`
}

// MarshalACMEAccountBlob encodes key material and optional registration URI.
func MarshalACMEAccountBlob(privateKeyPEM, registrationURI string) ([]byte, error) {
	return json.Marshal(ACMEAccountBlob{
		PrivateKeyPEM:   privateKeyPEM,
		RegistrationURI: registrationURI,
	})
}

// UnmarshalACMEAccountBlob decodes JSON; if input is not JSON, treats the whole buffer as PEM.
func UnmarshalACMEAccountBlob(data []byte) (ACMEAccountBlob, error) {
	var b ACMEAccountBlob
	if err := json.Unmarshal(data, &b); err == nil && strings.TrimSpace(b.PrivateKeyPEM) != "" {
		return b, nil
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return ACMEAccountBlob{}, errors.New("empty account blob")
	}
	return ACMEAccountBlob{PrivateKeyPEM: s}, nil
}
