package certimport

import (
	"bytes"
	"encoding/pem"
	"errors"
	"slices"
)

// Secrets in this package are held in closures. fmt, encoding/json and other
// reflection-based encoders can print a function's address at most, so a secret cannot
// leak through a struct that happens to contain it. A String method would not be
// enough: fmt ignores it on unexported fields.

// ErrNoPrivateKey is returned when no private key was found for a certificate, or when
// the report has been through an encoding, which drops keys.
var ErrNoPrivateKey = errors.New("no private key")

// Passwords is a set of passwords that is safe to print.
type Passwords struct {
	reveal func() []string
}

// NewPasswords returns the passwords to try. The empty password is always tried.
func NewPasswords(passwords ...string) Passwords {
	passwords = slices.Clone(passwords)
	return Passwords{reveal: func() []string { return passwords }}
}

func (p Passwords) all() []string {
	if p.reveal == nil {
		return nil
	}
	return p.reveal()
}

// Input is one uploaded file. It is safe to print.
type Input struct {
	name   string
	reveal func() []byte
}

// NewInput names data for the report. The data must not change until Parse returns.
func NewInput(name string, data []byte) Input {
	return Input{name: name, reveal: func() []byte { return data }}
}

func (i Input) bytes() []byte {
	if i.reveal == nil {
		return nil
	}
	return i.reveal()
}

// privateKey holds a PKCS#8 key.
type privateKey struct {
	reveal func() []byte
}

func newPrivateKey(pkcs8 []byte) privateKey {
	pkcs8 = bytes.Clone(pkcs8)
	return privateKey{reveal: func() []byte { return pkcs8 }}
}

func (k privateKey) pem() ([]byte, error) {
	if k.reveal == nil {
		return nil, ErrNoPrivateKey
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k.reveal()}), nil
}
