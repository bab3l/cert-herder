// Package keystore encrypts private keys at rest. A master key, held outside the database, wraps
// data keys stored in the database; data keys encrypt the individual values.
package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	keySize = 32
	// valuePrefix marks encrypted values: enc:v1:<data key id>:<base64 of nonce and ciphertext>.
	valuePrefix = "enc:v1:"
)

// ErrWrongMasterKey means the data key in the database was wrapped by a different master key.
var ErrWrongMasterKey = errors.New("master key does not match the one this database was encrypted with")

// MasterKey wraps data keys.
type MasterKey struct {
	aead cipher.AEAD
	id   string
}

// GenerateMasterKey returns a new random master key in the form ParseMasterKey accepts.
func GenerateMasterKey() (string, error) {
	k, err := randomBytes(keySize)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k), nil
}

// ParseMasterKey reads a base64-encoded 32-byte key.
func ParseMasterKey(s string) (*MasterKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != keySize {
		// The underlying error could quote part of the key.
		return nil, fmt.Errorf("master key must be %d bytes in base64; create one with: cert-herder generate-master-key", keySize)
	}
	aead, err := newAEAD(raw)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("cert-herder master key id:"), raw...))
	return &MasterKey{aead: aead, id: hex.EncodeToString(sum[:8])}, nil
}

// ID identifies the key without revealing it.
func (m *MasterKey) ID() string { return m.id }

// NewWrappedDataKey creates a data key and returns it encrypted.
func (m *MasterKey) NewWrappedDataKey(dataKeyID string) (string, error) {
	k, err := randomBytes(keySize)
	if err != nil {
		return "", err
	}
	return seal(m.aead, k, "data-key:"+dataKeyID)
}

// Rewrap returns a data key that m has wrapped, wrapped by another master key instead.
func (m *MasterKey) Rewrap(dataKeyID, wrapped string, to *MasterKey) (string, error) {
	raw, err := open(m.aead, wrapped, "data-key:"+dataKeyID)
	if err != nil {
		return "", ErrWrongMasterKey
	}
	return seal(to.aead, raw, "data-key:"+dataKeyID)
}

// Sealer encrypts and decrypts values with one active data key.
type Sealer struct {
	id   string
	aead cipher.AEAD
}

// NewSealer unwraps a data key created by NewWrappedDataKey.
func (m *MasterKey) NewSealer(dataKeyID, wrapped string) (*Sealer, error) {
	raw, err := open(m.aead, wrapped, "data-key:"+dataKeyID)
	if err != nil {
		return nil, ErrWrongMasterKey
	}
	aead, err := newAEAD(raw)
	if err != nil {
		return nil, err
	}
	return &Sealer{id: dataKeyID, aead: aead}, nil
}

// IsSealed reports whether a stored value is encrypted.
func IsSealed(stored string) bool { return strings.HasPrefix(stored, valuePrefix) }

// Seal encrypts a value. The label must identify where the value is stored; Open fails when it
// differs, so a value copied to another row cannot be used there.
func (s *Sealer) Seal(plaintext []byte, label string) (string, error) {
	ct, err := seal(s.aead, plaintext, label)
	if err != nil {
		return "", err
	}
	return valuePrefix + s.id + ":" + ct, nil
}

// Open decrypts a value written by Seal.
func (s *Sealer) Open(stored, label string) ([]byte, error) {
	id, ct, ok := strings.Cut(strings.TrimPrefix(stored, valuePrefix), ":")
	if !IsSealed(stored) || !ok {
		return nil, errors.New("not an encrypted value")
	}
	if id != s.id {
		return nil, fmt.Errorf("value was encrypted with unknown data key %q", id)
	}
	pt, err := open(s.aead, ct, label)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", label, err)
	}
	return pt, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(a cipher.AEAD, plaintext []byte, label string) (string, error) {
	nonce, err := randomBytes(a.NonceSize())
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, plaintext, []byte(label))), nil
}

func open(a cipher.AEAD, encoded, label string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(b) < a.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(label))
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}
