package apikey

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

const prefix = "ch_"

// Generate creates a new random API key: ch_<keyID>.<secret> (secret is verified with bcrypt).
func Generate() (fullKey string, keyID string, secret string, err error) {
	var kid [6]byte
	if _, err = rand.Read(kid[:]); err != nil {
		return "", "", "", err
	}
	keyID = hex.EncodeToString(kid[:])
	var sec [32]byte
	if _, err = rand.Read(sec[:]); err != nil {
		return "", "", "", err
	}
	secret = base64.RawURLEncoding.EncodeToString(sec[:])
	return prefix + keyID + "." + secret, keyID, secret, nil
}

// Prefix returns the public part of a full key, to which a secret can be added.
func Prefix(fullKey string) string {
	public, _, _ := strings.Cut(fullKey, ".")
	return public + "."
}

// Parse splits a full key into keyID and secret. ok is false if malformed.
func Parse(fullKey string) (keyID, secret string, ok bool) {
	fullKey = strings.TrimSpace(fullKey)
	if !strings.HasPrefix(fullKey, prefix) {
		return "", "", false
	}
	rest := fullKey[len(prefix):]
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot >= len(rest)-1 {
		return "", "", false
	}
	keyID, secret = rest[:dot], rest[dot+1:]
	if keyID == "" || secret == "" {
		return "", "", false
	}
	return keyID, secret, true
}

// cost returns the bcrypt cost. Tests make many requests, and bcrypt is very slow with the race detector.
func cost() int {
	if testing.Testing() {
		return bcrypt.MinCost
	}
	return bcrypt.DefaultCost
}

// HashSecret returns a bcrypt hash of the secret portion.
func HashSecret(secret string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(secret), cost())
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SecretMatches compares the secret to a bcrypt hash.
func SecretMatches(hash, secret string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(secret)) == nil
}
