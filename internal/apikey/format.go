package apikey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sync/singleflight"

	"github.com/bab3l/cert-herder/internal/bcryptgate"
)

const prefix = "ch_"

// Generate creates a new random API key: ch_<keyID>.<secret>.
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

const (
	sha256Prefix = "sha256:"
	// minRandom is the length of 256 random bits, and the shortest secret that the API accepts.
	minRandom = 43
)

// HashSecret returns what to store of the secret portion. One round of SHA-256 is enough only because these secrets
// are 256 random bits, or are required to be random with at least 43 characters, so that nobody can find one by
// trying. A shorter one, which only CERT_HERDER_API_BOOTSTRAP_JSON can set, may be guessable and gets bcrypt.
func HashSecret(secret string) (string, error) {
	if len(secret) >= minRandom {
		return fastHash(secret), nil
	}
	b, err := bcrypt.GenerateFromPassword([]byte(secret), cost())
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fastHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return sha256Prefix + hex.EncodeToString(sum[:])
}

// maxBcrypt is how much of a secret bcrypt looks at, in bytes. It refuses to make a hash of a longer one, but takes one
// that only begins like the right one for the same.
const maxBcrypt = 72

// SecretMatches compares the secret of the key keyID to its hash. An empty hash, for a key that does not exist, takes as
// long as one from [HashSecret] and never matches. The error is [bcryptgate.ErrBusy] if too many are being compared.
func SecretMatches(ctx context.Context, keyID, hash, secret string) (bool, error) {
	fast := fastHash(secret)
	if hash == "" || strings.HasPrefix(hash, sha256Prefix) {
		return subtle.ConstantTimeCompare([]byte(hash), []byte(fast)) == 1, nil
	}
	if len(secret) > maxBcrypt {
		return false, nil
	}
	if proven.has(hash, fast) {
		return true, nil
	}
	// A client may begin with many requests at once, which share one comparison. So it must not end with one of them.
	result := checks.DoChan(hash+fast, func() (any, error) {
		ok, err := bcryptgate.Keys.Matches(context.WithoutCancel(ctx), keyID, hash, secret)
		if ok {
			proven.add(hash, fast)
		}
		return ok, err
	})
	select {
	case r := <-result:
		return r.Val.(bool), r.Err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

var checks singleflight.Group

// proven remembers the secrets that matched a bcrypt hash, by their fast hash and only in memory. So a key that is in
// use keeps working while others try to guess it.
var proven = matches{m: map[string]string{}}

type matches struct {
	sync.Mutex
	m map[string]string
}

func (p *matches) has(hash, fast string) bool {
	p.Lock()
	defer p.Unlock()
	return subtle.ConstantTimeCompare([]byte(p.m[hash]), []byte(fast)) == 1
}

func (p *matches) add(hash, fast string) {
	p.Lock()
	defer p.Unlock()
	if len(p.m) >= 1000 {
		clear(p.m)
	}
	p.m[hash] = fast
}

// Outdated reports whether [HashSecret] would now make another kind of hash for the secret. Versions up to 0.3
// used bcrypt for all.
func Outdated(hash, secret string) bool {
	return len(secret) >= minRandom && !strings.HasPrefix(hash, sha256Prefix)
}
