package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"math/big"
	"slices"
	"testing"
)

func TestCheckKeyStrength(t *testing.T) {
	rsaKey := func(bits uint) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), bits-1), E: 65537}
	}
	for name, c := range map[string]struct {
		key      crypto.PublicKey
		accepted []string
	}{
		"rsa 2048": {rsaKey(2048), []string{"rsa2048"}},
		"rsa 3071": {rsaKey(3071), []string{"rsa2048"}},
		"rsa 3072": {rsaKey(3072), []string{"rsa2048", "ec256"}},
		"rsa 7680": {rsaKey(7680), []string{"rsa2048", "ec256", "ec384"}},
		"p256":     {&ecdsa.PublicKey{Curve: elliptic.P256()}, []string{"rsa2048", "ec256"}},
		"ed25519":  {ed25519.PublicKey{}, []string{"rsa2048", "ec256"}},
		"p384":     {&ecdsa.PublicKey{Curve: elliptic.P384()}, []string{"rsa2048", "ec256", "ec384"}},
		"p521":     {&ecdsa.PublicKey{Curve: elliptic.P521()}, []string{"rsa2048", "ec256", "ec384"}},
	} {
		for _, keyType := range []string{"rsa2048", "ec256", "ec384"} {
			if err := CheckKeyStrength(c.key, keyType); (err == nil) != slices.Contains(c.accepted, keyType) {
				t.Errorf("%s for %s: %v", name, keyType, err)
			}
		}
	}
}
