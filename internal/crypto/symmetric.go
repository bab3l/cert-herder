package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

// EncryptPassphrase encrypts plaintext with AES-256-GCM using a key derived from passphrase (SHA-256).
// If passphrase is empty, returns plaintext unchanged (development only).
func EncryptPassphrase(passphrase string, plaintext []byte) ([]byte, error) {
	if passphrase == "" {
		return plaintext, nil
	}
	key := sha256.Sum256([]byte(passphrase))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return append(nonce, gcm.Seal(nil, nonce, plaintext, nil)...), nil
}

// DecryptPassphrase reverses EncryptPassphrase. Empty passphrase expects cleartext input.
func DecryptPassphrase(passphrase string, ciphertext []byte) ([]byte, error) {
	if passphrase == "" {
		return ciphertext, nil
	}
	key := sha256.Sum256([]byte(passphrase))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := ciphertext[:ns], ciphertext[ns:]
	return gcm.Open(nil, nonce, ct, nil)
}
