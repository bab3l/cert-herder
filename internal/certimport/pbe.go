package certimport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" // #nosec G502 -- needed to read existing files
	"crypto/pbkdf2"
	"crypto/sha1" // #nosec G505 -- needed to read existing files
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"hash"
	"unicode/utf16"
)

var (
	errMalformed     = errors.New("the encrypted data is damaged")
	errWrongPassword = errors.New("wrong password")
	errTooCostly     = errors.New("decryption would take too much computing time")
	errAlgorithm     = errors.New("the encryption algorithm is not supported")
)

var (
	oidPBES2       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidPBMAC1      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
	oidPKCS12PBE   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1}
	oidHMAC        = asn1.ObjectIdentifier{1, 2, 840, 113549, 2}
	oidDESEDE3CBC  = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAESPrefix   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1}
	oidSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA2Prefix  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2}
	oidRSAEncrypt  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidPKCS7Data   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7Crypt  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidPKCS12Bag   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1}
	oidX509CertBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
)

// child returns the last arc of oid when it is directly below parent, or else -1.
func child(oid, parent asn1.ObjectIdentifier) int {
	if len(oid) != len(parent)+1 || !oid[:len(parent)].Equal(parent) {
		return -1
	}
	return oid[len(parent)]
}

// password is one password in the two encodings in use.
type password struct {
	utf8 []byte
	bmp  []byte // UTF-16BE with a terminator, for the original PKCS#12 algorithms
}

// passwordCandidates puts the empty password first. PKCS#12 writers disagree on whether
// its terminator counts, so both forms are included.
func passwordCandidates(p Passwords) []password {
	out := []password{{bmp: []byte{0, 0}}, {}}
	for _, s := range p.all() {
		if s == "" {
			continue
		}
		var bmp []byte
		for _, u := range utf16.Encode([]rune(s + "\x00")) {
			bmp = append(bmp, byte(u>>8), byte(u)) // #nosec G115 -- splits a 16-bit unit
		}
		out = append(out, password{utf8: []byte(s), bmp: bmp})
	}
	return out
}

// kdfBudget is the hashing still allowed for one file.
type kdfBudget struct {
	ctx  context.Context
	left int64
}

func (b *kdfBudget) spend(iterations, size, hashSize int) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	if iterations < 1 {
		return errMalformed
	}
	blocks := int64((size + hashSize - 1) / hashSize)
	if int64(iterations) > b.left/blocks {
		return errTooCostly
	}
	b.left -= int64(iterations) * blocks
	return nil
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// decrypt opens data that was encrypted with a password.
func (b *kdfBudget) decrypt(alg pkix.AlgorithmIdentifier, data []byte, pw password) ([]byte, error) {
	var block cipher.Block
	var iv []byte
	var err error
	if alg.Algorithm.Equal(oidPBES2) {
		block, iv, err = b.pbes2(alg, pw)
	} else {
		block, iv, err = b.pkcs12PBE(alg, pw)
	}
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	if len(iv) != size || len(data) == 0 || len(data)%size != 0 {
		return nil, errMalformed
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > size || !bytes.HasSuffix(out, bytes.Repeat(out[len(out)-1:], pad)) {
		return nil, errWrongPassword
	}
	out = out[:len(out)-pad]
	// The padding of garbage looks right once in 256 times. All we decrypt is a SEQUENCE.
	var seq asn1.RawValue
	if err := unmarshal(out, &seq); err != nil || seq.Tag != asn1.TagSequence {
		return nil, errWrongPassword
	}
	return out, nil
}

func (b *kdfBudget) pbes2(alg pkix.AlgorithmIdentifier, pw password) (cipher.Block, []byte, error) {
	var params pbes2Params
	if err := unmarshal(alg.Parameters.FullBytes, &params); err != nil {
		return nil, nil, err
	}
	keyLen, newCipher := 0, aes.NewCipher
	switch child(params.Cipher.Algorithm, oidAESPrefix) {
	case 2:
		keyLen = 16
	case 22:
		keyLen = 24
	case 42:
		keyLen = 32
	default:
		if !params.Cipher.Algorithm.Equal(oidDESEDE3CBC) {
			return nil, nil, errAlgorithm
		}
		keyLen, newCipher = 24, des.NewTripleDESCipher
	}
	key, err := b.pbkdf2(params.KDF, pw, keyLen)
	if err != nil {
		return nil, nil, err
	}
	block, err := newCipher(key)
	return block, params.Cipher.Parameters.Bytes, err
}

// pbkdf2 derives a key of the given length, or of the length in the parameters if 0.
func (b *kdfBudget) pbkdf2(alg pkix.AlgorithmIdentifier, pw password, keyLen int) ([]byte, error) {
	if !alg.Algorithm.Equal(oidPBKDF2) {
		return nil, errAlgorithm
	}
	var params pbkdf2Params
	if err := unmarshal(alg.Parameters.FullBytes, &params); err != nil {
		return nil, err
	}
	if keyLen == 0 {
		keyLen = params.KeyLength
		if keyLen < 20 || keyLen > 64 { // RFC 9579: short keys would allow forgery
			return nil, errMalformed
		}
	}
	prf := sha1.New
	if params.PRF.Algorithm != nil {
		if prf = hmacHash(params.PRF.Algorithm); prf == nil {
			return nil, errAlgorithm
		}
	}
	if err := b.spend(params.Iterations, keyLen, prf().Size()); err != nil {
		return nil, err
	}
	return pbkdf2.Key(prf, string(pw.utf8), params.Salt, params.Iterations, keyLen)
}

func hmacHash(oid asn1.ObjectIdentifier) func() hash.Hash {
	switch child(oid, oidHMAC) {
	case 7:
		return sha1.New
	case 9:
		return sha256.New
	case 10:
		return sha512.New384
	case 11:
		return sha512.New
	}
	return nil
}

func digestHash(oid asn1.ObjectIdentifier) func() hash.Hash {
	if oid.Equal(oidSHA1) {
		return sha1.New
	}
	switch child(oid, oidSHA2Prefix) {
	case 1:
		return sha256.New
	case 2:
		return sha512.New384
	case 3:
		return sha512.New
	}
	return nil
}

// pkcs12PBE handles the original algorithms of RFC 7292, appendix C.
func (b *kdfBudget) pkcs12PBE(alg pkix.AlgorithmIdentifier, pw password) (cipher.Block, []byte, error) {
	var keyLen int
	kind := child(alg.Algorithm, oidPKCS12PBE)
	switch kind {
	case 3: // 3DES
		keyLen = 24
	case 4: // 3DES with two keys
		keyLen = 16
	case 5: // RC2-128
		keyLen = 16
	case 6: // RC2-40
		keyLen = 5
	default:
		return nil, nil, errAlgorithm
	}
	var params pbeParams
	if err := unmarshal(alg.Parameters.FullBytes, &params); err != nil {
		return nil, nil, err
	}
	key, err := b.pkcs12KDF(sha1.New, params, pw, 1, keyLen)
	if err != nil {
		return nil, nil, err
	}
	iv, err := b.pkcs12KDF(sha1.New, params, pw, 2, 8)
	if err != nil {
		return nil, nil, err
	}
	if kind >= 5 {
		return newRC2(key), iv, nil
	}
	if kind == 4 {
		key = append(key, key[:8]...)
	}
	block, err := des.NewTripleDESCipher(key) // #nosec G405 -- needed to read existing files
	return block, iv, err
}

// pkcs12KDF is the key derivation of RFC 7292, appendix B.2.
func (b *kdfBudget) pkcs12KDF(newHash func() hash.Hash, params pbeParams, pw password, id byte, size int) ([]byte, error) {
	h := newHash()
	if err := b.spend(params.Iterations, size, h.Size()); err != nil {
		return nil, err
	}
	v := h.BlockSize()
	diversifier := bytes.Repeat([]byte{id}, v)
	input := append(repeatToMultiple(params.Salt, v), repeatToMultiple(pw.bmp, v)...)
	var out []byte
	for {
		h.Reset()
		h.Write(diversifier)
		h.Write(input)
		a := h.Sum(nil)
		for range params.Iterations - 1 {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		out = append(out, a...)
		if len(out) >= size {
			return out[:size], nil
		}
		// Add a (repeated to v bytes) plus one to each v-byte block of the input.
		for start := 0; start < len(input); start += v {
			carry := 1
			for i := v - 1; i >= 0; i-- {
				carry += int(input[start+i]) + int(a[i%len(a)])
				input[start+i] = byte(carry) // #nosec G115 -- keeps the low byte
				carry >>= 8
			}
		}
	}
}

func repeatToMultiple(b []byte, v int) []byte {
	if len(b) == 0 {
		return nil
	}
	size := (len(b) + v - 1) / v * v
	return bytes.Repeat(b, size/len(b)+1)[:size]
}

// unmarshal parses exactly one DER value. The cause is dropped because it is of no use
// to a person and could quote the input.
func unmarshal(der []byte, out any) error {
	if rest, err := asn1.Unmarshal(der, out); err != nil || len(rest) != 0 {
		return errMalformed
	}
	return nil
}
