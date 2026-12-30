package certimport

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"
)

// go-pkcs12 does all decryption. The types here only read the parts of a PKCS#12 file
// (RFC 7292) that are not encrypted, to learn what opening it would cost.

var (
	oidData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncrypted = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidShrouded  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidPBES2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBMAC1    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
)

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type pfx struct {
	Version  int
	AuthSafe contentInfo
	MAC      macData `asn1:"optional"`
}

type macData struct {
	Digest struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
	Salt       []byte
	Iterations int `asn1:"optional,default:1"`
}

type encryptedData struct {
	Version int
	Info    struct {
		Type      asn1.ObjectIdentifier
		Algorithm pkix.AlgorithmIdentifier
		Content   []byte `asn1:"tag:0,optional"`
	}
}

type safeBag struct {
	Type       asn1.ObjectIdentifier
	Value      asn1.RawValue   `asn1:"tag:0,explicit"`
	Attributes []asn1.RawValue `asn1:"set,optional"`
}

type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

// schemeParams are the parameters of PBES2 and PBMAC1, which name PBKDF2 first.
type schemeParams struct {
	KDF    pkix.AlgorithmIdentifier
	Scheme pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       asn1.RawValue
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

var (
	errMalformed     = errors.New("the file is damaged")
	errWrongPassword = errors.New("wrong password")
	errTooCostly     = errors.New("it asks for too many password hashing iterations")
)

// pfxCost holds the iteration counts that are visible without decrypting anything.
type pfxCost struct {
	hasMAC  bool
	mac     int64 // to check one password
	content int64 // to decrypt, once the password is known
}

func inspectPFX(der []byte) (pfxCost, error) {
	var cost pfxCost
	var file pfx
	if err := unmarshal(der, &file); err != nil {
		return cost, err
	}
	if !file.AuthSafe.Type.Equal(oidData) {
		return cost, pkcs12.NotImplementedError("the file is protected with a public key instead of a password")
	}
	if mac := file.MAC.Digest.Algorithm; mac.Algorithm != nil {
		cost.hasMAC = true
		cost.mac = int64(file.MAC.Iterations)
		if mac.Algorithm.Equal(oidPBMAC1) {
			var err error
			if cost.mac, err = iterations(mac); err != nil {
				return cost, err
			}
		}
		if cost.mac < 1 {
			return cost, errMalformed
		}
	}
	var safe []byte
	if err := unmarshal(file.AuthSafe.Content.Bytes, &safe); err != nil {
		return cost, err
	}
	var parts []contentInfo
	if err := unmarshal(safe, &parts); err != nil {
		return cost, err
	}
	add := func(alg pkix.AlgorithmIdentifier) error {
		n, err := iterations(alg)
		if err != nil {
			return err
		}
		if cost.content += n; cost.content < 0 {
			return errTooCostly
		}
		return nil
	}
	for _, part := range parts {
		switch {
		case part.Type.Equal(oidEncrypted):
			var enc encryptedData
			if err := unmarshal(part.Content.Bytes, &enc); err != nil {
				return cost, err
			}
			if err := add(enc.Info.Algorithm); err != nil {
				return cost, err
			}
		case part.Type.Equal(oidData): // keys are normally here, each encrypted by itself
			var contents []byte
			if err := unmarshal(part.Content.Bytes, &contents); err != nil {
				return cost, err
			}
			var bags []safeBag
			if err := unmarshal(contents, &bags); err != nil {
				return cost, err
			}
			for _, bag := range bags {
				if !bag.Type.Equal(oidShrouded) {
					continue
				}
				var key encryptedPrivateKeyInfo
				if err := unmarshal(bag.Value.Bytes, &key); err != nil {
					return cost, err
				}
				if err := add(key.Algorithm); err != nil {
					return cost, err
				}
			}
		}
	}
	return cost, nil
}

// iterations reads the count from the parameters of an encryption or MAC algorithm.
func iterations(alg pkix.AlgorithmIdentifier) (int64, error) {
	var n int
	if alg.Algorithm.Equal(oidPBES2) || alg.Algorithm.Equal(oidPBMAC1) {
		var scheme schemeParams
		if err := unmarshal(alg.Parameters.FullBytes, &scheme); err != nil {
			return 0, err
		}
		var kdf pbkdf2Params
		if err := unmarshal(scheme.KDF.Parameters.FullBytes, &kdf); err != nil {
			return 0, err
		}
		n = kdf.Iterations
	} else {
		var params pbeParams
		if err := unmarshal(alg.Parameters.FullBytes, &params); err != nil {
			return 0, err
		}
		n = params.Iterations
	}
	if n < 1 {
		return 0, errMalformed
	}
	return int64(n), nil
}

type pfxContent struct {
	certs [][]byte // DER
	key   []byte   // PKCS#8; nil in a trust store
}

// openPFX tries the passwords in turn, and takes the visible iterations from left.
func openPFX(ctx context.Context, der []byte, passwords []string, left *int64) (*pfxContent, error) {
	cost, err := inspectPFX(der)
	if err != nil {
		return nil, err
	}
	for _, pw := range passwords {
		if !inUCS2(pw) {
			continue // cannot be the password of a PKCS#12 file
		}
		check := cost.mac
		if pw == "" {
			// go-pkcs12 tries both encodings of the empty password.
			check = min(check, *left) * 2
		}
		if check > *left || cost.content > *left-check {
			return nil, errTooCostly
		}
		*left -= check
		content, err := decodePFX(ctx, der, pw, keyAndChain)
		if errors.Is(err, pkcs12.ErrIncorrectPassword) {
			continue
		}
		*left -= cost.content
		if err != nil && ctx.Err() == nil {
			// It may be a Java trust store. If not, the first error says more.
			if check+cost.content > *left {
				return nil, errTooCostly
			}
			*left -= check + cost.content
			if store, storeErr := decodePFX(ctx, der, pw, trustStore); storeErr == nil {
				return store, nil
			}
		}
		if err != nil && !cost.hasMAC && ctx.Err() == nil {
			return nil, fmt.Errorf("%w; a file without a MAC can only be opened if its password is empty", err)
		}
		return content, err
	}
	return nil, errWrongPassword
}

func inUCS2(s string) bool {
	for _, r := range s {
		if r > 0xFFFF {
			return false
		}
	}
	return true
}

// pfxSlot admits one PKCS#12 decoding at a time in this process. See the package
// documentation for the reason.
var pfxSlot = make(chan struct{}, 1)

// decodePFX returns when ctx ends, but the library cannot be interrupted, so the slot
// stays taken until it is really done.
func decodePFX(ctx context.Context, der []byte, pw string, decode decoder) (*pfxContent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case pfxSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	type result struct {
		content *pfxContent
		err     error
	}
	done := make(chan result, 1)
	der = bytes.Clone(der) // the caller may reuse its buffer after ctx ends
	go func() {
		defer func() { <-pfxSlot }()
		content, err := callPKCS12(der, pw, decode)
		done <- result{content, err}
	}()
	select {
	case r := <-done:
		return r.content, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func callPKCS12(der []byte, pw string, decode decoder) (content *pfxContent, err error) {
	defer func() {
		if recover() != nil { // golang.org/x/crypto/pbkdf2 panics on bad parameters
			content, err = nil, errMalformed
		}
	}()
	return decode(der, pw)
}

// decoder is one of the ways in which go-pkcs12 can read a file.
type decoder func(der []byte, pw string) (*pfxContent, error)

func keyAndChain(der []byte, pw string) (*pfxContent, error) {
	key, cert, chain, err := pkcs12.DecodeChain(der, pw)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errKey
	}
	return &pfxContent{certs: rawCerts(append([]*x509.Certificate{cert}, chain...)), key: pkcs8}, nil
}

func trustStore(der []byte, pw string) (*pfxContent, error) {
	certs, err := pkcs12.DecodeTrustStore(der, pw)
	if err == nil && len(certs) == 0 {
		err = errMalformed
	}
	if err != nil {
		return nil, err
	}
	return &pfxContent{certs: rawCerts(certs)}, nil
}

func rawCerts(certs []*x509.Certificate) [][]byte {
	out := make([][]byte, len(certs))
	for i, c := range certs {
		out[i] = c.Raw
	}
	return out
}

// unmarshal parses exactly one DER value.
func unmarshal(der []byte, out any) error {
	if rest, err := asn1.Unmarshal(der, out); err != nil || len(rest) != 0 {
		return errMalformed
	}
	return nil
}
