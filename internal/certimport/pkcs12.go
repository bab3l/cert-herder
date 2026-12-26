package certimport

import (
	"crypto/hmac"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
)

// The PKCS#12 reader is our own because go-pkcs12, which we use for writing, runs
// whatever iteration count a file asks for. The counts for keys may themselves be
// encrypted, so they cannot be checked beforehand. It also refuses files with several
// keys or with certificates only.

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

type pbmac1Params struct {
	KDF pkix.AlgorithmIdentifier
	MAC pkix.AlgorithmIdentifier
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

type certBag struct {
	Type asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

type pfxContent struct {
	certs [][]byte
	keys  [][]byte // PKCS#8
}

var errTooManyEntries = errors.New("the file has too many entries")

// openPFX tries the passwords in turn. It may return content together with an error,
// for example certificates whose key uses an unsupported algorithm.
func openPFX(der []byte, passwords []password, budget *kdfBudget, maxEntries int) (*pfxContent, error) {
	var file pfx
	if err := unmarshal(der, &file); err != nil {
		return nil, err
	}
	if !file.AuthSafe.Type.Equal(oidPKCS7Data) {
		return nil, errAlgorithm // protected with a public key instead of a password
	}
	var safe []byte
	if err := unmarshal(file.AuthSafe.Content.Bytes, &safe); err != nil {
		return nil, err
	}
	var parts []contentInfo
	if err := unmarshal(safe, &parts); err != nil {
		return nil, err
	}
	for _, pw := range passwords {
		if file.MAC.Digest.Algorithm.Algorithm != nil {
			ok, err := budget.verifyMAC(&file.MAC, safe, pw)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		content, err := budget.openParts(parts, pw, maxEntries)
		if !errors.Is(err, errWrongPassword) {
			return content, err
		}
	}
	return nil, errWrongPassword
}

func (b *kdfBudget) verifyMAC(mac *macData, message []byte, pw password) (bool, error) {
	alg := mac.Digest.Algorithm
	var key []byte
	var err error
	newHash := digestHash(alg.Algorithm)
	switch {
	case alg.Algorithm.Equal(oidPBMAC1):
		var params pbmac1Params
		if err := unmarshal(alg.Parameters.FullBytes, &params); err != nil {
			return false, err
		}
		if newHash = hmacHash(params.MAC.Algorithm); newHash == nil {
			return false, errAlgorithm
		}
		key, err = b.pbkdf2(params.KDF, pw, 0)
	case newHash == nil:
		return false, errAlgorithm
	default:
		key, err = b.pkcs12KDF(newHash, pbeParams{Salt: mac.Salt, Iterations: mac.Iterations}, pw, 3, newHash().Size())
	}
	if err != nil {
		return false, err
	}
	h := hmac.New(newHash, key)
	h.Write(message)
	return hmac.Equal(h.Sum(nil), mac.Digest.Digest), nil
}

func (b *kdfBudget) openParts(parts []contentInfo, pw password, maxEntries int) (*pfxContent, error) {
	content := &pfxContent{}
	var problem error
	entries := 0
	for _, part := range parts {
		var der []byte
		switch {
		case part.Type.Equal(oidPKCS7Data):
			if err := unmarshal(part.Content.Bytes, &der); err != nil {
				return content, err
			}
		case part.Type.Equal(oidPKCS7Crypt):
			var enc encryptedData
			if err := unmarshal(part.Content.Bytes, &enc); err != nil {
				return content, err
			}
			var err error
			if der, err = b.decrypt(enc.Info.Algorithm, enc.Info.Content, pw); err != nil {
				if errors.Is(err, errAlgorithm) {
					problem = err
					continue
				}
				return content, err
			}
		default:
			problem = errAlgorithm
			continue
		}
		var bags []safeBag
		if err := unmarshal(der, &bags); err != nil {
			return content, err
		}
		if entries += len(bags); entries > maxEntries {
			return content, errTooManyEntries
		}
		for _, bag := range bags {
			if err := b.openBag(bag, pw, content); errors.Is(err, errAlgorithm) {
				problem = err
			} else if err != nil {
				return content, err
			}
		}
	}
	return content, problem
}

func (b *kdfBudget) openBag(bag safeBag, pw password, content *pfxContent) error {
	switch child(bag.Type, oidPKCS12Bag) {
	case 1: // key
		content.keys = append(content.keys, bag.Value.Bytes)
	case 2: // encrypted key
		key, err := b.decryptPKCS8(bag.Value.Bytes, pw)
		if err != nil {
			return err
		}
		content.keys = append(content.keys, key)
	case 3: // certificate
		var cert certBag
		if err := unmarshal(bag.Value.Bytes, &cert); err != nil {
			return err
		}
		if !cert.Type.Equal(oidX509CertBag) {
			return errAlgorithm
		}
		content.certs = append(content.certs, cert.Data)
	}
	return nil // CRLs and other secrets are of no interest
}

func (b *kdfBudget) decryptPKCS8(der []byte, pw password) ([]byte, error) {
	var enc encryptedPrivateKeyInfo
	if err := unmarshal(der, &enc); err != nil {
		return nil, err
	}
	return b.decrypt(enc.Algorithm, enc.Data, pw)
}
