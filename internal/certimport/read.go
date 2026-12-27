package certimport

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"path"
	"strings"
	"unicode"
	"unicode/utf16"
)

// maxRSABits is also the largest size crypto/tls accepts. The cost of checking a key
// or a signature grows with the square or cube of the size.
const maxRSABits = 8192

var oidRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}

var (
	errKey    = errors.New("the private key is damaged or of an unsupported type")
	errRSABig = errors.New("the RSA key is larger than 8192 bits")
)

type foundCert struct {
	cert        *x509.Certificate
	fingerprint string
	keyID       string // empty if the key type is unknown
	files       []string
}

type foundKey struct {
	key     privateKey
	keyType string
	bits    int
	files   []string
}

type collector struct {
	opts      Options
	passwords []string              // the empty one first
	certs     map[string]*foundCert // by fingerprint
	keys      map[string]*foundKey  // by key ID
	hashing   int64                 // password hashing iterations still allowed
	full      bool                  // the limit for the whole import was reached
	report    *Report
}

func newCollector(opts Options) *collector {
	return &collector{
		opts:      opts,
		hashing:   opts.Limits.KDFIterations,
		passwords: append([]string{""}, opts.Passwords.all()...),
		certs:     map[string]*foundCert{},
		keys:      map[string]*foundKey{},
		report:    &Report{Certificates: []Certificate{}, CAs: []Certificate{}, Keys: []Key{}, Files: []File{}},
	}
}

// fileReader reads one file.
type fileReader struct {
	*collector
	File
	ctx context.Context
	err error // a failure that is not the file's fault
}

// read examines one file and records it if it is of interest. It fails when ctx ends or
// PKCS#12 files cannot be opened at all.
func (c *collector) read(ctx context.Context, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r := &fileReader{collector: c, File: File{Path: name}, ctx: ctx}
	recognised := r.content(data)
	if err := cmp.Or(ctx.Err(), r.err); err != nil {
		return err
	}
	if !recognised && looksRelevant(name) {
		if bytes.HasPrefix(data, []byte{0x30, 0x80}) {
			r.Findings.add(CodeUnsupported, Error, "the file uses BER indefinite-length encoding; export it again, for example with OpenSSL")
		} else {
			r.Findings.add(CodeUnparsable, Error, "no certificate or key could be recognised")
		}
	}
	c.addFile(r.File)
	return nil
}

func (c *collector) addFile(f File) {
	if f.Certificates+f.Keys+f.Requests+len(f.Findings) == 0 {
		c.report.IgnoredFiles++
		return
	}
	c.report.Files = append(c.report.Files, f)
}

// looksRelevant tells by the extension whether a file should have held something.
func looksRelevant(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".pem", ".crt", ".cer", ".cert", ".der", ".key", ".p12", ".pfx", ".p8", ".pk8", ".p7b", ".p7c", ".jks", ".keystore":
		return true
	}
	return false
}

// content reports whether the data was recognised, even if it holds nothing to import.
func (r *fileReader) content(data []byte) bool {
	data = toUTF8(data)
	if bytes.Contains(data, []byte(pemBegin)) {
		return r.pem(data)
	}
	if len(data) >= 4 {
		if magic := binary.BigEndian.Uint32(data); magic == 0xFEEDFEED || magic == 0xCECECECE {
			r.Findings.add(CodeUnsupported, Error, "Java keystores (JKS, JCEKS) are not supported; convert it with keytool -importkeystore -deststoretype PKCS12")
			return true
		}
	}
	if r.der(data) {
		return true
	}
	// Some tools write the base64 text without the PEM lines around it.
	text := bytes.Join(bytes.Fields(data), nil)
	if bytes.HasPrefix(text, []byte("MI")) {
		if der, err := base64.StdEncoding.DecodeString(string(text)); err == nil {
			return r.der(der)
		}
	}
	return false
}

// toUTF8 removes a byte order mark and converts UTF-16, which PowerShell writes.
func toUTF8(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return data[3:]
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return data
	}
	units := make([]uint16, 0, len(data)/2)
	for i := 2; i+1 < len(data); i += 2 {
		units = append(units, order.Uint16(data[i:]))
	}
	return []byte(string(utf16.Decode(units)))
}

const pemBegin = "-----BEGIN "

func (r *fileReader) pem(text []byte) bool {
	damaged, blocks := 0, 0
	for !r.full && r.ctx.Err() == nil {
		block, rest := pem.Decode(text)
		if block == nil {
			damaged += bytes.Count(text, []byte(pemBegin))
			break
		}
		// pem.Decode silently skips what it cannot read.
		damaged += bytes.Count(text[:len(text)-len(rest)], []byte(pemBegin)) - 1
		text = rest
		if blocks++; blocks > r.opts.Limits.Blocks {
			r.Findings.add(CodeLimit, Error, "the file has more than %d PEM blocks; the rest was not read", r.opts.Limits.Blocks)
			r.report.Truncated = true
			break
		}
		r.block(block)
	}
	if damaged > 0 {
		r.Findings.add(CodeUnparsable, Error, "%d PEM block(s) are damaged, cut off or indented", damaged)
	}
	return blocks > 0 || damaged > 0
}

// block ignores parameters, public keys, CRLs and other kinds it does not name.
func (r *fileReader) block(block *pem.Block) {
	switch block.Type {
	case "CERTIFICATE", "X509 CERTIFICATE":
		r.certificate(block.Bytes)
	case "TRUSTED CERTIFICATE": // OpenSSL appends trust settings to the certificate
		var cert asn1.RawValue
		_, _ = asn1.Unmarshal(block.Bytes, &cert) // leaves cert empty on failure
		r.certificate(cert.FullBytes)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		r.request(block.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		r.encryptedKey(block.Bytes)
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		//nolint:staticcheck // Deprecated because the format is weak, but old files use it.
		if x509.IsEncryptedPEMBlock(block) {
			r.legacyEncryptedKey(block)
		} else {
			r.privateKey(block.Bytes)
		}
	case "PKCS7", "CMS":
		r.pkcs7()
	case "PKCS12":
		r.pfx(block.Bytes)
	case "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY":
		r.Findings.add(CodeUnsupported, Info, "%s is not a key for certificates that can be managed", clean(block.Type))
	}
}

// der identifies a DER value by the types of its first elements.
func (r *fileReader) der(data []byte) bool {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(data, &seq)
	if err != nil || seq.Tag != asn1.TagSequence || !seq.IsCompound || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	var parts []asn1.RawValue
	for inner := seq.Bytes; len(inner) > 0 && len(parts) < 9; {
		var part asn1.RawValue
		if inner, err = asn1.Unmarshal(inner, &part); err != nil {
			return false
		}
		parts = append(parts, part)
	}
	shape := make([]int, 9)
	for i, p := range parts {
		if p.Class == asn1.ClassUniversal {
			shape[i] = p.Tag
		}
	}
	const (
		seqTag, intTag, oidTag = asn1.TagSequence, asn1.TagInteger, asn1.TagOID
		octets, bits           = asn1.TagOctetString, asn1.TagBitString
	)
	der := seq.FullBytes
	switch {
	case len(parts) == 3 && shape[0] == seqTag && shape[1] == seqTag && shape[2] == bits:
		if _, err := x509.ParseCertificateRequest(der); err == nil {
			r.request(der)
		} else if _, err := x509.ParseRevocationList(der); err != nil {
			r.certificate(der)
		}
	case len(parts) == 2 && shape[0] == seqTag && shape[1] == octets:
		r.encryptedKey(der)
	case shape[0] == oidTag && len(parts) == 2 && parts[1].Class == asn1.ClassContextSpecific:
		r.pkcs7()
	case shape[0] == intTag && shape[1] == seqTag && bytes.Equal(parts[0].Bytes, []byte{3}):
		r.pfx(der)
	case shape[0] == intTag && (shape[1] == seqTag || shape[1] == octets || len(parts) == 9):
		r.privateKey(der)
	default:
		return false
	}
	return true
}

func (r *fileReader) pkcs7() {
	r.Findings.add(CodeUnsupported, Error, "PKCS#7 files are not supported; convert it with openssl pkcs7 -print_certs")
}

func (r *fileReader) request(der []byte) {
	if _, err := x509.ParseCertificateRequest(der); err != nil {
		r.Findings.add(CodeUnparsable, Error, "a certificate signing request is damaged")
		return
	}
	r.Requests++
}

func (r *fileReader) certificate(der []byte) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		r.Findings.add(CodeUnparsable, Error, "a certificate cannot be parsed: %s", clean(err.Error()))
		return
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() > maxRSABits {
		r.Findings.add(CodeUnsupported, Error, "a certificate cannot be used: %s", errRSABig)
		return
	}
	r.Certificates++
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])
	found := r.certs[fp]
	if found == nil {
		if !r.room() {
			return
		}
		found = &foundCert{cert: cert, fingerprint: fp, keyID: keyID(cert.PublicKey)}
		r.certs[fp] = found
	}
	found.files = addFileName(found.files, r.Path)
}

func (r *fileReader) privateKey(der []byte) {
	if err := r.addKey(der); err != nil {
		r.Findings.add(CodeUnparsable, Error, "%s", err)
	}
}

func (r *fileReader) addKey(der []byte) error {
	key, err := parseKey(der)
	if err != nil {
		return err
	}
	return r.addParsedKey(key)
}

func (r *fileReader) addParsedKey(key crypto.PrivateKey) error {
	var signer crypto.Signer
	switch key := key.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() > maxRSABits {
			return errRSABig
		}
		signer = key
	case *ecdsa.PrivateKey:
		signer = key
	case ed25519.PrivateKey:
		signer = key
	default:
		return errKey
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return errKey
	}
	r.Keys++
	id := keyID(signer.Public())
	found := r.keys[id]
	if found == nil {
		if !r.room() {
			return nil
		}
		found = &foundKey{key: newPrivateKey(pkcs8)}
		found.keyType, found.bits = describeKey(signer.Public())
		r.keys[id] = found
	}
	found.files = addFileName(found.files, r.Path)
	return nil
}

// room reports whether another certificate or key may be added.
func (r *fileReader) room() bool {
	if len(r.certs)+len(r.keys) < r.opts.Limits.Certificates {
		return true
	}
	if !r.full {
		r.full = true
		r.report.Truncated = true
		r.report.Findings.add(CodeLimit, Error, "stopped after %d certificates and keys", r.opts.Limits.Certificates)
	}
	return false
}

// addFileName skips repetitions within one file; assemble removes any others.
func addFileName(files []string, name string) []string {
	if n := len(files); n > 0 && files[n-1] == name {
		return files
	}
	return append(files, name)
}

// parseKey reads PKCS#8, PKCS#1 and SEC 1 keys, whatever the label said. Its errors do
// not contain any part of the key.
func parseKey(der []byte) (crypto.PrivateKey, error) {
	if rsaBits(der) > maxRSABits {
		return nil, errRSABig
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errKey
}

// rsaBits returns the modulus size of an RSA key without checking the key, or 0.
func rsaBits(der []byte) int {
	var p8 struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	if _, err := asn1.Unmarshal(der, &p8); err == nil {
		if !p8.Algorithm.Algorithm.Equal(oidRSA) {
			return 0
		}
		der = p8.Key
	}
	var p1 struct {
		Version int
		N       *big.Int
	}
	if _, err := asn1.Unmarshal(der, &p1); err != nil {
		return 0
	}
	return p1.N.BitLen()
}

// encryptedKey reports PKCS#8 encryption, for which Go has no established library
// function.
func (r *fileReader) encryptedKey(der []byte) {
	var enc encryptedPrivateKeyInfo
	if unmarshal(der, &enc) != nil {
		r.Findings.add(CodeUnparsable, Error, "an encrypted private key is damaged")
		return
	}
	r.Findings.add(CodeEncrypted, Error, "a private key is encrypted in a form that cannot be opened here; convert it with: openssl pkey -in FILE -out NEWFILE")
}

func (r *fileReader) legacyEncryptedKey(block *pem.Block) {
	for _, pw := range r.passwords {
		//nolint:staticcheck // See block.
		der, err := x509.DecryptPEMBlock(block, []byte(pw))
		if errors.Is(err, x509.IncorrectPasswordError) {
			continue
		}
		if err != nil {
			r.Findings.add(CodeUnsupported, Error, "a private key cannot be decrypted; convert it with: openssl pkey -in FILE -out NEWFILE")
			return
		}
		// The padding of garbage can look right, so a bad key means a wrong password too.
		if err = r.addKey(der); errors.Is(err, errKey) {
			continue
		}
		if err != nil {
			r.Findings.add(CodeUnparsable, Error, "%s", err)
		}
		return
	}
	r.noPassword("a private key")
}

func (r *fileReader) noPassword(what string) {
	if len(r.opts.Passwords.all()) == 0 {
		r.Findings.add(CodeEncrypted, Error, "%s is encrypted and needs a password", what)
	} else {
		r.Findings.add(CodeEncrypted, Error, "%s is encrypted and none of the passwords fits", what)
	}
}

func (r *fileReader) pfx(der []byte) {
	open := openPFX
	if r.opts.PFXProcess != nil {
		open = r.opts.PFXProcess.open
	}
	content, err := open(r.ctx, der, r.passwords, &r.hashing)
	var failed processError
	switch {
	case r.ctx.Err() != nil:
	case errors.As(err, &failed):
		r.err = err
	case errors.Is(err, errWrongPassword):
		r.noPassword("the PKCS#12 file")
	case errors.Is(err, errTooCostly), errors.Is(err, ErrPFXLimit):
		r.Findings.add(CodeLimit, Error, "the PKCS#12 file was not opened: %s", err)
	case errors.Is(err, errMalformed), errors.Is(err, errKey):
		r.Findings.add(CodeUnparsable, Error, "the PKCS#12 file cannot be read: %s", clean(err.Error()))
	case err != nil:
		r.Findings.add(CodeUnsupported, Error, "the PKCS#12 file cannot be opened (%s); convert it with: openssl pkcs12 -in FILE -out NEWFILE -nodes", clean(err.Error()))
	default:
		for _, cert := range content.certs {
			r.certificate(cert)
		}
		if content.key == nil {
			return
		}
		if err := r.addKey(content.key); err != nil {
			r.Findings.add(CodeUnparsable, Error, "%s", err)
		}
	}
}

// keyID is the SHA-256 of the public key in its canonical encoding.
func keyID(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func describeKey(pub any) (keyType string, bits int) {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "unknown", 0
}

// clean makes text from a file safe to print on a terminal and bounds its length.
func clean(s string) string {
	const maxLen = 500
	if len(s) > maxLen {
		s = s[:maxLen] + "..."
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}
