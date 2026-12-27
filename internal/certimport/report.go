package certimport

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"
)

// Severity ranks a finding.
type Severity string

const (
	Info    Severity = "info"
	Warning Severity = "warning"
	Error   Severity = "error" // cannot be imported, or is of no use as it is
)

// Code identifies a kind of finding.
type Code string

const (
	CodeExpired               Code = "expired"
	CodeExpiresSoon           Code = "expires_soon"
	CodeNotYetValid           Code = "not_yet_valid"
	CodeNoKey                 Code = "no_key"
	CodeKeyWithoutCertificate Code = "key_without_certificate"
	CodeSharedKey             Code = "shared_key"
	CodeCAKey                 Code = "ca_key"
	CodeWeakKey               Code = "weak_key"
	CodeWeakSignature         Code = "weak_signature"
	CodeEd25519               Code = "ed25519"
	CodeIncompleteChain       Code = "incomplete_chain"
	CodeWrongChain            Code = "wrong_chain"
	CodeExpiredChain          Code = "expired_chain"
	CodeSelfSigned            Code = "self_signed"
	CodeOtherIssuer           Code = "other_issuer"
	CodeDuplicate             Code = "duplicate"
	CodeEncrypted             Code = "encrypted"
	CodeUnparsable            Code = "unparsable"
	CodeUnsupported           Code = "unsupported"
	CodeUnreadable            Code = "unreadable"
	CodeSymlink               Code = "symlink"
	CodeTooLarge              Code = "too_large"
	CodeLimit                 Code = "limit"
)

// Finding is something a person should know about.
type Finding struct {
	Code     Code     `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

type findings []Finding

func (f *findings) add(code Code, severity Severity, format string, args ...any) {
	*f = append(*f, Finding{Code: code, Severity: severity, Message: fmt.Sprintf(format, args...)})
}

// Report is what was found. File paths are reported as they are on disk; everything
// taken from inside a file is stripped of control characters.
type Report struct {
	// Certificates are the leaves, including self-signed server certificates.
	Certificates []Certificate `json:"certificates"`
	// CAs are the certificate authorities, whether or not a chain uses them.
	CAs []Certificate `json:"cas"`
	// Keys are the private keys for which no certificate was found.
	Keys []Key `json:"keys"`
	// Files lists the files that held something relevant or need attention.
	Files []File `json:"files"`
	// IgnoredFiles counts the unrelated files.
	IgnoredFiles int `json:"ignored_files"`
	// Truncated is set when a limit ended the work early, so more may be present.
	Truncated bool     `json:"truncated"`
	Findings  findings `json:"findings,omitempty"`
}

// ChainStatus describes how far a chain could be followed in the files at hand.
type ChainStatus string

const (
	ChainComplete   ChainStatus = "complete"    // up to a root that is among the files
	ChainOpen       ChainStatus = "open"        // intermediates found, but the last one's issuer was not; normal when the root is left out
	ChainMissing    ChainStatus = "missing"     // the issuer was not found
	ChainSelfSigned ChainStatus = "self_signed" // needs no chain
)

// Certificate is one distinct certificate, however many files contain it.
type Certificate struct {
	SuggestedName      string    `json:"suggested_name"` // shared with the versions it supersedes
	Names              []string  `json:"names"`          // subject alternative names, or else the common name
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial"`      // hex
	Fingerprint        string    `json:"fingerprint"` // SHA-256 of the DER, lower-case hex
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	IsCA               bool      `json:"is_ca"`
	KeyType            string    `json:"key_type"`
	KeyBits            int       `json:"key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	Files              []string  `json:"files"`
	HasKey             bool      `json:"has_key"`
	KeyFiles           []string  `json:"key_files,omitempty"`

	ChainStatus ChainStatus `json:"chain_status"`
	Chain       []string    `json:"chain,omitempty"` // fingerprints, issuer first, without the root

	// SupersededBy is the fingerprint of the version to use instead, or empty. The
	// package documentation has the rules.
	SupersededBy string `json:"superseded_by,omitempty"`
	// Supersedes lists the older versions, newest first.
	Supersedes []string `json:"supersedes,omitempty"`

	Findings findings `json:"findings,omitempty"`

	cert  *x509.Certificate
	chain []*x509.Certificate
	key   privateKey
}

// CertificatePEM returns the certificate.
func (c *Certificate) CertificatePEM() []byte {
	if c.cert == nil {
		return nil
	}
	return certPEM(c.cert)
}

// ChainPEM returns the intermediates, issuer first, without the root.
func (c *Certificate) ChainPEM() []byte {
	var out []byte
	for _, ca := range c.chain {
		out = append(out, certPEM(ca)...)
	}
	return out
}

// PrivateKeyPEM returns the unencrypted private key as PKCS#8, or [ErrNoPrivateKey].
func (c *Certificate) PrivateKeyPEM() ([]byte, error) { return c.key.pem() }

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// Key is a private key without a certificate.
type Key struct {
	KeyType     string   `json:"key_type"`
	KeyBits     int      `json:"key_bits,omitempty"`
	Fingerprint string   `json:"fingerprint"` // SHA-256 of the public key (SPKI), lower-case hex
	Files       []string `json:"files"`
	Findings    findings `json:"findings,omitempty"`

	key privateKey
}

// PrivateKeyPEM returns the unencrypted private key as PKCS#8.
func (k *Key) PrivateKeyPEM() ([]byte, error) { return k.key.pem() }

// File describes one file.
type File struct {
	Path         string   `json:"path"`
	Certificates int      `json:"certificates,omitempty"`
	Keys         int      `json:"keys,omitempty"`
	Requests     int      `json:"requests,omitempty"` // certificate signing requests
	Findings     findings `json:"findings,omitempty"`
}
