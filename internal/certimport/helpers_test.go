package certimport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

var testNow = time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)

var serial atomic.Int64

type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (i issued) certPEM() []byte { return certPEM(i.cert) }

func (i issued) keyPEM(t testing.TB) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("PRIVATE KEY", der)
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func ecKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rsaKey(t testing.TB, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func edKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type certOption func(*x509.Certificate)

func validity(from, to time.Time) certOption {
	return func(c *x509.Certificate) { c.NotBefore, c.NotAfter = from, to }
}

func withDNS(names ...string) certOption {
	return func(c *x509.Certificate) { c.DNSNames = names }
}

// issue makes a certificate, self-signed if there is no parent.
func issue(t testing.TB, parent *issued, cn string, key crypto.Signer, options ...certOption) issued {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             testNow.AddDate(0, -1, 0),
		NotAfter:              testNow.AddDate(1, 0, 0),
		BasicConstraintsValid: true,
	}
	for _, o := range options {
		o(template)
	}
	signer := issued{cert: template, key: key}
	if parent != nil {
		signer = *parent
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer.cert, key.Public(), signer.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{cert: cert, key: key}
}

func isCA(c *x509.Certificate) { c.IsCA = true }

func leaf(t testing.TB, parent *issued, name string, options ...certOption) issued {
	t.Helper()
	return issue(t, parent, name, ecKey(t), append([]certOption{withDNS(name)}, options...)...)
}

// pki is a root and an intermediate.
func pki(t testing.TB, name string) (root, intermediate issued) {
	t.Helper()
	root = issue(t, nil, name+" Root", ecKey(t), isCA)
	return root, issue(t, &root, name+" Issuing CA", ecKey(t), isCA)
}

func parse(t testing.TB, opts Options, inputs ...Input) *Report {
	t.Helper()
	if opts.Now.IsZero() {
		opts.Now = testNow
	}
	report, err := Parse(context.Background(), opts, inputs...)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func input(name string, parts ...[]byte) Input {
	return NewInput(name, slices.Concat(parts...))
}

func find(f findings, code Code) *Finding {
	for i := range f {
		if f[i].Code == code {
			return &f[i]
		}
	}
	return nil
}

func wantFinding(t testing.TB, f findings, code Code, severity Severity) {
	t.Helper()
	if got := find(f, code); got == nil || got.Severity != severity {
		t.Errorf("want finding %s with severity %s in %+v", code, severity, f)
	}
}

func onlyCertificate(t testing.TB, r *Report) *Certificate {
	t.Helper()
	if len(r.Certificates) != 1 {
		t.Fatalf("got %d certificates, want 1: %+v", len(r.Certificates), r)
	}
	return &r.Certificates[0]
}

// checkKey verifies that the certificate comes with its own key.
func checkKey(t testing.TB, c *Certificate) {
	t.Helper()
	text, err := c.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(text)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.(crypto.Signer).Public().(interface{ Equal(crypto.PublicKey) bool })
	if !pub.Equal(c.cert.PublicKey) {
		t.Error("the key does not belong to the certificate")
	}
}

func mustMarshal(t testing.TB, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func explicit(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

func pbeAlgorithm(t testing.TB, iterations int) pkix.AlgorithmIdentifier {
	t.Helper()
	return pkix.AlgorithmIdentifier{
		Algorithm:  append(slices.Clone(oidPKCS12PBE), 3),
		Parameters: asn1.RawValue{FullBytes: mustMarshal(t, pbeParams{Salt: []byte("saltsalt"), Iterations: iterations})},
	}
}

// encryptPBE encrypts with one iteration.
func encryptPBE(t testing.TB, plain []byte, pw password) (pkix.AlgorithmIdentifier, []byte) {
	t.Helper()
	alg := pbeAlgorithm(t, 1)
	block, iv, err := (&kdfBudget{ctx: context.Background(), left: 100}).pkcs12PBE(alg, pw)
	if err != nil {
		t.Fatal(err)
	}
	pad := 8 - len(plain)%8
	out := slices.Concat(plain, bytes.Repeat([]byte{byte(pad)}, pad))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, out)
	return alg, out
}

// encryptedKey returns PKCS#8 encrypted with fixturePassword.
func encryptedKey(t testing.TB, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	alg, data := encryptPBE(t, der, passwordCandidates(NewPasswords(fixturePassword))[2])
	return mustMarshal(t, encryptedPrivateKeyInfo{Algorithm: alg, Data: data})
}

// samplePFX holds a certificate for pfx.example, its key and its root.
func samplePFX(t testing.TB, encoder *pkcs12.Encoder) []byte {
	t.Helper()
	root, _ := pki(t, "PFX")
	c := leaf(t, &root, "pfx.example")
	pw := fixturePassword
	if encoder == pkcs12.Passwordless {
		pw = ""
	}
	data, err := encoder.Encode(c.key, c.cert, []*x509.Certificate{root.cert}, pw)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// makePFX encrypts the safe contents and leaves out the MAC.
func makePFX(t testing.TB, contents []byte, pw password) []byte {
	t.Helper()
	alg, contents := encryptPBE(t, contents, pw)
	var enc encryptedData
	enc.Info.Type, enc.Info.Algorithm, enc.Info.Content = oidPKCS7Data, alg, contents
	safe := mustMarshal(t, []contentInfo{{Type: oidPKCS7Crypt, Content: explicit(mustMarshal(t, enc))}})
	return mustMarshal(t, struct {
		Version  int
		AuthSafe contentInfo
	}{3, contentInfo{Type: oidPKCS7Data, Content: explicit(mustMarshal(t, safe))}})
}

func ecKeyPEM(t testing.TB) []byte {
	t.Helper()
	return issued{key: ecKey(t)}.keyPEM(t)
}

func encode(t testing.TB, report *Report) []byte {
	t.Helper()
	text, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// sha1Certificate signs a certificate again with SHA-1, which crypto/x509 refuses to do.
func sha1Certificate(t testing.TB, ca issued, name string) []byte {
	t.Helper()
	c := leaf(t, &ca, name)
	var parts struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if err := unmarshal(c.cert.Raw, &parts); err != nil {
		t.Fatal(err)
	}
	// The algorithm is also named inside the signed part: sha256WithRSA is 1.2.840.113549.1.1.11
	// and sha1WithRSA is 1.2.840.113549.1.1.5.
	oid := mustMarshal(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11})
	weak := mustMarshal(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5})
	parts.TBS.FullBytes = bytes.Replace(parts.TBS.FullBytes, oid, weak, 1)
	parts.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	digest := sha1.Sum(parts.TBS.FullBytes)
	signature, err := rsa.SignPKCS1v15(nil, ca.key.(*rsa.PrivateKey), crypto.SHA1, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	parts.Signature = asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}
	return pemBlock("CERTIFICATE", mustMarshal(t, parts))
}
