package certimport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"software.sslmate.com/src/go-pkcs12"
)

const fixturePassword = "fixture" // pragma: allowlist secret

func TestParseKeyEncodings(t *testing.T) {
	root, _ := pki(t, "Encodings")
	rsaK, ecK, edK := rsaKey(t, 2048), ecKey(t), edKey(t)
	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sec1, err := x509.MarshalECPrivateKey(ecK)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaK)
	cases := map[string]struct {
		signer  crypto.Signer
		data    []byte
		keyType string
		bits    int
	}{
		"PKCS#1 PEM":         {rsaK, pemBlock("RSA PRIVATE KEY", pkcs1), "RSA", 2048},
		"PKCS#1 DER":         {rsaK, pkcs1, "RSA", 2048},
		"RSA PKCS#8 PEM":     {rsaK, pemBlock("PRIVATE KEY", pkcs8(rsaK)), "RSA", 2048},
		"RSA PKCS#8 DER":     {rsaK, pkcs8(rsaK), "RSA", 2048},
		"SEC 1 PEM":          {ecK, pemBlock("EC PRIVATE KEY", sec1), "ECDSA", 256},
		"SEC 1 DER":          {ecK, sec1, "ECDSA", 256},
		"EC PKCS#8 DER":      {ecK, pkcs8(ecK), "ECDSA", 256},
		"Ed25519 PEM":        {edK, pemBlock("PRIVATE KEY", pkcs8(edK)), "Ed25519", 256},
		"Ed25519 DER":        {edK, pkcs8(edK), "Ed25519", 256},
		"wrong label":        {rsaK, pemBlock("PRIVATE KEY", pkcs1), "RSA", 2048},
		"base64 without PEM": {rsaK, []byte(base64.StdEncoding.EncodeToString(pkcs8(rsaK)) + "\r\n"), "RSA", 2048},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := issue(t, &root, "enc.example", tc.signer, withDNS("enc.example"))
			// The certificate is DER here and PEM in the other tests.
			got := onlyCertificate(t, parse(t, Options{}, NewInput("a", tc.data), NewInput("b", c.cert.Raw)))
			if !got.HasKey || got.KeyType != tc.keyType || got.KeyBits != tc.bits || !slices.Equal(got.KeyFiles, []string{"a"}) {
				t.Errorf("unexpected key: %+v", got)
			}
			checkKey(t, got)
		})
	}
}

func TestParseMessyPEM(t *testing.T) {
	root, ca := pki(t, "Messy")
	c := leaf(t, &ca, "messy.example")
	text := slices.Concat(
		[]byte("Bag Attributes\n    friendlyName: messy\n"), root.certPEM(),
		[]byte("some notes\n\n"), c.keyPEM(t), []byte("subject=/CN=x\n"), ca.certPEM(),
		pemBlock("EC PARAMETERS", []byte{6, 1, 0}), c.certPEM(), []byte("trailing text"),
	)
	_, afterNotes, _ := bytes.Cut(text, []byte("notes\n\n"))
	var utf16le bytes.Buffer
	_ = binary.Write(&utf16le, binary.LittleEndian, utf16.Encode([]rune("\ufeff"+string(text))))
	for name, data := range map[string][]byte{
		"LF":     text,
		"CRLF":   bytes.ReplaceAll(text, []byte("\n"), []byte("\r\n")),
		"BOM":    slices.Concat([]byte("\xef\xbb\xbf"), root.certPEM(), afterNotes),
		"UTF-16": utf16le.Bytes(),
	} {
		t.Run(name, func(t *testing.T) {
			report := parse(t, Options{}, NewInput("all.pem", data))
			got := onlyCertificate(t, report)
			checkKey(t, got)
			if got.ChainStatus != ChainComplete || !bytes.Equal(got.ChainPEM(), ca.certPEM()) {
				t.Errorf("chain %s %v", got.ChainStatus, got.Chain)
			}
			if !bytes.Equal(got.CertificatePEM(), c.certPEM()) {
				t.Error("wrong certificate")
			}
			if len(got.Findings) != 0 || len(report.Files[0].Findings) != 0 || len(report.CAs) != 2 {
				t.Errorf("unexpected report %+v", report)
			}
		})
	}
}

func TestParseReportsWhatItCannotUse(t *testing.T) {
	c := leaf(t, nil, "x.example")
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, c.key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs7 := []byte{0x30, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x02, 0x30, 0x00}
	cases := []struct {
		name string
		data []byte
		code Code
	}{
		{"cut.pem", c.certPEM()[:200], CodeUnparsable},
		{"indented.yaml", bytes.ReplaceAll(append([]byte("tls:\n"), c.certPEM()...), []byte("\n"), []byte("\n    ")), CodeUnparsable},
		{"bad.crt", pemBlock("CERTIFICATE", []byte("nonsense")), CodeUnparsable},
		{"bad.key", pemBlock("PRIVATE KEY", []byte("nonsense")), CodeUnparsable},
		{"bad.csr", pemBlock("CERTIFICATE REQUEST", []byte("nonsense")), CodeUnparsable},
		{"trailing.crt", append(bytes.Clone(c.cert.Raw), "garbage"...), CodeUnparsable},
		{"empty.pem", nil, CodeUnparsable},
		{"ber.pfx", []byte{0x30, 0x80, 0x02, 0x01, 0x03}, CodeUnsupported},
		{"store.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}, CodeUnsupported},
		{"store", []byte{0xCE, 0xCE, 0xCE, 0xCE, 0, 0, 0, 2}, CodeUnsupported},
		{"chain.p7b", pkcs7, CodeUnsupported},
		{"chain.p7b", pemBlock("PKCS7", pkcs7), CodeUnsupported},
		{"id_rsa", pemBlock("OPENSSH PRIVATE KEY", []byte("x")), CodeUnsupported},
	}
	for _, tc := range cases {
		report := parse(t, Options{}, NewInput(tc.name, tc.data))
		if len(report.Files) != 1 || find(report.Files[0].Findings, tc.code) == nil {
			t.Errorf("%s: want %s in %+v", tc.name, tc.code, report)
		}
	}
	for _, data := range [][]byte{csr, pemBlock("CERTIFICATE REQUEST", csr), pemBlock("NEW CERTIFICATE REQUEST", csr)} {
		report := parse(t, Options{}, NewInput("x.csr", data))
		if len(report.Files) != 1 || report.Files[0].Requests != 1 || len(report.Files[0].Findings) != 0 {
			t.Errorf("signing request: %+v", report)
		}
	}
	report := parse(t, Options{}, NewInput("README.md", []byte("hello")), NewInput("dh.pem", pemBlock("DH PARAMETERS", []byte{1})))
	if report.IgnoredFiles != 2 || len(report.Files) != 0 {
		t.Errorf("unrelated files: %+v", report)
	}
}

// openssl returns functions that run OpenSSL in a temporary directory and read the results.
func openssl(t *testing.T) (run func(args ...string) error, read func(name string) []byte) {
	t.Helper()
	program, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}
	dir := t.TempDir()
	run = func(args ...string) error {
		cmd := exec.Command(program, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PW="+fixturePassword)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("openssl %v: %w\n%s", args, err, out)
		}
		return nil
	}
	read = func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, args := range []string{
		"req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 36500 -subj /CN=Tool-Root",
		"req -newkey rsa:2048 -nodes -keyout key.pem -out csr.pem -subj /CN=tool.example",
		"x509 -req -in csr.pem -CA ca.pem -CAkey ca.key -set_serial 1 -days 36500 -out crt.pem",
	} {
		if err := run(strings.Fields(args)...); err != nil {
			t.Fatal(err)
		}
	}
	return run, read
}

func TestParseOpenSSLPKCS12(t *testing.T) {
	run, read := openssl(t)
	for name, args := range map[string]string{
		"modern":          "-passout env:PW",
		"RC2":             "-passout env:PW -legacy",
		"3DES":            "-passout env:PW -legacy -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES",
		"RC2-128 2DES":    "-passout env:PW -legacy -certpbe PBE-SHA1-RC2-128 -keypbe PBE-SHA1-2DES",
		"AES SHA-512 MAC": "-passout env:PW -macalg sha512 -keypbe AES-128-CBC -certpbe AES-192-CBC",
		"PBMAC1":          "-passout env:PW -pbmac1_pbkdf2",
		"no MAC":          "-passout env:PW -nomac",
		"empty password":  "-passout pass:",
		"plain":           "-passout pass: -keypbe NONE -certpbe NONE -nomac",
	} {
		t.Run(name, func(t *testing.T) {
			err := run(strings.Fields("pkcs12 -export -in crt.pem -inkey key.pem -certfile ca.pem -out x.p12 " + args)...)
			if err != nil && name == "PBMAC1" {
				t.Skip("needs OpenSSL 3.4")
			}
			if err != nil {
				t.Fatal(err)
			}
			in := NewInput("x.p12", read("x.p12"))
			got := onlyCertificate(t, parse(t, Options{Passwords: NewPasswords("wrong", fixturePassword)}, in))
			checkKey(t, got)
			if got.ChainStatus != ChainComplete {
				t.Errorf("chain status %s", got.ChainStatus)
			}
			for _, passwords := range []Passwords{{}, NewPasswords("wrong", "also wrong")} { // pragma: allowlist secret
				report := parse(t, Options{Passwords: passwords}, in)
				if !strings.Contains(args, "env:PW") {
					onlyCertificate(t, report)
					continue
				}
				if len(report.Certificates) != 0 {
					t.Error("opened without the password")
				}
				wantFinding(t, report.Files[0].Findings, CodeEncrypted, Error)
			}
		})
	}
}

func TestParseOpenSSLKeysAndText(t *testing.T) {
	run, read := openssl(t)
	for _, args := range []string{
		"pkcs8 -topk8 -in key.pem -outform DER -out pbes2.p8 -passout env:PW",
		"pkcs8 -topk8 -in key.pem -outform DER -out des3.p8 -passout env:PW -v2 des3 -v2prf hmacWithSHA1",
		"pkcs8 -topk8 -in key.pem -outform DER -out pbe-sha1.p8 -passout env:PW -v1 PBE-SHA1-3DES",
		"pkcs8 -topk8 -in key.pem -outform DER -out scrypt.p8 -passout env:PW -scrypt",
		"rsa -in key.pem -aes256 -traditional -passout env:PW -out legacy.pem",
		"rsa -in key.pem -aes256 -passout env:PW -out pkcs8.pem",
		"pkcs12 -export -nokeys -in crt.pem -passout env:PW -out certificate-only.p12",
		"pkcs12 -export -in crt.pem -inkey key.pem -passout env:PW -out x.p12",
		"pkcs12 -in x.p12 -passin env:PW -passout env:PW -out bag.pem",
		"x509 -in crt.pem -text -trustout -addtrust serverAuth -out trusted.pem",
	} {
		if err := run(strings.Fields(args)...); err != nil {
			t.Fatal(err)
		}
	}
	opts := Options{Passwords: NewPasswords("wrong", fixturePassword)}
	for _, files := range [][]string{
		{"certificate-only.p12", "pbes2.p8"}, {"crt.pem", "des3.p8"}, {"crt.pem", "pbe-sha1.p8"},
		{"crt.pem", "legacy.pem"}, {"trusted.pem", "pkcs8.pem"}, {"bag.pem"},
	} {
		inputs := make([]Input, 0, len(files))
		for _, name := range files {
			inputs = append(inputs, NewInput(name, read(name)))
		}
		t.Log(files)
		checkKey(t, onlyCertificate(t, parse(t, opts, inputs...)))
		report := parse(t, Options{}, inputs[len(inputs)-1])
		wantFinding(t, report.Files[0].Findings, CodeEncrypted, Error)
	}
	report := parse(t, opts, NewInput("scrypt.p8", read("scrypt.p8")))
	wantFinding(t, report.Files[0].Findings, CodeEncrypted, Error)

	// OpenSSL marks a self-signed server certificate as a CA.
	if err := run(strings.Fields("req -x509 -key key.pem -out self.pem -days 36500 -subj /CN=self.example")...); err != nil {
		t.Fatal(err)
	}
	got := onlyCertificate(t, parse(t, Options{}, NewInput("self.pem", read("self.pem")), NewInput("key.pem", read("key.pem"))))
	if checkKey(t, got); got.ChainStatus != ChainSelfSigned || !got.IsCA {
		t.Errorf("%+v", got)
	}
}

func TestParseGoPKCS12(t *testing.T) {
	root, _ := pki(t, "P12")
	password := "pässword ✓" // pragma: allowlist secret
	for name, encoder := range map[string]*pkcs12.Encoder{
		"RC2": pkcs12.LegacyRC2, "3DES": pkcs12.LegacyDES, "modern": pkcs12.Modern2023, "2026": pkcs12.Modern2026, "passwordless": pkcs12.Passwordless,
	} {
		for _, key := range []crypto.Signer{rsaKey(t, 2048), ecKey(t), edKey(t)} {
			c := issue(t, &root, "p12.example", key, withDNS("p12.example"))
			pw := password
			if name == "passwordless" {
				pw = ""
			}
			data, err := encoder.Encode(key, c.cert, []*x509.Certificate{root.cert}, pw)
			if err != nil {
				t.Fatal(name, err)
			}
			got := onlyCertificate(t, parse(t, Options{Passwords: NewPasswords(password)}, NewInput("x.pfx", data)))
			checkKey(t, got)
			if got.ChainStatus != ChainComplete {
				t.Errorf("%s: %+v", name, got)
			}
		}
	}
}

func TestParseLegacyEncryptedPEM(t *testing.T) {
	c := issue(t, nil, "old.example", rsaKey(t, 2048), withDNS("old.example"))
	der := x509.MarshalPKCS1PrivateKey(c.key.(*rsa.PrivateKey))
	for _, alg := range []x509.PEMCipher{x509.PEMCipherDES, x509.PEMCipher3DES, x509.PEMCipherAES256} {
		//nolint:staticcheck // The format under test.
		block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", der, []byte("hunter2"), alg)
		if err != nil {
			t.Fatal(err)
		}
		in := input("old.pem", pemBlock("CERTIFICATE", c.cert.Raw), pem.EncodeToMemory(block))
		// Many wrong passwords, so that some give plausible padding.
		wrong := make([]string, 0, maxPasswords)
		for i := range maxPasswords - 1 {
			wrong = append(wrong, strings.Repeat("x", i+1))
		}
		checkKey(t, onlyCertificate(t, parse(t, Options{Passwords: NewPasswords(append(wrong, "hunter2")...)}, in)))
		report := parse(t, Options{Passwords: NewPasswords(wrong...)}, in)
		wantFinding(t, report.Files[0].Findings, CodeEncrypted, Error)
		if onlyCertificate(t, report).HasKey {
			t.Error("key without its password")
		}
	}
}

func TestLimits(t *testing.T) {
	c := leaf(t, nil, "limit.example")
	ctx := context.Background()
	for name, tc := range map[string]struct {
		limits Limits
		inputs []Input
	}{
		"file size":  {Limits{FileSize: 10}, []Input{NewInput("a", make([]byte, 11))}},
		"file count": {Limits{Files: 1}, []Input{NewInput("a", nil), NewInput("b", nil)}},
	} {
		if _, err := Parse(ctx, Options{Limits: tc.limits}, tc.inputs...); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := Parse(ctx, Options{Passwords: NewPasswords(make([]string, maxPasswords+1)...)}); err == nil {
		t.Error("too many passwords were accepted")
	}

	report := parse(t, Options{Limits: Limits{Blocks: 2}}, input("a.pem", c.certPEM(), c.certPEM(), c.certPEM()))
	wantFinding(t, report.Files[0].Findings, CodeLimit, Error)
	if !report.Truncated || report.Files[0].Certificates != 2 {
		t.Errorf("block limit: %+v", report)
	}
	report = parse(t, Options{Limits: Limits{Certificates: 1}}, input("a.pem", c.certPEM(), c.keyPEM(t)))
	wantFinding(t, report.Findings, CodeLimit, Error)
	if !report.Truncated {
		t.Error("not marked as truncated")
	}
}

// TestKDFCost uses files that ask for two billion iterations, visibly and inside the
// encrypted part, where the count can only be seen after the first decryption.
func TestKDFCost(t *testing.T) {
	c := leaf(t, nil, "slow.example")
	const huge = 1<<31 - 1
	pw := passwordCandidates(NewPasswords("pw"))[2]
	costly := mustMarshal(t, encryptedPrivateKeyInfo{Algorithm: pbeAlgorithm(t, huge), Data: make([]byte, 16)})
	inner := mustMarshal(t, []safeBag{{
		Type:  append(slices.Clone(oidPKCS12Bag), 2),
		Value: explicit(costly),
	}})
	hidden := makePFX(t, inner, pw)
	mac, err := pkcs12.Modern2023.WithIterations(1).Encode(c.key, c.cert, nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	var file pfx
	if err := unmarshal(mac, &file); err != nil {
		t.Fatal(err)
	}
	file.MAC.Iterations = huge
	for name, data := range map[string][]byte{
		"MAC": mustMarshal(t, file), "hidden key": hidden, "PKCS#8": costly,
	} {
		start := time.Now()
		report := parse(t, Options{Passwords: NewPasswords("pw")}, NewInput(name+".p12", data))
		if len(report.Files) != 1 {
			t.Fatalf("%s: %+v", name, report)
		}
		wantFinding(t, report.Files[0].Findings, CodeLimit, Error)
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
	}
	// The budget covers the whole file, not each key.
	key := pemBlock("ENCRYPTED PRIVATE KEY", encryptedKey(t, c.key))
	report := parse(t, Options{Passwords: NewPasswords(fixturePassword), Limits: Limits{KDFIterations: 10}}, input("many.pem", bytes.Repeat(key, 10)))
	wantFinding(t, report.Files[0].Findings, CodeLimit, Error)
}

func TestHugeRSAKeysAreRefused(t *testing.T) {
	key := rsaKey(t, 2048)
	der := mustMarshal(t, struct {
		Version               int
		N                     *big.Int
		E                     int
		D, P, Q, DP, DQ, QInv *big.Int
	}{0, new(big.Int).Lsh(key.N, 20_000), 65537, key.D, key.Primes[0], key.Primes[1], key.Precomputed.Dp, key.Precomputed.Dq, key.Precomputed.Qinv})
	report := parse(t, Options{}, NewInput("huge.key", pemBlock("RSA PRIVATE KEY", der)))
	if got := find(report.Files[0].Findings, CodeUnparsable); got == nil || got.Message != errRSABig.Error() {
		t.Errorf("got %+v", report.Files)
	}
}

func TestParseStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Parse(ctx, Options{}, NewInput("a", samplePFX(t, pkcs12.Modern2023))); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}
