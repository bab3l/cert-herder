package certimport

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"
)

// TestSecretsAreNeverPrinted prints everything that holds a key or a password in every
// way, including the forms in which fmt writes byte slices.
func TestSecretsAreNeverPrinted(t *testing.T) {
	const pw = "correct horse battery"
	root, _ := pki(t, "Secret")
	c, orphan := leaf(t, &root, "secret.example"), ecKey(t)
	orphanPEM := issued{key: orphan}.keyPEM(t)
	in := input("a.pem", c.certPEM(), c.keyPEM(t), orphanPEM)
	opts := Options{Now: testNow, Passwords: NewPasswords(pw)}
	report := parse(t, opts, in, NewInput("x.p12", samplePFX(t, pkcs12.Modern2023)), NewInput("bad.key", pemBlock("PRIVATE KEY", append([]byte(pw), 1))))
	if len(report.Keys) != 1 || !report.Certificates[0].HasKey {
		t.Fatalf("%+v", report)
	}

	var secrets []string
	addSecret := func(b []byte) {
		secrets = append(secrets, string(b), hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b),
			strings.Trim(fmt.Sprintf("%d", b), "[]"), strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", b), "[]byte{"), "}"))
	}
	addSecret([]byte(pw))
	addSecret(c.keyPEM(t))
	for _, key := range []any{c.key, orphan} {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		addSecret(der[36:68]) // the private scalar
	}

	var printed []string
	for _, v := range []any{
		report, *report, report.Certificates, report.Certificates[0], &report.Certificates[0], report.Keys, report.Keys[0], &report.Keys[0],
		in, &in, []Input{in}, opts, &opts, opts.Passwords,
		report.Certificates[0].key, newCollector(opts).opts,
	} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			printed = append(printed, fmt.Sprintf(format, v))
		}
		if text, err := json.Marshal(v); err == nil {
			printed = append(printed, string(text))
		}
		var log bytes.Buffer
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "v", v)
		printed = append(printed, log.String())
	}
	for _, text := range printed {
		if strings.Contains(text, "PRIVATE KEY") {
			t.Errorf("a PEM key was printed: %.300s", text)
		}
		for _, secret := range secrets { // pragma: allowlist secret
			if strings.Contains(text, secret) {
				t.Errorf("a secret was printed: %.300s", text)
			}
		}
	}

	// The check itself must be able to find a leak.
	if !strings.Contains(fmt.Sprintf("%v", struct{ b []byte }{[]byte(pw)}), secrets[3]) {
		t.Error("the test does not recognise a printed secret")
	}
}

func TestKeysDoNotSurviveEncoding(t *testing.T) {
	root, _ := pki(t, "JSON")
	c := leaf(t, &root, "json.example")
	report := parse(t, Options{}, input("a", c.certPEM(), c.keyPEM(t)))
	var decoded Report
	if err := json.Unmarshal(encode(t, report), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, err := decoded.Certificates[0].PrivateKeyPEM(); !errors.Is(err, ErrNoPrivateKey) {
		t.Errorf("got %v", err)
	}
	if decoded.Certificates[0].CertificatePEM() != nil || decoded.Certificates[0].Names[0] != "json.example" {
		t.Errorf("%+v", decoded)
	}
}
