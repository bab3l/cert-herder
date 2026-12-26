package certimport

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// fuzzLimits keep one execution short.
var fuzzLimits = Limits{FileSize: 1 << 16, Blocks: 50, KDFIterations: 20_000}

func FuzzParse(f *testing.F) {
	_, ca := pki(f, "Fuzz")
	c := leaf(f, &ca, "fuzz.example")
	f.Add(bytes.Join([][]byte{[]byte("text\r\n"), c.keyPEM(f), ca.certPEM(), c.certPEM()}, nil))
	f.Add(c.cert.Raw)
	f.Add([]byte{0xFE, 0xED, 0xFE, 0xED})
	f.Add([]byte(strings.Repeat(pemBegin, 100)))
	f.Add(encryptedKey(f, c.key))
	f.Add(samplePFX(f, pkcs12.LegacyRC2))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > int(fuzzLimits.FileSize) {
			return
		}
		report := parse(t, Options{Passwords: NewPasswords(fixturePassword), Limits: fuzzLimits}, NewInput("x.pem", data), NewInput("ca.pem", ca.certPEM()))
		text, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(text, []byte("PRIVATE KEY-----")) {
			t.Error("key material in the report")
		}
		for i := range report.Certificates {
			if c := &report.Certificates[i]; c.HasKey {
				checkKey(t, c)
			}
		}
	})
}

// FuzzPFX feeds the PKCS#12 reader directly. The MAC would reject nearly every change,
// so one seed has none: the unencrypted file, which also exposes the inner structure.
func FuzzPFX(f *testing.F) {
	for _, encoder := range []*pkcs12.Encoder{pkcs12.Passwordless, pkcs12.Modern2023, pkcs12.Modern2026, pkcs12.LegacyRC2} {
		f.Add(samplePFX(f, encoder))
	}
	passwords := passwordCandidates(NewPasswords(fixturePassword))
	f.Fuzz(func(t *testing.T, data []byte) {
		budget := &kdfBudget{ctx: context.Background(), left: fuzzLimits.KDFIterations}
		start := time.Now()
		content, err := openPFX(data, passwords, budget, fuzzLimits.Blocks)
		if content == nil && err == nil {
			t.Error("neither content nor an error")
		}
		if budget.left < 0 {
			t.Error("the budget was overdrawn")
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("took %s", d)
		}
	})
}

// FuzzSafeContents skips the encryption, which the fuzzer cannot get past.
func FuzzSafeContents(f *testing.F) {
	pw := passwordCandidates(NewPasswords(fixturePassword))[2]
	f.Add(mustMarshal(f, []safeBag{{Type: append(slices.Clone(oidPKCS12Bag), 2), Value: explicit(encryptedKey(f, ecKey(f)))}}))
	f.Add(mustMarshal(f, []safeBag{{Type: append(slices.Clone(oidPKCS12Bag), 1), Value: explicit([]byte{0x30, 0})}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		parse(t, Options{Passwords: NewPasswords(fixturePassword), Limits: fuzzLimits}, NewInput("x.p12", makePFX(t, bytes.Clone(data), pw)))
	})
}
