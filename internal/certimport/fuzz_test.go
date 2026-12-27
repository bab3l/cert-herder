package certimport

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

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

// FuzzInspectPFX covers the reading of PKCS#12 structure and iteration counts. The MAC
// rejects nearly every changed file, so one seed has none.
func FuzzInspectPFX(f *testing.F) {
	for _, encoder := range []*pkcs12.Encoder{pkcs12.Passwordless, pkcs12.Modern2023, pkcs12.Modern2026, pkcs12.LegacyRC2} {
		f.Add(samplePFX(f, encoder))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cost, err := inspectPFX(data)
		if err == nil && (cost.mac < 0 || cost.content < 0 || cost.hasMAC != (cost.mac > 0)) {
			t.Errorf("impossible cost %+v", cost)
		}
	})
}

// FuzzPFX includes the library.
func FuzzPFX(f *testing.F) {
	for _, encoder := range []*pkcs12.Encoder{pkcs12.Passwordless, pkcs12.Modern2023, pkcs12.Modern2026, pkcs12.LegacyRC2} {
		f.Add(samplePFX(f, encoder))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		left := fuzzLimits.KDFIterations
		content, err := openPFX(context.Background(), data, []string{"", fixturePassword}, &left)
		if (content == nil) == (err == nil) {
			t.Errorf("content %v with error %v", content != nil, err)
		}
		if left < 0 {
			t.Error("the limit was exceeded")
		}
	})
}
