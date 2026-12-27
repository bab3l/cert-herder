package certimport

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestSuperseding(t *testing.T) {
	root, _ := pki(t, "Superseding")
	server, client := x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
	type spec struct {
		from, to int // months from now
		key      bool
		uses     []x509.ExtKeyUsage
	}
	both, serverOnly, clientOnly := []x509.ExtKeyUsage{server, client}, []x509.ExtKeyUsage{server}, []x509.ExtKeyUsage{client}
	for name, tc := range map[string]struct {
		certs []spec
		by    []int // index of the superseding certificate, or -1
	}{
		"newer valid":                          {[]spec{{-3, 9, true, nil}, {-1, 11, true, nil}}, []int{1, -1}},
		"newer but expired and without key":    {[]spec{{-10, 2, true, nil}, {-2, -1, false, nil}}, []int{-1, 0}},
		"newer but expired":                    {[]spec{{-10, 2, true, nil}, {-2, -1, true, nil}}, []int{-1, 0}},
		"newer but without key":                {[]spec{{-3, 9, true, nil}, {-1, 11, false, nil}}, []int{-1, -1}},
		"newer but not yet valid":              {[]spec{{-3, 9, true, nil}, {1, 13, true, nil}}, []int{-1, -1}},
		"older without key":                    {[]spec{{-3, 9, false, nil}, {-1, 11, true, nil}}, []int{1, -1}},
		"both without key":                     {[]spec{{-3, 9, false, nil}, {-1, 11, false, nil}}, []int{1, -1}},
		"all expired":                          {[]spec{{-9, -6, true, nil}, {-6, -3, true, nil}}, []int{1, -1}},
		"expired key is not hidden by newer":   {[]spec{{-9, -6, true, nil}, {-6, -3, false, nil}}, []int{-1, -1}},
		"expired prefers the one with key":     {[]spec{{-9, -6, true, nil}, {-3, 9, true, nil}, {-1, 11, false, nil}}, []int{1, -1, -1}},
		"client and server":                    {[]spec{{-3, 1, true, serverOnly}, {-1, 11, true, clientOnly}}, []int{-1, -1}},
		"client authentication dropped":        {[]spec{{-3, 9, true, both}, {-1, 11, true, serverOnly}}, []int{-1, -1}},
		"client authentication dropped, later": {[]spec{{-9, -1, true, both}, {-1, 11, true, serverOnly}}, []int{1, -1}},
		"client authentication gained":         {[]spec{{-3, 9, true, serverOnly}, {-1, 11, true, both}}, []int{1, -1}},
	} {
		t.Run(name, func(t *testing.T) {
			var parts [][]byte
			var prints []string
			for _, s := range tc.certs {
				c := leaf(t, &root, "s.example", validity(testNow.AddDate(0, s.from, 0), testNow.AddDate(0, s.to, 0)),
					func(x *x509.Certificate) { x.ExtKeyUsage = s.uses })
				parts = append(parts, c.certPEM())
				if s.key {
					parts = append(parts, c.keyPEM(t))
				}
				prints = append(prints, fingerprint(c))
			}
			report := parse(t, Options{ExpiresSoon: 40 * 24 * time.Hour}, input("x", parts...))
			byPrint, currentNames := map[string]Certificate{}, map[string]bool{}
			for _, c := range report.Certificates {
				byPrint[c.Fingerprint] = c
				if c.SupersededBy == "" {
					if currentNames[c.SuggestedName] {
						t.Errorf("two current certificates are called %s", c.SuggestedName)
					}
					currentNames[c.SuggestedName] = true
				}
			}
			for i, by := range tc.by {
				got, want := byPrint[prints[i]], ""
				if by >= 0 {
					want = prints[by]
				}
				if got.SupersededBy != want {
					t.Errorf("certificate %d is superseded by %q, want %q", i, got.SupersededBy, want)
				}
				if by >= 0 && got.SuggestedName != byPrint[want].SuggestedName {
					t.Errorf("certificate %d has the name %q", i, got.SuggestedName)
				}
			}
			if name == "client and server" {
				wantFinding(t, byPrint[prints[0]].Findings, CodeExpiresSoon, Warning)
			}
		})
	}
}

func TestCompareTo(t *testing.T) {
	old := leaf(t, nil, "a.example", validity(testNow.AddDate(0, -3, 0), testNow.AddDate(0, 1, 0)))
	next := leaf(t, nil, "a.example")
	found := func(c issued, withKey bool) *Certificate {
		t.Helper()
		in := []Input{NewInput("c.pem", c.certPEM())}
		if withKey {
			in = append(in, NewInput("c.key", c.keyPEM(t)))
		}
		return onlyCertificate(t, parse(t, Options{}, in...))
	}
	future := leaf(t, nil, "a.example", validity(testNow.AddDate(0, 1, 0), testNow.AddDate(2, 0, 0)))
	for name, tc := range map[string]struct {
		c        *Certificate
		other    issued
		otherKey bool
		want     Relation
	}{
		"newer":                       {found(next, true), old, true, Newer},
		"older":                       {found(old, true), next, true, Older},
		"newer without key":           {found(next, false), old, true, Independent},
		"not yet valid":               {found(future, true), old, true, Independent},
		"key only in the expired one": {found(next, false), leaf(t, nil, "a.example", validity(testNow.AddDate(0, -3, 0), testNow.AddDate(0, -1, 0))), true, Independent},
		"other names":                 {found(next, true), leaf(t, nil, "b.example"), true, Unrelated},
		"other key type":              {found(next, true), issue(t, nil, "a.example", rsaKey(t, 2048), withDNS("a.example")), true, Unrelated},
	} {
		if got := tc.c.CompareTo(tc.other.cert, tc.otherKey, testNow); got != tc.want {
			t.Errorf("%s: got %d, want %d", name, got, tc.want)
		}
	}
}

func TestEd25519IsReported(t *testing.T) {
	c := issue(t, nil, "ed.example", edKey(t), withDNS("ed.example"))
	got := onlyCertificate(t, parse(t, Options{}, NewInput("c.pem", c.certPEM()), NewInput("c.key", c.keyPEM(t))))
	checkKey(t, got)
	wantFinding(t, got.Findings, CodeEd25519, Warning)
}
