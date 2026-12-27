package certimport

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func ca(t *testing.T, name pkix.Name) *issued {
	t.Helper()
	c := issue(t, nil, name.CommonName, ecKey(t), isCA, func(c *x509.Certificate) { c.Subject = name })
	return &c
}

func TestIssuers(t *testing.T) {
	name := func(cn, org string) pkix.Name {
		n := pkix.Name{CommonName: cn, Country: []string{"US"}}
		if org != "" {
			n.Organization = []string{org}
		}
		return n
	}
	r10 := name("R10", "Let's Encrypt")
	german := r10
	german.Country = []string{"DE"}
	for label, tc := range map[string]struct {
		old, next *issued // nil is self-signed
		same      bool
	}{
		"another intermediate":        {ca(t, r10), ca(t, name("E5", "Let's Encrypt")), true},
		"another spelling":            {ca(t, name("A", "Example, Inc.")), ca(t, name("B", "EXAMPLE INC")), true},
		"staging in the organisation": {ca(t, r10), ca(t, name("(STAGING) Riddling Rhubarb R12", "(STAGING) Let's Encrypt")), false},
		"staging in the name":         {ca(t, r10), ca(t, name("(STAGING) Riddling Rhubarb R12", "Let's Encrypt")), false},
		"UAT":                         {ca(t, r10), ca(t, name("Riddling UAT R12", "Let's Encrypt")), false},
		"non-prod":                    {ca(t, r10), ca(t, name("Riddling Non-Prod R12", "Let's Encrypt")), false},
		"joined word":                 {ca(t, r10), ca(t, name("RiddlingTest R12", "Let's Encrypt")), false},
		"two staging intermediates":   {ca(t, name("(STAGING) A", "Let's Encrypt")), ca(t, name("(STAGING) B", "Let's Encrypt")), true},
		"another CA":                  {ca(t, r10), ca(t, name("R10", "Other CA")), false},
		"another country":             {ca(t, r10), ca(t, german), false},
		"same name, no organisation":  {ca(t, name("CA 1", "")), ca(t, name("CA 1", "")), true},
		"other name, no organisation": {ca(t, name("CA 1", "")), ca(t, name("CA 2", "")), false},
		"self-signed after a CA":      {ca(t, r10), nil, false},
		"CA after self-signed":        {nil, ca(t, r10), false},
		"both self-signed":            {nil, nil, true},
	} {
		t.Run(label, func(t *testing.T) {
			old := leaf(t, tc.old, "s.example", validity(testNow.AddDate(0, -3, 0), testNow.AddDate(0, 9, 0)))
			next := leaf(t, tc.next, "s.example", validity(testNow.AddDate(0, -1, 0), testNow.AddDate(0, 11, 0)))
			report := parse(t, Options{}, input("x", old.certPEM(), old.keyPEM(t), next.certPEM(), next.keyPEM(t)))
			relation := OtherIssuer
			if tc.same {
				relation = Newer
			}
			for i := range report.Certificates {
				c := &report.Certificates[i]
				if c.Fingerprint == fingerprint(next) {
					if got := c.CompareTo(old.cert, true, testNow); got != relation {
						t.Errorf("CompareTo: got %d, want %d", got, relation)
					}
				} else if (c.SupersededBy != "") != tc.same {
					t.Errorf("superseded by %q", c.SupersededBy)
				}
				// Next to one from a CA, only the self-signed one is suspect.
				mixed := (tc.old == nil) != (tc.next == nil)
				isSelf := c.ChainStatus == ChainSelfSigned
				if want := !tc.same && (!mixed || isSelf); (find(c.Findings, CodeOtherIssuer) != nil) != want {
					t.Errorf("%s: findings %v, want other_issuer: %v", c.Issuer, c.Findings, want)
				}
				if mixed && (c.SuggestedName == "s.example") == isSelf {
					t.Errorf("%s got the name %s", c.Issuer, c.SuggestedName)
				}
			}
		})
	}
}

func TestExpiredLeftoverIsNoOtherIssuer(t *testing.T) {
	expired := leaf(t, nil, "s.example", validity(testNow.AddDate(0, -3, 0), testNow.AddDate(0, -1, 0)))
	valid := leaf(t, ca(t, pkix.Name{CommonName: "CA"}), "s.example")
	for _, c := range parse(t, Options{}, input("x", expired.certPEM(), valid.certPEM())).Certificates {
		if find(c.Findings, CodeOtherIssuer) != nil {
			t.Errorf("%s: %v", c.Issuer, c.Findings)
		}
	}
}
