package certimport

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChainAcrossFiles(t *testing.T) {
	root, upper := pki(t, "Deep")
	lower := issue(t, &upper, "Deep Lower CA", ecKey(t), isCA)
	c := leaf(t, &lower, "deep.example")
	inputs := []Input{input("a.pem", upper.certPEM()), input("b.pem", c.certPEM()), input("c.pem", lower.certPEM()), input("d.pem", c.keyPEM(t))}

	got := onlyCertificate(t, parse(t, Options{}, inputs...))
	if got.ChainStatus != ChainOpen || string(got.ChainPEM()) != string(lower.certPEM())+string(upper.certPEM()) {
		t.Errorf("without the root: %s %v", got.ChainStatus, got.Chain)
	}
	wantFinding(t, got.Findings, CodeIncompleteChain, Info)

	got = onlyCertificate(t, parse(t, Options{}, append(inputs, input("root.pem", root.certPEM()))...))
	if got.ChainStatus != ChainComplete || len(got.Chain) != 2 || find(got.Findings, CodeIncompleteChain) != nil {
		t.Errorf("with the root: %+v", got)
	}

	got = onlyCertificate(t, parse(t, Options{}, inputs[1], inputs[3], inputs[0]))
	if got.ChainStatus != ChainMissing || len(got.Chain) != 0 {
		t.Errorf("without the issuer: %+v", got)
	}
	wantFinding(t, got.Findings, CodeIncompleteChain, Warning)
}

func TestWrongChain(t *testing.T) {
	_, ca := pki(t, "Right")
	_, other := pki(t, "Other")
	c := leaf(t, &ca, "chain.example")
	got := onlyCertificate(t, parse(t, Options{}, input("full.pem", c.certPEM(), c.keyPEM(t), other.certPEM()), input("ca.pem", ca.certPEM())))
	wantFinding(t, got.Findings, CodeWrongChain, Warning)
	if len(got.Chain) != 1 || string(got.ChainPEM()) != string(ca.certPEM()) {
		t.Error("the right issuer from another file was not used")
	}

	// Same name but another key.
	impostor := issue(t, nil, "Right Issuing CA", ecKey(t), isCA)
	got = onlyCertificate(t, parse(t, Options{}, input("full.pem", c.certPEM(), impostor.certPEM())))
	if got.ChainStatus != ChainMissing {
		t.Errorf("accepted an issuer with the wrong key: %+v", got)
	}
	wantFinding(t, got.Findings, CodeWrongChain, Warning)
}

func TestCrossSignedRootIsNotAWrongChain(t *testing.T) {
	root, ca := pki(t, "New")
	old := issue(t, nil, "Old Root", ecKey(t), isCA)
	cross := issue(t, &old, "New Root", root.key, isCA)
	c := leaf(t, &ca, "cross.example")
	got := onlyCertificate(t, parse(t, Options{},
		input("full.pem", c.certPEM(), ca.certPEM(), cross.certPEM()), input("root.pem", root.certPEM())))
	if got.ChainStatus != ChainComplete || len(got.Chain) != 1 || find(got.Findings, CodeWrongChain) != nil {
		t.Errorf("%+v", got)
	}
}

// Two authorities that signed each other must not send the chain builder in circles.
func TestCircularCrossSigning(t *testing.T) {
	a := issue(t, nil, "A", ecKey(t), isCA)
	b := issue(t, nil, "B", ecKey(t), isCA)
	aByB, bByA := issue(t, &b, "A", a.key, isCA), issue(t, &a, "B", b.key, isCA)
	c := leaf(t, &a, "loop.example")
	got := onlyCertificate(t, parse(t, Options{}, input("x", c.certPEM(), aByB.certPEM(), bByA.certPEM())))
	if got.ChainStatus != ChainOpen || len(got.Chain) != 2 {
		t.Errorf("%+v", got)
	}
}

func TestVersionsAndSharedKeys(t *testing.T) {
	root, _ := pki(t, "Versions")
	key := ecKey(t)
	year := func(n int) certOption {
		from := testNow.AddDate(n, -1, 0)
		return validity(from, from.AddDate(1, 0, 0))
	}
	oldest := issue(t, &root, "v.example", key, withDNS("v.example", "www.v.example"), year(-2))
	older := issue(t, &root, "v.example", key, withDNS("WWW.v.example", "v.example"), year(-1))
	newest := issue(t, &root, "v.example", ecKey(t), withDNS("v.example", "www.v.example"), year(0))
	rsaTwin := issue(t, &root, "v.example", rsaKey(t, 2048), withDNS("v.example", "www.v.example"), year(0))
	other := issue(t, &root, "other.example", key, withDNS("other.example"))

	report := parse(t, Options{}, input("all", oldest.certPEM(), newest.certPEM(), older.certPEM(), rsaTwin.certPEM(), other.certPEM(), other.keyPEM(t)))
	byPrint := map[string]Certificate{}
	for _, c := range report.Certificates {
		byPrint[c.Fingerprint] = c
	}
	get := func(i issued) Certificate { return byPrint[fingerprint(i)] }
	n := get(newest)
	if n.SupersededBy != "" || !slices.Equal(n.Supersedes, []string{fingerprint(older), fingerprint(oldest)}) {
		t.Errorf("newest: %+v", n)
	}
	for _, i := range []issued{older, oldest} {
		c := get(i)
		if c.SupersededBy != n.Fingerprint || c.SuggestedName != n.SuggestedName {
			t.Errorf("old version: %+v", c)
		}
		wantFinding(t, c.Findings, CodeExpired, Info)
		wantFinding(t, c.Findings, CodeSharedKey, Info)
	}
	if c := get(rsaTwin); c.SupersededBy != "" || len(c.Supersedes) != 0 || c.SuggestedName == n.SuggestedName {
		t.Errorf("the RSA certificate should stand alone: %+v", c)
	}
	wantFinding(t, get(other).Findings, CodeSharedKey, Warning)
	if find(n.Findings, CodeSharedKey) != nil {
		t.Error("the newest version has its own key")
	}
}

func fingerprint(i issued) string {
	sum := sha256.Sum256(i.cert.Raw)
	return hex.EncodeToString(sum[:])
}

func TestValidityFindings(t *testing.T) {
	root, _ := pki(t, "Dates")
	for _, tc := range []struct {
		from, to time.Time
		code     Code
		severity Severity
	}{
		{testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -1), CodeExpired, Error},
		{testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, 29), CodeExpiresSoon, Warning},
		{testNow.AddDate(0, 0, 1), testNow.AddDate(1, 0, 0), CodeNotYetValid, Warning},
		{testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, 31), "", ""},
	} {
		c := leaf(t, &root, "d.example", validity(tc.from, tc.to))
		got := onlyCertificate(t, parse(t, Options{}, input("x", c.certPEM(), c.keyPEM(t), root.certPEM())))
		if tc.code == "" {
			if len(got.Findings) != 0 {
				t.Errorf("unexpected %+v", got.Findings)
			}
			continue
		}
		wantFinding(t, got.Findings, tc.code, tc.severity)
	}
	expired := issue(t, &root, "Expired CA", ecKey(t), isCA, validity(testNow.AddDate(-2, 0, 0), testNow.AddDate(-1, 0, 0)))
	c := leaf(t, &expired, "e.example")
	wantFinding(t, onlyCertificate(t, parse(t, Options{}, input("x", c.certPEM(), expired.certPEM()))).Findings, CodeExpiredChain, Warning)
}

func TestWeakCryptography(t *testing.T) {
	ca := issue(t, nil, "Weak Root", rsaKey(t, 2048), isCA)
	weak := issue(t, &ca, "weak.example", rsaKey(t, 1024), withDNS("weak.example"))
	got := onlyCertificate(t, parse(t, Options{}, input("x", weak.certPEM(), ca.certPEM(), weak.keyPEM(t))))
	wantFinding(t, got.Findings, CodeWeakKey, Warning)
	if find(got.Findings, CodeWeakSignature) != nil {
		t.Error("SHA-256 reported as weak")
	}
	report := parse(t, Options{}, input("k", weak.keyPEM(t)))
	wantFinding(t, report.Keys[0].Findings, CodeWeakKey, Warning)
	wantFinding(t, report.Keys[0].Findings, CodeKeyWithoutCertificate, Warning)

	sha1 := sha1Certificate(t, ca, "sha1.example")
	got = onlyCertificate(t, parse(t, Options{}, input("x", sha1, ca.certPEM())))
	wantFinding(t, got.Findings, CodeWeakSignature, Warning)
	if got.ChainStatus != ChainComplete {
		t.Errorf("SHA-1 chain: %s", got.ChainStatus)
	}
}

func TestAuthoritiesAndLeaves(t *testing.T) {
	root, ca := pki(t, "Kinds")
	report := parse(t, Options{}, input("ca.pem", root.certPEM(), root.keyPEM(t), ca.certPEM()))
	if len(report.CAs) != 2 || len(report.Certificates) != 0 || len(report.Keys) != 0 {
		t.Fatalf("%+v", report)
	}
	i := slices.IndexFunc(report.CAs, func(c Certificate) bool { return c.HasKey })
	wantFinding(t, report.CAs[i].Findings, CodeCAKey, Warning)

	for _, tc := range []struct {
		cn     string
		option certOption
		leaf   bool
	}{
		{"server.example", isCA, true},
		{"My Server", func(c *x509.Certificate) { c.IsCA, c.IPAddresses = true, []net.IP{{10, 0, 0, 1}} }, true},
		{"client", func(*x509.Certificate) {}, true},
		{"Example.com Root CA", isCA, false},
	} {
		report := parse(t, Options{}, input("x", issue(t, nil, tc.cn, ecKey(t), tc.option).certPEM()))
		if (len(report.Certificates) == 1) != tc.leaf {
			t.Errorf("%s: leaf %v, want %v", tc.cn, !tc.leaf, tc.leaf)
		}
		if tc.leaf {
			wantFinding(t, report.Certificates[0].Findings, CodeSelfSigned, Info)
			wantFinding(t, report.Certificates[0].Findings, CodeNoKey, Warning)
		}
	}
}

func TestNames(t *testing.T) {
	for _, tc := range []struct {
		cn        string
		dns       []string
		names     []string
		suggested string
	}{
		{"cn.example", []string{"San.Example", "b.example"}, []string{"san.example", "b.example"}, "cn.example"},
		{"cn.example", nil, []string{"cn.example"}, "cn.example"},
		{"", []string{"*.wild.example"}, []string{"*.wild.example"}, "wildcard.wild.example"},
		{"../../etc/passwd", nil, []string{"../../etc/passwd"}, "etc-passwd"},
		{"Jörg Müller", nil, []string{"Jörg Müller"}, "j-rg-m-ller"},
		{"red\x1b[31m\nalert", nil, []string{"red\uFFFD[31m\uFFFDalert"}, "red-31m-alert"},
	} {
		c := issue(t, nil, tc.cn, ecKey(t), withDNS(tc.dns...), func(x *x509.Certificate) { x.IsCA = false })
		got := onlyCertificate(t, parse(t, Options{}, input("x", c.certPEM())))
		if !slices.Equal(got.Names, tc.names) || got.SuggestedName != tc.suggested {
			t.Errorf("%q: names %q, suggested %q", tc.cn, got.Names, got.SuggestedName)
		}
	}
	nameless := issue(t, nil, "", ecKey(t))
	if got := onlyCertificate(t, parse(t, Options{}, input("x", nameless.certPEM()))); !strings.HasPrefix(got.SuggestedName, "certificate-") {
		t.Errorf("nameless: %q", got.SuggestedName)
	}
}

// TestManyPossibleIssuers has every certificate claim every other as its issuer. In
// truth they were all signed with a key that is not there.
func TestManyPossibleIssuers(t *testing.T) {
	key, other := ecKey(t), ecKey(t)
	var parts [][]byte
	parent := issued{cert: &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Same"}}, key: key}
	for range 300 {
		parts = append(parts, issue(t, &parent, "Same", other, isCA, func(c *x509.Certificate) { c.SubjectKeyId = []byte{1} }).certPEM())
	}
	report := parse(t, Options{}, input("x", parts...))
	wantFinding(t, report.Findings, CodeLimit, Error)
	if !report.Truncated || len(report.CAs) != 300 {
		t.Errorf("truncated %v, %d authorities", report.Truncated, len(report.CAs))
	}
}

func TestReportDoesNotDependOnInputOrder(t *testing.T) {
	root, ca := pki(t, "Order")
	a, b := leaf(t, &ca, "a.example"), leaf(t, &ca, "b.example")
	inputs := []Input{input("1", root.certPEM(), a.keyPEM(t)), input("2", b.certPEM(), a.certPEM()), input("3", ca.certPEM(), a.certPEM()), input("4", ecKeyPEM(t)), input("5", ecKeyPEM(t))}
	want := encode(t, parse(t, Options{}, inputs...))
	slices.Reverse(inputs)
	if got := encode(t, parse(t, Options{}, inputs...)); !reflect.DeepEqual(got, want) {
		t.Errorf("reports differ:\n%s\n%s", got, want)
	}
}

// Two generations of a self-signed server certificate must not count as each other's issuer.
func TestSelfSignedGenerations(t *testing.T) {
	noKeyID := func(c *x509.Certificate) { c.SubjectKeyId = nil }
	old := issue(t, nil, "nas.example", ecKey(t), noKeyID, validity(testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 1, 0)))
	current := issue(t, nil, "nas.example", ecKey(t), isCA)
	report := parse(t, Options{}, input("x", old.certPEM(), current.certPEM()))
	if len(report.Certificates) != 2 || len(report.CAs) != 0 {
		t.Fatalf("%+v", report)
	}
	for _, c := range report.Certificates {
		if c.ChainStatus != ChainSelfSigned || len(c.Chain) != 0 {
			t.Errorf("%+v", c)
		}
	}
}

// Without key identifiers only the signature tells two authorities of one name apart.
func TestSameNameWithoutKeyIdentifiers(t *testing.T) {
	// CreateCertificate adds a key identifier when IsCA is set, so write the extension by hand.
	bareCA := func(c *x509.Certificate) {
		c.BasicConstraintsValid = false
		c.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}}
	}
	right := issue(t, nil, "Twin CA", ecKey(t), bareCA)
	// Valid for longer, so it would be preferred if both seemed to fit.
	wrong := issue(t, nil, "Twin CA", ecKey(t), bareCA, validity(testNow.AddDate(-1, 0, 0), testNow.AddDate(9, 0, 0)))
	c := leaf(t, &right, "twin.example")
	if !right.cert.IsCA || !wrong.cert.IsCA || len(right.cert.SubjectKeyId)+len(wrong.cert.SubjectKeyId)+len(c.cert.AuthorityKeyId) != 0 {
		t.Fatal("the certificates are not what this test needs")
	}
	got := onlyCertificate(t, parse(t, Options{}, input("leaf", c.certPEM()), input("right", right.certPEM()), input("wrong", wrong.certPEM())))
	if got.ChainStatus != ChainComplete {
		t.Errorf("with both: %+v", got)
	}
	got = onlyCertificate(t, parse(t, Options{}, input("full.pem", c.certPEM(), wrong.certPEM())))
	if got.ChainStatus != ChainMissing {
		t.Errorf("accepted the wrong authority: %+v", got)
	}
	wantFinding(t, got.Findings, CodeWrongChain, Warning)
}

// TestIssuerSearchIsNotQuadratic counts how often ctx is consulted, which happens for
// every candidate.
func TestIssuerSearchIsNotQuadratic(t *testing.T) {
	const n = 400
	key := ecKey(t)
	var parts [][]byte
	for range n {
		parts = append(parts, issue(t, nil, "same.example", key).certPEM()) // end-entity certificates
		ca := issue(t, nil, "Same CA", ecKey(t), isCA)
		parts = append(parts, ca.certPEM(), issue(t, &ca, "same.example", key).certPEM())
	}
	ctx := &countingContext{Context: context.Background()}
	report, err := Parse(ctx, Options{Now: testNow, Limits: Limits{Blocks: 3 * n}}, input("x", parts...))
	if err != nil {
		t.Fatal(err)
	}
	if ctx.calls > 20*n || report.Truncated {
		t.Errorf("%d steps for %d certificates, truncated %v", ctx.calls, 3*n, report.Truncated)
	}
}

type countingContext struct {
	context.Context
	calls int
}

func (c *countingContext) Err() error {
	c.calls++
	return c.Context.Err()
}
