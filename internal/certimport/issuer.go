package certimport

import (
	"bytes"
	"crypto/x509"
	"slices"
	"strings"
	"unicode"
)

// testWords in the name of an issuer mark a CA whose certificates are not for production. A word too many
// only means that a person has to decide.
var testWords = []string{
	"staging", "stage", "stg", "fake", "demo", "dev", "development", "sandbox", "lab", "qa", "uat",
	"nonprod", "nonproduction", "non", "preprod", "preproduction", "pre",
}

func isTestWord(w string) bool {
	return slices.Contains(testWords, w) || strings.HasPrefix(w, "test") || strings.HasSuffix(w, "test")
}

func selfSigned(c *x509.Certificate) bool { return bytes.Equal(c.RawIssuer, c.RawSubject) }

// issuerID is equal for certificates of the same CA. CAs replace their intermediates often, so what
// counts is the organisation and country of the issuer, and whether its name says that it is for tests.
// An issuer without an organisation is only the same as one with exactly the same name.
func issuerID(c *x509.Certificate) string {
	if selfSigned(c) {
		return "self\n" + string(c.RawIssuer)
	}
	organisation := words(c.Issuer.Organization...)
	if len(organisation) == 0 {
		return "name\n" + string(c.RawIssuer)
	}
	kind := "ca\n"
	for _, w := range words(append([]string{c.Issuer.CommonName}, c.Issuer.OrganizationalUnit...)...) {
		if isTestWord(w) {
			kind = "test ca\n"
		}
	}
	return kind + strings.Join(organisation, " ") + "\n" + strings.Join(words(c.Issuer.Country...), " ")
}

// words makes spellings such as "Example, Inc." and "EXAMPLE INC" equal.
func words(texts ...string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.Join(texts, " ")), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// checkIssuers reports current certificates that could be versions of each other, if it were not for
// their issuers. A self-signed one next to one from a CA is probably left over from tests, so only the
// former is reported.
func (a *assembler) checkIssuers(groups [][]*foundCert, out map[*foundCert]*Certificate) {
	type issuers struct{ cas, all map[string]bool }
	found := map[string]issuers{}
	each := func(do func(c *foundCert, version string)) {
		for _, group := range groups {
			c := group[0]
			if v := versionGroup(c.cert); v != "" && a.version(c).state != expired {
				do(c, v)
			}
		}
	}
	each(func(c *foundCert, version string) {
		i, ok := found[version]
		if !ok {
			i = issuers{map[string]bool{}, map[string]bool{}}
			found[version] = i
		}
		i.all[issuerID(c.cert)] = true
		if !selfSigned(c.cert) {
			i.cas[issuerID(c.cert)] = true
		}
	})
	each(func(c *foundCert, version string) {
		i := found[version]
		if len(i.all) > 1 && (selfSigned(c.cert) || len(i.cas) > 1) {
			out[c].Findings.add(CodeOtherIssuer, Warning, "another current certificate has the same names but a different issuer")
		}
	})
}
