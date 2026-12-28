package domain

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// InvalidError describes input that breaks a rule. Its text is safe to show to the caller.
type InvalidError string

func (e InvalidError) Error() string { return string(e) }

func invalidf(format string, args ...any) error { return InvalidError(fmt.Sprintf(format, args...)) }

const (
	maxName     = 253 // the longest DNS name
	maxText     = 4096
	maxPEM      = 256 << 10
	maxItems    = 100
	maxDuration = 10 * 365 * 24 * 60 * 60 // seconds
)

var (
	objectName  = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)
	hostName    = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	namePattern = regexp.MustCompile(`^[a-z0-9_.:*-]{1,253}$`)
	hostedZone  = regexp.MustCompile(`^[A-Z0-9]{1,32}$`)
	awsRegion   = regexp.MustCompile(`^[a-z]{2}[a-z0-9-]{1,30}$`)
	awsRole     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	pathSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// CheckObjectName allows names that fit in one segment of a delivery path, where a leading "*." is
// written as "_wildcard.".
func CheckObjectName(s string) error {
	if len(s) > maxName || !objectName.MatchString(s) || strings.HasPrefix(s, "_wildcard.") {
		return invalidf("name must have 1 to %d letters, digits, dots, dashes or underscores, with single dots only between other characters; it may start with *. but not with _wildcard.", maxName)
	}
	return nil
}

// checkLabel allows free text for people to read.
func checkLabel(field, s string) error {
	if s == "" || len(s) > 200 || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return invalidf("%s must have 1 to 200 printable characters", field)
	}
	return nil
}

// NormalizeNames lower-cases host names and IP addresses for a certificate, and checks them.
func NormalizeNames(names []string) ([]string, error) {
	if len(names) == 0 || len(names) > maxItems {
		return nil, invalidf("domains must have 1 to %d entries", maxItems)
	}
	out := make([]string, len(names))
	for i, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		// A zone names an interface of one computer, and a certificate cannot have it.
		if a, err := netip.ParseAddr(n); a.Zone() != "" || err != nil && (len(n) > 253 || !hostName.MatchString(n)) {
			return nil, invalidf("domains[%d] is not a host name or IP address", i)
		}
		out[i] = n
	}
	return out, nil
}

// PFXPassword reports whether every program can open a PFX file with this password: Java's keytool cannot if it
// has other than printable ASCII characters.
func PFXPassword(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// checkURL allows plain HTTP only in development, because secrets are sent to these addresses.
func checkURL(field, raw string, dev bool) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || len(raw) > maxText || (u.Scheme != "https" && u.Scheme != "http"):
		return invalidf("%s must be an https:// address", field)
	case u.Scheme == "http" && !dev:
		return invalidf("%s must use https; http is allowed only in development mode", field)
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return invalidf("%s must not contain a user name, query or fragment", field)
	}
	return nil
}

func checkEmail(field, s string) error {
	if a, err := mail.ParseAddress(s); err != nil || a.Address != s {
		return invalidf("%s is not an email address", field)
	}
	return nil
}

// checkPath allows slash-separated segments, without . and .. ones.
func checkPath(field, s string) error {
	if len(s) > maxText {
		return invalidf("%s is too long", field)
	}
	for seg := range strings.SplitSeq(s, "/") {
		if !pathSegment.MatchString(seg) || seg == "." || seg == ".." {
			return invalidf("%s must have segments of letters, digits, dots, dashes or underscores, separated by single slashes", field)
		}
	}
	return nil
}

func checkCAs(field, s string) error {
	rest, n := []byte(s), 0
	for len(s) <= maxPEM {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return invalidf("%s must contain only certificates", field)
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return invalidf("%s contains an invalid certificate", field)
		}
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return invalidf("%s must contain PEM certificates and nothing else", field)
	}
	return nil
}

// CheckTime rejects an optional time that cannot be written as RFC 3339 in UTC, and so could be stored
// but not read again.
func CheckTime(field string, t *time.Time) error {
	if t != nil && (t.UTC().Year() < 1 || t.UTC().Year() > 9999) {
		return invalidf("%s must be between the years 1 and 9999 in UTC", field)
	}
	return nil
}

func checkSeconds(field string, v *int) error {
	if v != nil && (*v < 1 || *v > maxDuration) {
		return invalidf("%s must be between 1 and %d", field, maxDuration)
	}
	return nil
}
