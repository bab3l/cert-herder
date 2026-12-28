package domain

import (
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// normalizePatterns lower-cases name patterns and checks them. At least one is required, so that
// nobody has to guess what an empty list means.
func normalizePatterns(patterns []string) ([]string, error) {
	if len(patterns) == 0 || len(patterns) > maxItems {
		return nil, invalidf("name_patterns must have 1 to %d entries; use ** to permit every name", maxItems)
	}
	out := make([]string, len(patterns))
	for i, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if !namePattern.MatchString(p) || strings.Contains(p, "***") {
			return nil, invalidf("name_patterns[%d] is invalid", i)
		}
		out[i] = p
	}
	return out, nil
}

// MatchName reports whether a certificate name fits a pattern. * stands for one or more characters
// within a label, and ** for one or more characters including dots. A wildcard name such as
// *.example.com fits only where every name it covers would.
func MatchName(pattern, name string) bool {
	expr := regexp.QuoteMeta(strings.ToLower(pattern))
	expr = strings.ReplaceAll(expr, `\*\*`, `.+`)
	expr = strings.ReplaceAll(expr, `\*`, `[^.]+`)
	ok, err := regexp.MatchString(`^`+expr+`$`, strings.ToLower(name))
	return err == nil && ok
}

func permitsNames(patterns, names []string) error {
	for _, n := range names {
		if !slices.ContainsFunc(patterns, func(p string) bool { return MatchName(p, n) }) {
			return invalidf("name %q is not permitted", n)
		}
	}
	return nil
}

// CheckPolicy reports whether the consumer and profile, either of which may be nil, permit the
// certificate. Policies can change later, so check again before issuing.
func CheckPolicy(c *Certificate, consumer *Consumer, profile *Profile) error {
	if profile != nil {
		if err := permitsNames(profile.NamePatterns, c.Domains); err != nil {
			return invalidf("profile %s: %s", profile.Name, err)
		}
	}
	if consumer == nil {
		return nil
	}
	if err := permitsNames(consumer.NamePatterns, c.Domains); err != nil {
		return invalidf("consumer %s: %s", consumer.Name, err)
	}
	allowed := func(list []uuid.UUID, id *uuid.UUID) bool { return id == nil || slices.Contains(list, *id) }
	if !allowed(consumer.ProfileIDs, c.ProfileID) {
		return invalidf("consumer %s may not use this profile", consumer.Name)
	}
	if !allowed(consumer.IssuerIDs, c.IssuerID) {
		return invalidf("consumer %s may not use this issuer", consumer.Name)
	}
	return nil
}

// CheckIssuer reports whether the certificate can come from its issuer, given its profile. profile may be
// nil, and issuer is nil for a certificate that names an ACME CA itself.
func CheckIssuer(c *Certificate, profile *Profile, issuer *Issuer) error {
	if !c.ProviderKind.Automatic() {
		return nil
	}
	if issuer != nil && issuer.Type.ProviderKind() != c.ProviderKind {
		return invalidf("issuer %s has the type %s, which needs the provider_kind %s", issuer.Name, issuer.Type, issuer.Type.ProviderKind())
	}
	if c.ProviderKind == ProviderKindInternal {
		if issuer == nil {
			return invalidf("the certificate has no issuer")
		}
		return nil
	}
	if profile != nil && profile.Usage == UsageClient {
		return invalidf("profile %s is for client certificates, which ACME CAs do not issue", profile.Name)
	}
	return nil
}
