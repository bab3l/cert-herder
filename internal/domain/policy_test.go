package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestMatchName(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"a.test", "a.test", true},
		{"a.test", "A.Test", true},
		{"a.test", "aXtest", false},
		{"*.a.test", "x.a.test", true},
		{"*.a.test", "a.test", false},
		{"*.a.test", "x.y.a.test", false},
		{"*.a.test", "*.a.test", true},
		{"icinga-*.a.test", "icinga-1.a.test", true},
		{"icinga-*.a.test", "*.a.test", false}, // covers more than the pattern
		{"x.a.test", "*.a.test", false},
		{"**.a.test", "x.y.a.test", true},
		{"**.a.test", "evila.test", false},
		{"**", "anything.test", true},
	} {
		if got := MatchName(tc.pattern, tc.name); got != tc.want {
			t.Errorf("MatchName(%q, %q) = %v", tc.pattern, tc.name, got)
		}
	}
}

func TestCheckObjectName(t *testing.T) {
	for _, s := range []string{"a", "*.example.com", "A_b-1.c", strings.Repeat("a", 253)} {
		if err := CheckObjectName(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", ".a", "a.", "a..b", "a/b", "a b", "*", "*.", "a.*.b", "**.a", "_wildcard.a", "a\n", "ä", strings.Repeat("a", 254)} {
		if CheckObjectName(s) == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

func TestSecrets_areNeverPrinted(t *testing.T) {
	i := Issuer{Name: "i", Secrets: Secrets{"k": "hush"}}
	var log strings.Builder
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "issuer", i, "secrets", i.Secrets)
	b, err := json.Marshal(i)
	if err == nil {
		t.Error("marshalled an issuer with secrets")
	}
	for _, s := range []string{log.String(), string(b), fmt.Sprintf("%v %+v %#v %s", i, i, i, i.Secrets)} {
		if strings.Contains(s, "hush") {
			t.Errorf("printed %s", s)
		}
	}
}

func TestCheckIssuer(t *testing.T) {
	acme, manual := Certificate{ProviderKind: ProviderKindACME}, Certificate{ProviderKind: ProviderKindManual}
	client, both := &Profile{Name: "mtls", Usage: UsageClient}, &Profile{Usage: UsageBoth}
	for name, tc := range map[string]struct {
		cert    Certificate
		profile *Profile
		issuer  *Issuer
		want    string
	}{
		"own settings":     {acme, nil, nil, ""},
		"configured":       {acme, both, &Issuer{Type: IssuerACME}, ""},
		"client, own":      {acme, client, nil, "client certificates"},
		"client":           {acme, client, &Issuer{Type: IssuerACME}, "client certificates"},
		"manual client":    {manual, client, nil, ""},
		"not built yet":    {acme, nil, &Issuer{Name: "ca", Type: IssuerBuiltin}, "issuer ca has the type builtin"},
		"unused by manual": {manual, nil, &Issuer{Type: IssuerVaultPKI}, ""},
	} {
		err := CheckIssuer(&tc.cert, tc.profile, tc.issuer)
		var invalid InvalidError
		if (err == nil) != (tc.want == "") || err != nil && (!errors.As(err, &invalid) || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
