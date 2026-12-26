package storage

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestExpandPath(t *testing.T) {
	id := uuid.MustParse("6f1c1d3e-0000-4000-8000-000000000001")
	v := PathValues{Tenant: "default", Consumer: "web_team", Name: "*.example.com", CertificateID: id}
	for template, want := range map[string]string{
		"certs/{consumer}/{name}":              "certs/web_team/_wildcard.example.com",
		"{tenant}/tls-{certificate_id}.v1":     "default/tls-" + id.String() + ".v1",
		"a/{tenant}/{consumer}/{name}/current": "a/default/web_team/_wildcard.example.com/current",
	} {
		got, err := ExpandPath(template, v)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", template, got, err, want)
		}
	}
}

func TestExpandPath_BadValues(t *testing.T) {
	for _, name := range []string{
		"", ".", "..", "a..b", ".a", "a.", "a/b", "../x", `a\b`, "a b", "a\n", "a\x00", "a%2fb", "é", "a*", "*", "*.", "*.*.a",
		"a.*.b", "+", "a?b", "a#b", "{name}", "_wildcard.example.com", strings.Repeat("a", 254),
	} {
		if got, err := ExpandPath("certs/{name}", PathValues{Name: name}); err == nil {
			t.Errorf("name %q gave %q", name, got)
		}
	}
	if _, err := ExpandPath("certs/{certificate_id}", PathValues{}); err == nil {
		t.Error("empty certificate ID accepted")
	}
}

func TestValidatePathTemplate(t *testing.T) {
	for _, good := range []string{"{name}", "certs/{consumer}/{name}", "x/{certificate_id}"} {
		if err := ValidatePathTemplate(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "/", "certs", "certs/{consumer}", // nothing tells certificates apart
		"{consumer}-{name}", "{consumer}{name}", // ambiguous
		"/{name}", "{name}/", "a//{name}", "../{name}", "a/./{name}", ".{name}", "{name}.",
		"{name", "name}", "{name}}", "{{name}}", "{}/{name}", "{Name}", "{other}/{name}",
		"a b/{name}", "a*/{name}", "a%2f{name}",
	} {
		if err := ValidatePathTemplate(bad); err == nil {
			t.Errorf("template %q accepted", bad)
		}
	}
}
