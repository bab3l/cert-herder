package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
)

// limited returns what the document limits by number or length in requests, by schema and field.
func limited(doc *openapi3.T) map[string]*openapi3.Schema {
	out := map[string]*openapi3.Schema{}
	seen := map[*openapi3.Schema]bool{}
	var walk func(name string, s *openapi3.SchemaRef)
	walk = func(name string, s *openapi3.SchemaRef) {
		if s == nil || seen[s.Value] {
			return
		}
		seen[s.Value] = true
		if s.Ref != "" {
			name = strings.TrimPrefix(s.Ref, "#/components/schemas/")
		}
		v := s.Value
		if v.Min != nil || v.Max != nil || v.MinLength > 0 || v.MaxLength != nil || v.MinItems > 0 || v.MaxItems != nil {
			out[name] = v
		}
		walk(name+"[]", v.Items)
		for field, p := range v.Properties {
			walk(name+"."+field, p)
		}
	}
	for _, item := range doc.Paths.Map() {
		for _, op := range item.Operations() {
			for _, p := range op.Parameters {
				walk(p.Value.Name, p.Value.Schema)
			}
			if op.RequestBody != nil {
				walk("", op.RequestBody.Value.Content.Get("application/json").Schema)
			}
		}
	}
	return out
}

// edges returns the smallest and largest value or length that the document permits, if it says so.
func edges(s *openapi3.Schema) (low, high *int) {
	number := func(n uint64) *int { return new(int(n)) }
	if s.Min != nil {
		low = new(int(*s.Min))
	}
	if s.Max != nil {
		high = new(int(*s.Max))
	}
	if n := max(s.MinLength, s.MinItems); n > 0 {
		low = number(n)
	}
	for _, n := range []*uint64{s.MaxLength, s.MaxItems} {
		if n != nil {
			high = number(*n)
		}
	}
	return low, high
}

// The server must accept exactly what is within the limits of the document.
func TestConformance_limits(t *testing.T) {
	f, a, _ := newFaultyFixture(t)
	const expires = `"expires_at":"2099-01-01T00:00:00Z"`
	x := func(n int) string { return strings.Repeat("x", n) }
	name := func() string { return "n" + uuid.NewString() }
	list := func(n int, value func(i int) any) string {
		out := []any{}
		for i := range n {
			out = append(out, value(i))
		}
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// send returns whether the request was accepted, and fails unless it otherwise was refused as invalid.
	send := func(method, path, body string, header http.Header) (bool, string) {
		t.Helper()
		w := f.send(a.key, method+" /api/v1"+path, body, header)
		if w.Code >= 300 && w.Code != http.StatusBadRequest {
			t.Errorf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w.Code < 300, w.Body.String()
	}
	// with sends a body made with the number.
	with := func(method, path string, body func(n int) string) func(int) bool {
		return func(n int) bool {
			ok, _ := send(method, path, body(n), nil)
			return ok
		}
	}
	domains := func(n int) string { return list(n, func(i int) any { return fmt.Sprintf("d%d.test", i) }) }
	passwords := func(n int) string { return list(n, func(i int) any { return fmt.Sprint("password", i) }) }
	files := func(n int, dns string) string {
		c := certtest.Server(t, nil, dns).PEM()
		return list(n, func(i int) any { return map[string]any{"name": fmt.Sprintf("%d.pem", i), "content": c} })
	}
	patterns := func(n int) string { return list(n, func(int) any { return "**" }) }
	profile := func(rest string) string {
		return `{"name":"` + name() + `","usage":"server","key_type":"ec256",` + rest + `}`
	}
	profilePath, consumerPath := "/profiles/"+a.ids["/api/v1/profiles"], "/consumers/"+a.ids["/api/v1/consumers"]
	certificatePath, ca := "/certificates/"+a.ids["/api/v1/certificates"], "/issuers/"+a.ids["builtin"]
	manual := "/certificates/" + f.create(a.key, "/certificates", `{"name":"m","provider_kind":"manual","domains":["m.test"]}`) + "/versions"
	tenant := "/tenants/" + a.ids["/api/v1/tenants"] + "/credentials"

	accepts := map[string]func(n int) bool{
		"limit": func(n int) bool { ok, _ := send("GET", fmt.Sprint("/certificates?limit=", n), "", nil); return ok },
		"Idempotency-Key": func(n int) bool {
			ok, _ := send("POST", "/consumers", `{"name":"`+name()+`","name_patterns":["**"]}`, once(x(n)))
			return ok
		},
		"ObjectName": with("POST", "/consumers", func(n int) string { return `{"name":"` + x(n) + `","name_patterns":["**"]}` }),
		"CertificateCreate.domains": with("POST", "/certificates", func(n int) string {
			return `{"name":"` + name() + `","provider_kind":"manual","domains":` + domains(n) + `}`
		}),
		"CertificatePatch.domains": with("PATCH", certificatePath, func(n int) string { return `{"domains":` + domains(n) + `}` }),
		"FileInput.name": with("POST", "/certificates/import", func(n int) string {
			return strings.Replace(`{"files":`+files(1, "file.test")+`}`, "0.pem", x(n), 1)
		}),
		"ImportInput.files": with("POST", "/certificates/import", func(n int) string { return `{"files":` + files(n, "files.test") + `}` }),
		"ImportInput.passwords": with("POST", "/certificates/import", func(n int) string {
			return `{"files":` + files(1, "passwords.test") + `,"passwords":` + passwords(n) + `}`
		}),
		"ImportInput.name": func(n int) bool { // which is refused for one certificate, not for all
			_, body := send("POST", "/certificates/import", `{"name":"`+x(n)+`","files":`+files(1, "name.test")+`}`, nil)
			return strings.Contains(body, `"action":"created"`)
		},
		"VersionInput.files": with("POST", manual, func(n int) string { return `{"files":` + files(n, "m.test") + `}` }),
		"VersionInput.passwords": with("POST", manual, func(n int) string {
			return `{"files":` + files(1, "m.test") + `,"passwords":` + passwords(n) + `}`
		}),
		"ConsumerInput.name_patterns":       with("POST", "/consumers", func(n int) string { return `{"name":"` + name() + `","name_patterns":` + patterns(n) + `}` }),
		"ConsumerPatch.name_patterns":       with("PATCH", consumerPath, func(n int) string { return `{"name_patterns":` + patterns(n) + `}` }),
		"ProfileInput.name_patterns":        with("POST", "/profiles", func(n int) string { return profile(`"name_patterns":` + patterns(n)) }),
		"ProfileInput.lifetime_seconds":     with("POST", "/profiles", func(n int) string { return profile(fmt.Sprint(`"name_patterns":["**"],"lifetime_seconds":`, n)) }),
		"ProfileInput.renewal_lead_seconds": with("POST", "/profiles", func(n int) string { return profile(fmt.Sprint(`"name_patterns":["**"],"renewal_lead_seconds":`, n)) }),
		"ProfilePatch.name_patterns":        with("PATCH", profilePath, func(n int) string { return `{"name_patterns":` + patterns(n) + `}` }),
		"ProfilePatch.lifetime_seconds":     with("PATCH", profilePath, func(n int) string { return fmt.Sprintf(`{"lifetime_seconds":%d,"renewal_lead_seconds":null}`, n) }),
		"ProfilePatch.renewal_lead_seconds": with("PATCH", profilePath, func(n int) string { return fmt.Sprintf(`{"renewal_lead_seconds":%d,"lifetime_seconds":null}`, n) }),
		"PFXInput.password":                 with("POST", certificatePath+"/versions/current/pfx", func(n int) string { return `{"password":"` + x(n) + `"}` }),
		"RootKeyExportInput.password": func(n int) bool { // the export works once, which is checked after the password
			ok, body := send("POST", ca+"/authorities/"+a.ids["authority"]+"/root-key", `{"password":"`+x(n)+`"}`, nil)
			return ok || strings.Contains(body, "only once")
		},
		"RenewCertificatesInput.over_seconds": with("POST", ca+"/renew-certificates", func(n int) string { return fmt.Sprintf(`{"over_seconds":%d}`, n) }),
		"AuthoritySubject.common_name":        with("POST", ca+"/authorities", func(n int) string { return `{"method":"csr","subject":{"common_name":"` + x(n) + `"}}` }),
		"AuthoritySubject.organization": with("POST", ca+"/authorities", func(n int) string {
			return `{"method":"csr","subject":{"common_name":"x","organization":"` + x(n) + `"}}`
		}),
		"AuthorityInput.lifetime_seconds": with("POST", ca+"/authorities", func(n int) string {
			return fmt.Sprintf(`{"method":"generate","subject":{"common_name":"%s"},"lifetime_seconds":%d,"root_lifetime_seconds":946080000}`, name(), n)
		}),
		"AuthorityInput.root_lifetime_seconds": with("POST", ca+"/authorities", func(n int) string {
			return fmt.Sprintf(`{"method":"generate","subject":{"common_name":"%s"},"lifetime_seconds":86400,"root_lifetime_seconds":%d}`, name(), n)
		}),
		"CredentialInput.secret": with("POST", "/credentials", func(n int) string {
			return `{"name":"` + name() + `","role":"viewer",` + expires + `,"secret":"` + x(n) + `"}`
		}),
		"TenantCredentialInput.secret": with("POST", tenant, func(n int) string { return `{"name":"` + name() + `",` + expires + `,"secret":"` + x(n) + `"}` }),
	}
	inDocument := limited(f.doc)
	for field, s := range inDocument {
		accept := accepts[field]
		if accept == nil {
			t.Errorf("%s has a limit in the document that this test does not try", field)
			continue
		}
		try := func(n int, want bool) {
			if got := accept(n); got != want {
				t.Errorf("%s of %d: accepted %v, but %v in the document", field, n, got, want)
			}
		}
		low, high := edges(s)
		if low != nil {
			try(*low, true)
			try(*low-1, false)
		}
		if high != nil {
			try(*high, true)
			try(*high+1, false)
		}
	}
	for field := range accepts {
		if inDocument[field] == nil {
			t.Errorf("%s has no limit in the document", field)
		}
	}
}
