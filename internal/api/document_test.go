package api

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func loadDocument(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// source is the code of a package, without tests.
type source struct {
	t   *testing.T
	dir string
	ast []*ast.File
}

func readSource(t *testing.T, dir string) source {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	s := source{t: t, dir: dir}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		s.ast = append(s.ast, f)
	}
	return s
}

// collect returns the strings that find reports, and fails if there are none.
func (s source) collect(what string, find func(ast.Node) []ast.Expr) []string {
	s.t.Helper()
	out := map[string]bool{}
	for _, f := range s.ast {
		ast.Inspect(f, func(n ast.Node) bool {
			for _, e := range find(n) {
				if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						s.t.Fatal(err)
					}
					out[v] = true
				}
			}
			return true
		})
	}
	delete(out, "")
	if len(out) == 0 {
		s.t.Errorf("found no %s in %s", what, s.dir)
	}
	return slices.Sorted(maps.Keys(out))
}

func lastName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

// constants returns the values of all constants that have the type.
func (s source) constants(typ string) []string {
	s.t.Helper()
	return s.collect("constants of type "+typ, func(n ast.Node) []ast.Expr {
		if c, ok := n.(*ast.CallExpr); ok && lastName(c.Fun) == typ {
			return c.Args
		}
		if v, ok := n.(*ast.ValueSpec); ok && v.Type != nil && lastName(v.Type) == typ {
			return v.Values
		}
		return nil
	})
}

// named returns the values of all constants whose name starts with prefix.
func (s source) named(prefix string) []string {
	s.t.Helper()
	return s.collect("constants "+prefix+"…", func(n ast.Node) []ast.Expr {
		if v, ok := n.(*ast.ValueSpec); ok && strings.HasPrefix(v.Names[0].Name, prefix) {
			return v.Values
		}
		return nil
	})
}

// cases returns what a switch over the field or variable compares it with.
func (s source) cases(field string) []string {
	s.t.Helper()
	return s.collect("switch "+field, func(n ast.Node) (out []ast.Expr) {
		if sw, ok := n.(*ast.SwitchStmt); ok && lastName(sw.Tag) == field {
			for _, c := range sw.Body.List {
				out = append(out, c.(*ast.CaseClause).List...)
			}
		}
		return out
	})
}

func (s source) errorCodes() []string {
	s.t.Helper()
	return s.collect("error codes", func(n ast.Node) []ast.Expr {
		if c, ok := n.(*ast.CallExpr); ok && lastName(c.Fun) == "New" && len(c.Args) == 3 {
			return c.Args[1:2]
		}
		return nil
	})
}

// The document must list the values that the code has, no more and no less.
func TestDocument_enums(t *testing.T) {
	domains, imports, importer := readSource(t, "domain"), readSource(t, "certimport"), readSource(t, "service/importer")
	without := func(list []string, not ...domain.JobKind) []string {
		return slices.DeleteFunc(slices.Clone(list), func(v string) bool { return slices.Contains(not, domain.JobKind(v)) })
	}
	states := domains.constants("DeliveryState")
	want := map[string][]string{
		"ErrorCode":                slices.Concat(readSource(t, "api").errorCodes(), readSource(t, "api/apierr").errorCodes()),
		"Job.kind":                 without(domains.constants("JobKind"), domain.JobDestinationLogin, domain.JobLoginAttempt), // which are about no certificate
		"Job.state":                domains.constants("JobState"),
		"Delivery.state":           states,
		"*.delivery_state":         without(states, domain.JobKind(domain.DeliverySuperseded)), // it is about current versions
		"CertificateStatus":        domains.constants("CertificateStatus"),
		"ProviderKind":             domains.constants("ProviderKind"),
		"ACMEProvider":             domains.constants("ACMEProviderName"),
		"ChallengeType":            domains.constants("ChallengeType"),
		"RevocationReason":         domains.constants("RevocationReason"),
		"*.source":                 domains.constants("CertificateSource"),
		"*.role":                   domains.constants("Role"),
		"*.usage":                  domains.constants("Usage"),
		"*.key_type":               domains.cases("KeyType"),
		"CSRGenerateBody.key_type": readSource(t, "api").cases("KeyType"),
		"AuthorityInput.key_type":  readSource(t, "ca").cases("keyType"),
		"AuthorityInput.method":    slices.Collect(maps.Keys(authorityMethods)),
		"Authority.state":          domains.constants("AuthorityState"),
		"Issuer.type":              issuerTypeNames(),
		"IssuerInput.type":         issuerTypeNames(),
		"IssuerPatch.type":         issuerTypeNames(),
		"*.type":                   domains.constants("DestinationType"),
		"*.provider":               domains.named("ZoneRoute53"),
		"VaultAuth.method":         domains.cases("Method"),
		"PFXInput.format":          readSource(t, "api").cases("Format"),
		"ImportFinding.code":       imports.constants("Code"),
		"ImportFinding.severity":   imports.constants("Severity"),
		"ImportItem.chain_status":  imports.constants("ChainStatus"),
		"ImportItem.action":        importer.constants("Action"),
		"ImportItem.reason":        importer.constants("Reason"),
	}
	used := map[string]bool{}
	check := func(schema, field string, s *openapi3.Schema) {
		if len(s.Enum) == 0 {
			return
		}
		name := schema
		if field != "" {
			if name = schema + "." + field; want[name] == nil {
				name = "*." + field
			}
		}
		values, ok := want[name]
		if !ok {
			t.Errorf("%s %s has an enum that this test does not know", schema, field)
			return
		}
		used[name] = true
		var got []string
		for _, v := range s.Enum {
			got = append(got, v.(string))
		}
		slices.Sort(got)
		values = slices.Compact(slices.Sorted(slices.Values(values)))
		if !slices.Equal(got, values) {
			t.Errorf("%s %s: the document has %v, the code %v", schema, field, got, values)
		}
	}
	for name, s := range loadDocument(t).Components.Schemas {
		check(name, "", s.Value)
		for field, p := range s.Value.Properties {
			if p.Ref == "" {
				check(name, field, p.Value)
			}
		}
	}
	for name := range want {
		if !used[name] {
			t.Errorf("%s has no enum in the document", name)
		}
	}
}

// jsonFields returns the names that a struct has in JSON.
func jsonFields(typ reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for _, f := range reflect.VisibleFields(typ) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			out[name] = f.Type
		}
	}
	return out
}

// Every field that the server accepts must be documented, with its type, and the other way round.
func TestDocument_requests(t *testing.T) {
	secrets := func(prefix string) map[string]reflect.Type {
		out := map[string]reflect.Type{}
		for _, name := range readSource(t, "domain").named(prefix) {
			out[name] = reflect.TypeFor[string]()
		}
		return out
	}
	// These depend on the type of the issuer or destination.
	config := map[string]reflect.Type{}
	for _, typ := range []reflect.Type{reflect.TypeFor[domain.ACMEIssuerConfig](), reflect.TypeFor[domain.BuiltinIssuerConfig](), reflect.TypeFor[domain.VaultPKIConfig]()} {
		maps.Copy(config, jsonFields(typ))
	}
	variable := map[string]map[string]reflect.Type{"IssuerConfig": config, "IssuerSecrets": secrets("Secret"), "DestinationSecrets": secrets("SecretVault")}
	inputs := map[string]reflect.Type{
		"CertificateCreate": reflect.TypeFor[certificateInput](), "CertificatePatch": reflect.TypeFor[certificateInput](),
		"ConsumerInput": reflect.TypeFor[consumerInput](), "ConsumerPatch": reflect.TypeFor[consumerInput](),
		"ProfileInput": reflect.TypeFor[profileInput](), "ProfilePatch": reflect.TypeFor[profileInput](),
		"IssuerInput": reflect.TypeFor[issuerInput](), "IssuerPatch": reflect.TypeFor[issuerInput](),
		"DNSZoneInput": reflect.TypeFor[zoneInput](), "DNSZonePatch": reflect.TypeFor[zoneInput](),
		"DestinationInput": reflect.TypeFor[destinationInput](), "DestinationPatch": reflect.TypeFor[destinationInput](),
		"CredentialInput": reflect.TypeFor[newCredentialInput](), "TenantCredentialInput": reflect.TypeFor[tenantCredentialInput](),
		"TenantInput": reflect.TypeFor[tenantInput](), "AuthorityInput": reflect.TypeFor[authorityInput](),
		"AuthorityCertificateInput": reflect.TypeFor[authorityCertificateInput](), "RootKeyExportInput": reflect.TypeFor[rootKeyInput](),
		"RevocationInput": reflect.TypeFor[revocationInput](), "VersionRevocationInput": reflect.TypeFor[versionRevocationInput](),
		"SerialRevocationInput": reflect.TypeFor[serialRevocationInput](), "RenewCertificatesInput": reflect.TypeFor[renewCertificatesInput](),
		"SignCSRInput": reflect.TypeFor[signCSRInput](), "CSRGenerateBody": reflect.TypeFor[generateCSRInput](),
		"PFXInput": reflect.TypeFor[pfxRequest](), "ImportInput": reflect.TypeFor[importInput](), "VersionInput": reflect.TypeFor[versionInput](),
	}
	var compare func(name string, s *openapi3.SchemaRef, fields map[string]reflect.Type)
	check := func(name string, s *openapi3.SchemaRef, typ reflect.Type) {
		for typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		kind := map[reflect.Kind]string{reflect.String: "string", reflect.Bool: "boolean", reflect.Int: "integer", reflect.Int64: "integer", reflect.Slice: "array", reflect.Map: "object", reflect.Struct: "object"}[typ.Kind()]
		switch typ {
		case reflect.TypeFor[uuid.UUID](), reflect.TypeFor[[]byte]():
			kind = "string"
		case reflect.TypeFor[json.RawMessage]():
			kind = "object"
		}
		if !s.Value.Type.Is(kind) {
			t.Errorf("%s: the document says %v, but the server decodes %s", name, s.Value.Type, typ)
			return
		}
		ref := strings.TrimPrefix(s.Ref, "#/components/schemas/")
		switch {
		case variable[ref] != nil:
			compare(name, s, variable[ref])
		case typ.Kind() == reflect.Struct:
			compare(name, s, jsonFields(typ))
		case kind == "array" && typ.Elem().Kind() == reflect.Struct:
			compare(name+"[]", s.Value.Items, jsonFields(typ.Elem()))
		case len(s.Value.Properties) > 0:
			t.Errorf("%s: this test does not know its fields", name)
		}
	}
	compare = func(name string, s *openapi3.SchemaRef, fields map[string]reflect.Type) {
		for field, p := range s.Value.Properties {
			if typ, ok := fields[field]; ok {
				check(name+"."+field, p, typ)
			} else {
				t.Errorf("%s.%s: the server does not accept what the document has", name, field)
			}
		}
		for field := range fields {
			if s.Value.Properties[field] == nil {
				t.Errorf("%s.%s: the server accepts it, but it is not in the document", name, field)
			}
		}
	}
	for path, item := range loadDocument(t).Paths.Map() {
		for method, op := range item.Operations() {
			if op.RequestBody == nil {
				continue
			}
			s := op.RequestBody.Value.Content.Get("application/json").Schema
			name := strings.TrimPrefix(s.Ref, "#/components/schemas/")
			if inputs[name] == nil {
				t.Errorf("%s %s: this test does not know what %q is decoded into", method, path, name)
				continue
			}
			compare(name, s, jsonFields(inputs[name]))
		}
	}
}
