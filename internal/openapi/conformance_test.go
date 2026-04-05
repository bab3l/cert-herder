package openapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"

	"github.com/cert-herder/cert-herder/internal/api"
)

// OpenAPIRelativePath is the spec path relative to the module root (repository root).
const OpenAPIRelativePath = "api/openapi.yaml"

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found from test working directory")
		}
		dir = parent
	}
}

func openAPIFile(t *testing.T) string {
	t.Helper()
	return filepath.Join(moduleRoot(t), filepath.FromSlash(OpenAPIRelativePath))
}

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	path := openAPIFile(t)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("openapi spec file: %v", err)
	}
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile(path)
	if err != nil {
		t.Fatalf("load OpenAPI: %v", err)
	}
	ctx := context.Background()
	if err := doc.Validate(ctx); err != nil {
		t.Fatalf("validate OpenAPI: %v", err)
	}
	return doc
}

func TestOpenAPISpecLoadsAndValidates(t *testing.T) {
	loadSpec(t)
}

func TestOpenAPIv1RoutesMatchChiRouter(t *testing.T) {
	doc := loadSpec(t)

	want := make(map[string]struct{})
	for path, item := range doc.Paths.Map() {
		if !strings.HasPrefix(path, "/api/v1") {
			continue
		}
		for _, pair := range []struct {
			method string
			op     *openapi3.Operation
		}{
			{"GET", item.Get},
			{"POST", item.Post},
			{"PUT", item.Put},
			{"PATCH", item.Patch},
			{"DELETE", item.Delete},
		} {
			if pair.op != nil {
				want[pair.method+" "+path] = struct{}{}
			}
		}
	}

	h := &api.Handlers{}
	r := chi.NewRouter()
	r.Route("/api/v1", func(ar chi.Router) {
		ar.Mount("/", h.Routes())
	})

	got := make(map[string]struct{})
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			return nil
		}
		// Mounting a sub-router at "/" makes chi.Walk report a single-segment wildcard (e.g. /api/v1/*/stats).
		route = strings.ReplaceAll(route, "/*/", "/")
		got[method+" "+route] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("OpenAPI documents %q but chi router has no matching route", k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("chi router has %q but OpenAPI does not document it under /api/v1", k)
		}
	}
}

func TestOpenAPIv1OperationsRequireSecurity(t *testing.T) {
	doc := loadSpec(t)
	for path, item := range doc.Paths.Map() {
		if !strings.HasPrefix(path, "/api/v1") {
			continue
		}
		for _, pair := range []struct {
			method string
			op     *openapi3.Operation
		}{
			{"GET", item.Get},
			{"POST", item.Post},
			{"PUT", item.Put},
			{"PATCH", item.Patch},
			{"DELETE", item.Delete},
		} {
			if pair.op == nil {
				continue
			}
			if pair.op.Security == nil || len(*pair.op.Security) == 0 {
				t.Errorf("%s %s: missing security (expected API key or bearer)", pair.method, path)
			}
		}
	}
}

func TestOpenAPIInfoVersionPresent(t *testing.T) {
	doc := loadSpec(t)
	if doc.Info == nil || strings.TrimSpace(doc.Info.Version) == "" {
		t.Fatal("info.version required for client packages")
	}
	if strings.TrimSpace(doc.Info.Title) == "" {
		t.Fatal("info.title required")
	}
}
