package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestAPI_jobs(t *testing.T) {
	db, err := sqlstore.Open("sqlite", "file:TestAPI_jobs?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	req := &domain.CertRequest{Name: "a", ProviderKind: domain.ProviderKindACME, Domains: []string{"a.test"}, Status: domain.StatusDraft}
	if err := st.CreateCertRequest(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	h := (&Handlers{Repo: st, Jobs: st, ACME: &acmesvc.Service{Repo: st, Jobs: st}}).Routes()
	do := func(method, path string, want int, out any) http.Header {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != want {
			t.Fatalf("%s %s: status %d: %s", method, path, w.Code, w.Body)
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return w.Header()
	}
	base := "/cert-requests/" + req.ID.String()
	var j, again, got jobDTO
	hdr := do("POST", base+"/issue", http.StatusAccepted, &j)
	if j.State != "queued" || j.Kind != "cert.issue" || j.CertRequestID != req.ID.String() || hdr.Get("Location") != "/api/v1/jobs/"+j.ID {
		t.Fatalf("%+v %v", j, hdr)
	}
	do("POST", base+"/renew", http.StatusAccepted, &again)
	if again.ID != j.ID || again.Kind != "cert.renew" {
		t.Fatalf("expected the waiting job to be reused: %+v", again)
	}
	do("GET", "/jobs/"+j.ID, http.StatusOK, &got)
	var list []jobDTO
	do("GET", base+"/jobs", http.StatusOK, &list)
	if len(list) != 1 || list[0].ID != got.ID {
		t.Fatalf("%+v", list)
	}
	missing := uuid.NewString()
	do("POST", "/cert-requests/"+missing+"/issue", http.StatusNotFound, nil)
	do("GET", "/cert-requests/"+missing+"/jobs", http.StatusNotFound, nil)
	do("GET", "/jobs/"+missing, http.StatusNotFound, nil)
	do("GET", "/jobs/x", http.StatusBadRequest, nil)
}
