package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestAPI_CreateAndList(t *testing.T) {
	ctx := t.Context()
	db, err := sqlstore.Open("sqlite", "file:memapi?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	man := manual.NewSQLBacked(st)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: man}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	body := map[string]any{
		"name":           "svc",
		"provider_kind":  "manual",
		"domains":        []string{"x.test"},
		"challenge_type": "",
	}
	b, _ := json.Marshal(body)
	res, err := http.Post(srv.URL+"/cert-requests", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", res.StatusCode)
	}

	res2, err := http.Get(srv.URL + "/cert-requests")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res2.Body.Close() }()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("list status %d", res2.StatusCode)
	}
}

func TestAPI_Stats(t *testing.T) {
	ctx := t.Context()
	db, err := sqlstore.Open("sqlite", "file:memapistats?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	man := manual.NewSQLBacked(st)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: man}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	res, err := http.Get(srv.URL + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	var body statsResponse
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 0 || len(body.Breakdowns) != 0 {
		t.Fatalf("empty db: total=%d breakdowns=%d", body.Total, len(body.Breakdowns))
	}
}
