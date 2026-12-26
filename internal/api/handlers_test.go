package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func TestAPI_CreateAndList(t *testing.T) {
	srv := serve(t, apiTestStore(t))

	body := map[string]any{
		"name":           "svc",
		"provider_kind":  "manual",
		"domains":        []string{"x.test"},
		"challenge_type": "",
	}
	b, _ := json.Marshal(body)
	res, err := http.Post(srv.URL+"/certificates", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", res.StatusCode)
	}

	res2, err := http.Get(srv.URL + "/certificates")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res2.Body.Close() }()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("list status %d", res2.StatusCode)
	}
}

func TestAPI_Stats(t *testing.T) {
	srv := serve(t, apiTestStore(t))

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
