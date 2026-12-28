package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestAPI_vaultPKIIssuer(t *testing.T) {
	c, _ := newClient(t)
	const issuer = `{"name":"pki","type":"vault_pki","config":{"address":"https://vault.test","role":"web",` +
		`"auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"hush-3"}}`
	got, body := c.do("POST", "/issuers", issuer, http.StatusCreated)
	if config, _ := got["config"].(object); config["mount"] != "pki" || strings.Contains(body, "hush") {
		t.Errorf("got %s", body)
	}
	path := "/issuers/" + got["id"].(string)
	for _, step := range []struct {
		patch string
		kept  bool
	}{
		{`{"config":{"role":"other","mount":"pki_int"}}`, true},
		{`{"config":{"address":"https://elsewhere.test"},"secrets":{"secret_id":"hush-4"}}`, true},
		{`{"config":{"auth":{"method":"approle","role_id":"r2"}},"secrets":{"secret_id":"hush-5"}}`, true},
	} {
		if _, body := c.do("PATCH", path, step.patch, http.StatusOK); strings.Contains(body, `"secret_id":true`) != step.kept {
			t.Errorf("%s: got %s", step.patch, body)
		}
	}
	// Without a new secret ID, the stored one is not sent elsewhere.
	if _, text := c.do("PATCH", path, `{"config":{"address":"https://third.test"}}`, http.StatusBadRequest); !strings.Contains(text, "secret_id is required") {
		t.Errorf("got %s", text)
	}
	for bad, want := range map[string]string{
		`{"config":{"role":""}}`:                 "role must be",
		`{"config":{"role":"../sign-verbatim"}}`: "role must be",
		`{"config":{"mount":"pki/../sys"}}`:      "mount must have",
		`{"config":{"ca_pem":"x"}}`:              "ca_pem",
	} {
		if _, text := c.do("PATCH", path, bad, http.StatusBadRequest); !strings.Contains(text, want) {
			t.Errorf("%s: got %s", bad, text)
		}
	}
	created, _ := c.do("POST", "/certificates", `{"name":"web","domains":["a.test"],"issuer_id":"`+got["id"].(string)+`"}`, http.StatusCreated)
	if created["provider_kind"] != "internal" {
		t.Errorf("got %v", created)
	}
}

// A patch with a shorter configuration must not be decoded over the stored one.
func TestAPI_issuerConfigCanShrink(t *testing.T) {
	c, _ := newClient(t)
	got, _ := c.do("POST", "/issuers", testIssuer, http.StatusCreated)
	path := "/issuers/" + got["id"].(string)
	_, body := c.do("PATCH", path, `{"config":{"directory_url":"https://c.test","eab_key_id":""}}`, http.StatusOK)
	if !strings.Contains(body, `"directory_url":"https://c.test"`) {
		t.Errorf("got %s", body)
	}
}
