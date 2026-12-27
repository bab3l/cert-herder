package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
)

const maxResponse = 32 << 20

type client struct {
	base *url.URL
	key  string
	http *http.Client
}

// apiError is an answer other than success.
type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string { return fmt.Sprintf("%s (HTTP %d)", e.message, e.status) }

// newClient returns nil without an error if no server is configured.
func newClient(env environment, keyFile string) (*client, error) {
	raw := env.getenv("CERT_HERDER_URL")
	if raw == "" {
		return nil, nil
	}
	base, err := url.Parse(raw)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("CERT_HERDER_URL must be an address such as https://certs.example.com") // not quoted: it may hold a password
	}
	if base.Scheme != "https" && (base.Scheme != "http" || !loopback(base.Hostname())) {
		return nil, errors.New("CERT_HERDER_URL must start with https://, because private keys are sent there; http:// is allowed only for this machine")
	}
	key := env.getenv("CERT_HERDER_API_KEY")
	if keyFile == "" {
		keyFile = env.getenv("CERT_HERDER_API_KEY_FILE")
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile) // #nosec G304 G703 -- named by the user
		if err != nil {
			return nil, fmt.Errorf("API key: %w", err)
		}
		key = string(b)
	}
	if key = strings.TrimSpace(key); key == "" {
		return nil, errors.New("set CERT_HERDER_API_KEY or CERT_HERDER_API_KEY_FILE")
	}
	return &client{base: base, key: key, http: &http.Client{
		Timeout: 90 * time.Second,
		// A redirect could send keys to another place.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

func (c *client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.JoinPath("api/v1", path).String(), body) // #nosec G125 -- paths are constants
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", c.key)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req) // #nosec G704 -- the server that the user configured
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var e struct{ Error struct{ Message string } }
		if json.Unmarshal(text, &e) != nil || e.Error.Message == "" {
			e.Error.Message = "unexpected answer; is CERT_HERDER_URL right?"
		}
		return &apiError{res.StatusCode, e.Error.Message}
	}
	if err := json.Unmarshal(text, out); err != nil {
		return errors.New("the server's answer is not valid JSON; is CERT_HERDER_URL right?")
	}
	return nil
}

// lookUp turns the name of an object into its ID. An ID is returned as it is.
func (c *client) lookUp(ctx context.Context, path, name string) (uuid.UUID, error) {
	if id, err := uuid.Parse(name); err == nil {
		return id, nil
	}
	var list []struct {
		ID   uuid.UUID
		Name string
	}
	if err := c.do(ctx, http.MethodGet, path, nil, &list); err != nil {
		return uuid.Nil, fmt.Errorf("list %s: %w", path, err)
	}
	for _, o := range list {
		if o.Name == name {
			return o.ID, nil
		}
	}
	return uuid.Nil, fmt.Errorf("the server has no %q in %s", name, path)
}

type importFile struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
}

type importRequest struct {
	Files          []importFile `json:"files"`
	DryRun         bool         `json:"dry_run"`
	WithKey        []string     `json:"with_key,omitempty"` // fingerprints; only in a dry run
	Name           string       `json:"name"`
	ConsumerID     *uuid.UUID   `json:"consumer_id,omitempty"`
	ProfileID      *uuid.UUID   `json:"profile_id,omitempty"`
	DestinationIDs []uuid.UUID  `json:"destination_ids,omitempty"`
	KeyExposed     bool         `json:"key_exposed"`
}

// outcome is what the server did, or would do, with one certificate.
type outcome struct {
	Action        string `json:"action"`
	Reason        string `json:"reason,omitempty"`
	Message       string `json:"message,omitempty"`
	ManagedName   string `json:"name,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
}

func (c *client) importCertificate(ctx context.Context, req importRequest, fingerprint string) (outcome, error) {
	var res struct {
		Certificates []struct {
			outcome
			Fingerprint string `json:"fingerprint"`
		} `json:"certificates"`
	}
	if err := c.do(ctx, http.MethodPost, "certificates/import", req, &res); err != nil {
		return outcome{}, err
	}
	for _, item := range res.Certificates {
		if item.Fingerprint == fingerprint {
			return item.outcome, nil
		}
	}
	return outcome{}, errors.New("the server's answer does not mention the certificate")
}
