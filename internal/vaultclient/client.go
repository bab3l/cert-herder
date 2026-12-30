// Package vaultclient is a small client for the HTTP API of HashiCorp Vault and OpenBao. It logs
// in when first used and keeps its token usable.
//
// It does not use the official Go client, which reads VAULT_* environment variables on creation
// and follows redirects to other hosts with the token.
package vaultclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

const (
	requestTimeout  = 30 * time.Second
	maxResponseSize = 16 << 20
	// The server chooses these texts, and they end up in logs.
	maxMessages   = 3
	maxMessageLen = 500
	maxErrorLen   = 1000

	notReached = "the Vault server cannot be reached, or its TLS certificate is not trusted"
)

// Config says where Vault is and how to log in. Set exactly one of AppRole and Token.
type Config struct {
	// Address is the base URL, such as https://vault.example.com:8200.
	Address   string
	Namespace string
	// CACertPEM, if set, replaces the system's trusted CAs.
	CACertPEM []byte
	// AllowHTTP permits an http:// address, which exposes the token and all secrets on the network.
	AllowHTTP bool
	// Outgoing limits the server's address.
	Outgoing outgoing.Policy

	AppRole *AppRole
	// Token is a fixed token. It is renewed only while the client is in use.
	Token string

	// LoginGate, if set, decides about every AppRole login, in place of the pause after one that failed. If it
	// returns an error, there is no login and callers get that error. Otherwise done is called with the
	// result; a refusal wraps [ErrLogin]. Vault may have refused the login after any other error too, unless
	// [Unprocessed] says that it did not.
	LoginGate func(ctx context.Context) (done func(error), err error)
}

// AppRole holds the credentials for an AppRole login.
type AppRole struct {
	// Mount is the path of the auth method; "approle" if empty.
	Mount    string
	RoleID   string
	SecretID string
}

// Client calls Vault. It is safe for concurrent use and has nothing to close. Share one client
// between all users of a configuration, so that they share its login, and create a new one when the
// configuration changes: that also ends the pause after a failed login.
type Client struct {
	base      *url.URL
	namespace string
	appRole   *AppRole
	static    string
	gate      func(context.Context) (func(error), error)
	http      *http.Client
	now       func() time.Time

	mu      sync.Mutex
	current *session
	pending *refresh
	// suspected is when a token was last replaced on suspicion, unless that turned out to help.
	suspected time.Time

	// The last failed login, repeated to callers until loginAfter. Only login uses these, and
	// logins never overlap.
	loginErr   error
	loginAfter time.Time
	// heldSince is when the server's health first kept a login back; zero after a login.
	heldSince time.Time
}

// New checks cfg without contacting Vault.
func New(cfg Config) (*Client, error) {
	base, err := url.Parse(strings.TrimSpace(cfg.Address))
	if err != nil {
		return nil, errors.New("vault address is not a valid URL")
	}
	switch {
	case base.User != nil:
		return nil, errors.New("vault address must not contain credentials")
	case base.Host == "" || base.RawQuery != "" || base.Fragment != "":
		return nil, errors.New("vault address must look like https://host:port")
	case base.Scheme == "http" && !cfg.AllowHTTP:
		return nil, errors.New("vault address must use https unless plain http is explicitly allowed")
	case base.Scheme != "http" && base.Scheme != "https":
		return nil, errors.New("vault address must use https")
	}
	base.Path = strings.TrimRight(base.Path, "/")

	c := &Client{
		base:      base,
		namespace: strings.Trim(strings.TrimSpace(cfg.Namespace), "/"),
		static:    strings.TrimSpace(cfg.Token),
		gate:      cfg.LoginGate,
		now:       time.Now,
	}
	if (cfg.AppRole != nil) == (c.static != "") {
		return nil, errors.New("vault needs either an AppRole or a token")
	}
	if cfg.AppRole != nil {
		role := AppRole{
			Mount:    strings.Trim(strings.TrimSpace(cfg.AppRole.Mount), "/"),
			RoleID:   strings.TrimSpace(cfg.AppRole.RoleID),
			SecretID: strings.TrimSpace(cfg.AppRole.SecretID),
		}
		if role.Mount == "" {
			role.Mount = "approle"
		}
		if err := checkPath(role.Mount); err != nil {
			return nil, fmt.Errorf("vault AppRole mount: %w", err)
		}
		if role.RoleID == "" || role.SecretID == "" {
			return nil, errors.New("vault AppRole needs a role ID and a secret ID")
		}
		c.appRole = &role
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(cfg.CACertPEM) > 0 {
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(cfg.CACertPEM) {
			return nil, errors.New("vault CA certificate: no certificate found in PEM")
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	c.http = &http.Client{
		Transport: outgoing.Check(cfg.Outgoing.Configured).Transport(transport),
		Timeout:   requestTimeout,
		// Following a redirect could hand the token to another host or turn a write into a read.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// Do calls path, which is relative to /v1/ and not escaped, and decodes the "data" member of the
// response into out. Body and out may be nil. An error response is returned as an [*Error]; if it
// has data, out is filled as well, because KV v2 describes deleted secrets that way. If Vault does
// not accept the client's credentials, the error wraps [ErrLogin] instead.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	s, err := c.session(ctx)
	if err != nil {
		return err
	}
	_, err = c.send(ctx, s.token, method, path, body, out)
	if !isForbidden(err) {
		return err
	}
	lost, lookupErr := c.tokenLost(ctx, s, err)
	if lookupErr != nil {
		return lookupErr
	}
	if !lost {
		return err
	}
	if s, err = c.session(ctx); err != nil {
		return err
	}
	if _, err = c.send(ctx, s.token, method, path, body, out); !isForbidden(err) {
		c.mu.Lock()
		c.suspected = time.Time{}
		c.mu.Unlock()
	}
	return err
}

type authInfo struct {
	ClientToken   string `json:"client_token"`
	LeaseDuration int64  `json:"lease_duration"`
	Renewable     bool   `json:"renewable"`
}

func (c *Client) send(ctx context.Context, token, method, path string, body, out any) (*authInfo, error) {
	ctx, end := telemetry.Request(ctx, "vault", operation(method, path), attribute.String("server.address", c.base.Hostname()))
	auth, err := c.request(ctx, token, method, path, body, out)
	var e *Error
	switch {
	case errors.As(err, &e) && e.Status == http.StatusNotFound: // an answer like any other
		end(nil)
	case errors.As(err, &e):
		end(telemetry.StatusError(e.Status))
	default:
		end(err)
	}
	return auth, err
}

// operation says what a request is for without its path, which names certificates.
func operation(method, path string) string {
	switch {
	case strings.HasPrefix(path, "auth/token/renew"):
		return "renew token"
	case strings.HasPrefix(path, "auth/token/"):
		return "look up token"
	case strings.HasPrefix(path, "auth/"):
		return "login"
	case strings.HasPrefix(path, "sys/"):
		return "look up mount"
	case method == http.MethodGet || method == "LIST":
		return "read"
	}
	return "write"
}

func (c *Client) request(ctx context.Context, token, method, path string, body, out any) (*authInfo, error) {
	if err := checkPath(path); err != nil {
		return nil, fmt.Errorf("vault path: %w", err)
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("vault request %s %s: encode body: %w", method, path, err)
		}
		reader = bytes.NewReader(b)
	}
	u := *c.base
	u.Path += "/v1/" + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, fmt.Errorf("vault request: %w", err)
	}
	// Vault agents and proxies can be set to require this header.
	req.Header.Set("X-Vault-Request", "true")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	var connected atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { connected.Store(false) }, // again if the request is repeated on another connection
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}))
	resp, err := c.http.Do(req)
	if err != nil {
		err = domain.WithDetails(notReached, brief(fmt.Errorf("vault request: %w", err)))
		if !connected.Load() {
			err = notSentError{err}
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, domain.WithDetails(notReached, brief(fmt.Errorf("vault response to %s %s: %w", method, path, err)))
	}

	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Auth   *authInfo       `json:"auth"`
		Errors []string        `json:"errors"`
	}
	var decodeErr error
	if len(bytes.TrimSpace(raw)) > 0 {
		decodeErr = json.Unmarshal(raw, &envelope)
	}
	if decodeErr == nil && out != nil && len(envelope.Data) > 0 {
		decodeErr = json.Unmarshal(envelope.Data, out)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Status: resp.StatusCode, Method: method, Path: path, raw: envelope.Errors, FromVault: decodeErr == nil && envelope.Errors != nil}
		if resp.StatusCode < 400 {
			e.Messages = []string{"unexpected redirect; set the address to the server that answers directly"}
		}
		for i, m := range envelope.Errors {
			if i == maxMessages {
				e.Messages = append(e.Messages, fmt.Sprintf("and %d more", len(envelope.Errors)-i))
				break
			}
			e.Messages = append(e.Messages, c.clean(m, token))
		}
		return nil, e
	}
	if decodeErr != nil {
		// The decoder's message can quote the response, which can hold secrets.
		return nil, fmt.Errorf("vault response to %s %s: not the expected JSON", method, path)
	}
	return envelope.Auth, nil
}

// clean makes a server message safe and short enough to log.
func (c *Client) clean(msg, token string) string {
	if strings.Contains(msg, "-----BEGIN") {
		return "[message withheld]"
	}
	secrets := []string{token}
	if c.appRole != nil {
		secrets = append(secrets, c.appRole.SecretID, c.appRole.RoleID)
	}
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > maxMessageLen {
		msg = strings.ToValidUTF8(msg[:maxMessageLen], "") + "..."
	}
	return msg
}

func checkPath(path string) error {
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("%q has an empty, \".\" or \"..\" segment", path)
		}
	}
	return nil
}
