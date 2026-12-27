package vaultclient

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const healthTimeout = 5 * time.Second

// Down asks the server itself, without a login, and reports whether it is sealed, broken or cannot be reached. Any
// other answer, such as that of a proxy which forbids the question, says nothing against the server.
func (c *Client) Down(ctx context.Context) bool { return c.health(ctx) != nil }

// health returns what [Client.Down] found out.
func (c *Client) health(ctx context.Context) error {
	err := c.ask(ctx, "sys/health")
	if err != nil {
		// Something in between may block only that path. This one takes the way of a login, and Vault refuses it
		// without a token, which no lockout counts.
		err = c.ask(ctx, "auth/token/lookup-self")
	}
	return err
}

// ask sends a request without a token. Any answer below 500 is a good one.
func (c *Client) ask(ctx context.Context, path string) error {
	// Often the request before has used up the caller's time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthTimeout)
	defer cancel()
	u := *c.base
	u.Path += "/v1/" + path
	// Without a namespace: only the root namespace has sys/health.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("vault request: %w", err)
	}
	req.Header.Set("X-Vault-Request", "true")
	resp, err := c.http.Do(req)
	if err != nil {
		return brief(fmt.Errorf("vault request: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseSize))
	if resp.StatusCode < 500 {
		return nil
	}
	return &Error{Status: resp.StatusCode, Method: http.MethodGet, Path: path, Messages: []string{"the server is sealed or not available"}}
}
