package vaultclient

import (
	"context"
	"io"
	"net/http"
	"time"
)

const healthTimeout = 5 * time.Second

// Down asks the server itself, without a login, and reports whether it is sealed, broken or cannot be reached. Any
// other answer, such as that of a proxy which forbids the question, says nothing against the server.
func (c *Client) Down(ctx context.Context) bool {
	// Often the request before has used up the caller's time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthTimeout)
	defer cancel()
	u := *c.base
	u.Path += "/v1/sys/health"
	// Without a namespace: only the root namespace has this path.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return true
	}
	req.Header.Set("X-Vault-Request", "true")
	resp, err := c.http.Do(req)
	if err != nil {
		return true
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseSize))
	return resp.StatusCode >= 500
}
