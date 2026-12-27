package vaultclient

import (
	"context"
	"io"
	"net/http"
	"time"
)

const healthTimeout = 5 * time.Second

// Healthy reports whether the server is unsealed and able to answer by itself, without looking at any login or
// mount. A standby server counts as unhealthy, because it cannot tell whether the active one works.
func (c *Client) Healthy(ctx context.Context) bool {
	// Often the request before has used up the caller's time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthTimeout)
	defer cancel()
	u := *c.base
	u.Path += "/v1/sys/health"
	// Without a namespace: only the root namespace has this path.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Vault-Request", "true")
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseSize))
	// 473 is a performance standby, which answers reads and forwards writes.
	return resp.StatusCode == http.StatusOK || resp.StatusCode == 473
}
