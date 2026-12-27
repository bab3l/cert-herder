package acme

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/go-acme/lego/v4/lego"
	"go.opentelemetry.io/otel/attribute"

	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// boundTransport ends requests when ctx does, as lego gives requests no context of their own. It
// also refuses plain HTTP, which RFC 8555 forbids, including after a redirect.
type boundTransport struct {
	base    http.RoundTripper
	ctx     context.Context
	timeout time.Duration
}

func (t *boundTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("HTTPS is required: %s", req.URL.Redacted())
	}
	ctx, cancel := context.WithTimeout(t.ctx, t.timeout)
	ctx, end := telemetry.Request(ctx, "acme", req.Method, attribute.String("server.address", req.URL.Hostname()))
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	switch {
	case err == nil && resp.StatusCode >= 400:
		end(telemetry.StatusError(resp.StatusCode))
	default:
		end(err)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	// The body still needs ctx, which ends with t.ctx.
	_ = cancel
	return resp, nil
}

// newHTTPClient returns a client with lego's timeouts and CA settings (LEGO_CA_CERTIFICATES),
// whose requests and connections end with ctx. ctx must end.
func newHTTPClient(ctx context.Context) *http.Client {
	c := lego.NewConfig(nil).HTTPClient
	base := c.Transport
	c.Transport = &boundTransport{base: base, ctx: ctx, timeout: c.Timeout}
	// The client's own timeout keeps a goroutine for each body that lego leaves unread.
	c.Timeout = 0
	if t, ok := base.(*http.Transport); ok {
		context.AfterFunc(ctx, t.CloseIdleConnections)
	}
	return c
}
