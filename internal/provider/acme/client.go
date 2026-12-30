package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/lego"
	"go.opentelemetry.io/otel/attribute"

	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

const problemPrefix = "urn:ietf:params:acme:error:"

// boundTransport ends requests when ctx does, as lego gives requests no context of their own. It
// also refuses plain HTTP, which RFC 8555 forbids, including after a redirect. lego quotes answers in its errors, so
// it gets only failures that ACME defines, and of them only the known fields.
type boundTransport struct {
	base    http.RoundTripper
	ctx     context.Context
	timeout time.Duration
	names   int
}

func (t *boundTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("HTTPS is required: %s", req.URL.Redacted())
	}
	ctx, cancel := context.WithTimeout(t.ctx, t.timeout)
	defer cancel()
	ctx, end := telemetry.Request(ctx, "acme", req.Method, attribute.String("server.address", req.URL.Hostname()))
	resp, body, err := t.exchange(req.WithContext(ctx))
	if err == nil && resp.StatusCode >= 400 {
		end(telemetry.StatusError(resp.StatusCode))
	} else {
		end(err)
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		var problem legoacme.ProblemDetails
		if json.Unmarshal(body, &problem) != nil {
			return nil, &answerError{status: resp.StatusCode, header: resp.Header}
		}
		boundProblem(&problem)
		if !strings.HasPrefix(problem.Type, problemPrefix) {
			e := &answerError{status: resp.StatusCode, header: resp.Header}
			if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mediaType == "application/problem+json" || strings.Contains(problem.Type, "://") {
				e.problem = problem.Type + ": " + problem.Detail
			}
			return nil, e
		}
		if body, err = json.Marshal(problem); err != nil {
			return nil, err
		}
	} else {
		// lego asks for each authorization after a pause, and cannot be stopped.
		var order struct{ Authorizations []json.RawMessage }
		if json.Unmarshal(body, &order) == nil && len(order.Authorizations) > t.names {
			return nil, fmt.Errorf("the order has %d authorizations for %d names", len(order.Authorizations), t.names)
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// exchange also reads the answer.
func (t *boundTransport) exchange(req *http.Request) (*http.Response, []byte, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(http.MaxBytesReader(nil, resp.Body, maxResponse))
	return resp, body, err
}

// answerError is a failure that is not described as ACME does it.
type answerError struct {
	status  int
	header  http.Header
	problem string // type and detail, if it is described like other failures over HTTP (RFC 9457)
}

func (e *answerError) Error() string {
	s := fmt.Sprintf("the answer has the status %d, and not the form of an ACME error", e.status)
	if e.problem != "" {
		s += ": " + e.problem
	}
	return s
}

// newHTTPClient returns a client with lego's timeouts and CA settings (LEGO_CA_CERTIFICATES),
// whose requests and connections end with ctx. ctx must end. names is how many an order has.
func newHTTPClient(ctx context.Context, check outgoing.Check, names int) *http.Client {
	c := lego.NewConfig(nil).HTTPClient
	base := c.Transport.(*http.Transport)
	c.Transport = &boundTransport{base: check.Transport(base), ctx: ctx, timeout: c.Timeout, names: names}
	c.Timeout = 0 // the transport has it
	context.AfterFunc(ctx, base.CloseIdleConnections)
	return c
}
