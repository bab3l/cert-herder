package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certificate"

	"github.com/bab3l/cert-herder/internal/port"
)

const (
	defaultCheckInterval = 6 * time.Hour
	minCheckInterval     = time.Minute
	maxCheckInterval     = 24 * time.Hour
	maxResponse          = 1 << 20
)

var _ port.RenewalAdvisor = (*Issuer)(nil)

// RenewalInfoError means the CA offers renewal advice, or may, but it could not be read. Keep any
// earlier window until RetryAt, or without one renew by the certificate's lifetime.
type RenewalInfoError struct {
	Err     error
	RetryAt time.Time
}

func (e *RenewalInfoError) Error() string { return "read ACME renewal information: " + e.Err.Error() }

func (e *RenewalInfoError) Unwrap() error { return e.Err }

// RenewalWindow asks the CA when to renew a certificate it issued (RFC 9773). It needs no ACME
// account. It returns nil if the CA offers no advice. Failures are a [*RenewalInfoError], except
// that a certificate which cannot be looked up is a plain error, not worth trying again.
func (i *Issuer) RenewalWindow(ctx context.Context, d port.Directory, leafPEM, _ []byte) (*port.RenewalWindow, error) {
	id, err := certID(leafPEM)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := newHTTPClient(ctx, i.check(d.Custom), 0)

	var dir acme.Directory
	header, err := i.getJSON(ctx, client, d.URL, &dir)
	if err == nil && dir.RenewalInfo == "" {
		return nil, nil
	}
	var info acme.RenewalInfoResponse
	if err == nil {
		header, err = i.getJSON(ctx, client, strings.TrimRight(dir.RenewalInfo, "/")+"/"+id, &info)
	}
	w := info.SuggestedWindow
	if err == nil && (w.Start.IsZero() || !w.End.After(w.Start)) {
		err = fmt.Errorf("the CA suggested an invalid window: %s to %s", w.Start, w.End)
	}
	again := time.Now().UTC().Add(checkInterval(header.Get("Retry-After")))
	if err != nil {
		return nil, &RenewalInfoError{Err: err, RetryAt: again}
	}
	return &port.RenewalWindow{Start: w.Start.UTC(), End: w.End.UTC(), CheckAgainAt: again}, nil
}

func checkInterval(retryAfter string) time.Duration {
	d, err := api.ParseRetryAfter(retryAfter)
	if err != nil || retryAfter == "" {
		return defaultCheckInterval
	}
	return min(max(d, minCheckInterval), maxCheckInterval)
}

func (i *Issuer) getJSON(ctx context.Context, client *http.Client, url string, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", i.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		var answer *answerError
		if errors.As(err, &answer) {
			return answer.header, err
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var problem acme.ProblemDetails
		_ = json.Unmarshal(body, &problem)
		return resp.Header, fmt.Errorf("%s answered %s %s", url, resp.Status, problem.Detail)
	}
	return resp.Header, json.Unmarshal(body, out)
}

// certID returns the identifier that RFC 9773 gives a certificate.
func certID(leafPEM []byte) (string, error) {
	block, _ := pem.Decode(leafPEM)
	if block == nil {
		return "", errors.New("no certificate in PEM data")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	if len(leaf.AuthorityKeyId) == 0 {
		return "", errors.New("the certificate has no authority key identifier")
	}
	return certificate.MakeARICertID(leaf)
}

// RenewalMoment picks when to renew within a window: spread evenly between certificates, but
// always the same for one certificate and window.
func RenewalMoment(w port.RenewalWindow, leafPEM []byte) time.Time {
	length := w.End.Sub(w.Start)
	if length <= 0 {
		return w.Start
	}
	sum := sha256.Sum256(leafPEM)
	offset, _ := bits.Mul64(binary.BigEndian.Uint64(sum[:]), uint64(length)) // below length
	return w.Start.Add(time.Duration(offset))                                // #nosec G115 -- see above
}
