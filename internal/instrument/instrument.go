// Package instrument records what passes through the interfaces between the parts of the service, so that
// the parts themselves need not.
package instrument

import (
	"context"
	"errors"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// Jobs records every attempt of a job. The worker makes the span.
func Jobs(handlers map[domain.JobKind]jobs.Handler) map[domain.JobKind]jobs.Handler {
	out := make(map[domain.JobKind]jobs.Handler, len(handlers))
	for kind, h := range handlers {
		out[kind] = func(ctx context.Context, j *domain.Job) error {
			began, result := time.Now(), "failed" // unless h returns
			defer func() { telemetry.JobRan(ctx, began, string(kind), result) }()
			err := h(ctx, j)
			result = jobs.Result(j, err)
			return err
		}
	}
	return out
}

type buildIssuer = func(context.Context, acmesvc.Order) (port.Issuer, error)

// Issuers records what the issuers from build do.
func Issuers(build buildIssuer) buildIssuer {
	return func(ctx context.Context, o acmesvc.Order) (port.Issuer, error) {
		i, err := build(ctx, o)
		if err != nil {
			return nil, err
		}
		return issuer{i}, nil
	}
}

type issuer struct{ next port.Issuer }

func (i issuer) Issue(ctx context.Context, cert *domain.Certificate) (*port.IssuedCertificate, error) {
	ctx, end := order(ctx, "issue", cert)
	out, err := i.next.Issue(ctx, cert)
	end(err)
	return out, err
}

func (i issuer) RenewReplacing(ctx context.Context, cert *domain.Certificate, leafPEM []byte) (*port.IssuedCertificate, error) {
	ctx, end := order(ctx, "renew", cert)
	out, err := i.next.RenewReplacing(ctx, cert, leafPEM)
	end(err)
	return out, err
}

func order(ctx context.Context, kind string, cert *domain.Certificate) (context.Context, func(error)) {
	began, challenge := time.Now(), string(cert.ChallengeType)
	if challenge == "" {
		challenge = string(domain.ChallengeDNS01)
	}
	ctx, end := telemetry.Start(ctx, "acme."+kind, attribute.String("certificate.id", cert.ID.String()),
		attribute.String("acme.challenge.type", challenge), attribute.Int("acme.names", len(cert.Domains)))
	return ctx, func(err error) {
		telemetry.Ordered(ctx, began, kind, challenge, err)
		end(err)
	}
}

// DNS01 records the changes of a solver.
func DNS01(next port.DNS01Solver) port.DNS01Solver { return dns01{next} }

type dns01 struct{ next port.DNS01Solver }

func (d dns01) Present(ctx context.Context, records []port.DNS01Record) (func(context.Context) error, error) {
	n := attribute.Int("dns.records", len(records))
	ctx, end := telemetry.Start(ctx, "dns.present", n)
	cleanUp, err := d.next.Present(ctx, records)
	end(err)
	return func(ctx context.Context) error {
		ctx, end := telemetry.Start(ctx, "dns.clean_up", n)
		err := cleanUp(ctx)
		end(err)
		return err
	}, err
}

// Destination records the requests to a destination of the given type.
func Destination(kind domain.DestinationType, next port.Destination) port.Destination {
	return destination{string(kind), next}
}

type destination struct {
	kind string
	next port.Destination
}

func (d destination) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	ctx, end := d.start(ctx, "deliver", attribute.String("certificate.id", req.CertificateID.String()), attribute.String("certificate.version_id", req.VersionID.String()))
	state, err := d.next.Deliver(ctx, req)
	result := "unchanged"
	if state.Written {
		result = "written"
	}
	end(result, err)
	return state, err
}

func (d destination) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
	ctx, end := d.start(ctx, "inspect")
	state, err := d.next.Inspect(ctx, path)
	end("read", err)
	return state, err
}

func (d destination) start(ctx context.Context, operation string, attrs ...attribute.KeyValue) (context.Context, func(string, error)) {
	began := time.Now()
	ctx, end := telemetry.Start(ctx, "delivery."+operation, append(attrs, attribute.String("destination.type", d.kind))...)
	return ctx, func(result string, err error) {
		switch {
		case errors.Is(err, port.ErrRejected):
			result = "rejected"
		case err != nil:
			result = "error"
		}
		telemetry.Delivered(ctx, began, d.kind, operation, result)
		end(err)
	}
}
