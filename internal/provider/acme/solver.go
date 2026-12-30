package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/challenge"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/net/idna"

	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

const (
	validationTimeout = 5 * time.Minute
	// Cleanup may have to wait for other orders and for throttled DNS requests.
	cleanupTimeout        = 2 * time.Minute
	cleanupTimeoutPerName = time.Second
)

// responder publishes the answers to an order's challenges. The returned function removes them;
// it is never nil, even with an error.
type responder interface {
	Present(ctx context.Context, tasks []task) (cleanUp func(context.Context) error, err error)
}

type dnsResponder struct{ solver port.DNS01Solver }

func (r dnsResponder) Present(ctx context.Context, tasks []task) (func(context.Context) error, error) {
	records := make([]port.DNS01Record, 0, len(tasks))
	for _, t := range tasks {
		sum := sha256.Sum256([]byte(t.keyAuth))
		records = append(records, port.DNS01Record{
			FQDN: "_acme-challenge." + t.domain + ".", Value: base64.RawURLEncoding.EncodeToString(sum[:]),
		})
	}
	return r.solver.Present(ctx, records)
}

type httpResponder struct{ store port.HTTP01TokenStore }

func (r httpResponder) Present(ctx context.Context, tasks []task) (func(context.Context) error, error) {
	var tokens []string
	cleanUp := func(ctx context.Context) error {
		var errs []error
		for _, t := range tokens {
			errs = append(errs, r.store.Delete(ctx, t))
		}
		return errors.Join(errs...)
	}
	for _, t := range tasks {
		tokens = append(tokens, t.token)
		if err := r.store.Put(ctx, t.token, t.keyAuth); err != nil {
			return cleanUp, fmt.Errorf("%s: %w", t.label, err)
		}
	}
	return cleanUp, nil
}

// solver answers the CA's challenges for one order. It replaces lego's own, which ignores
// contexts: that one sleeps between polls, looks up CNAMEs with the system's resolver, and would
// clean up with a context that may have ended.
type solver struct {
	ctx       context.Context
	core      *api.Core
	names     []string // of the order
	kind      challenge.Type
	responder responder
	// validated runs once all names are proven. An error stops the order before it is finalized.
	validated func() error
	started   bool
	end       func(error) // ends the span of the present step
	// thumbprint of the account key, which is the part of every key authorization that is not in the challenge
	thumbprint string
}

type task struct {
	domain         string // without "*."
	label          string
	token, keyAuth string
	url            string
}

// Solve is called by lego between creating the order and finalizing it.
func (s *solver) Solve(authzs []legoacme.Authorization) (err error) {
	defer func() { err = s.redact(err) }() // before lego logs it
	s.started = true
	s.end(nil)
	var tasks []task
	for _, a := range authzs {
		if a.Status == legoacme.StatusValid {
			continue
		}
		label := challenge.GetTargetedDomain(a)
		if !s.ordered(a.Identifier.Value) {
			return fmt.Errorf("the CA wants a proof for %q, which was not ordered", label)
		}
		c, err := challenge.FindChallenge(s.kind, a)
		if err != nil {
			return ownError{fmt.Errorf("%s: the CA does not offer %s: %w", label, s.kind, err)}
		}
		keyAuth, err := s.core.GetKeyAuthorization(c.Token)
		if err != nil {
			return err
		}
		_, s.thumbprint, _ = strings.Cut(keyAuth, ".")
		tasks = append(tasks, task{domain: a.Identifier.Value, label: label, token: c.Token, keyAuth: keyAuth, url: c.URL})
	}
	if len(tasks) > 0 {
		// No name is submitted unless all are ready: CAs limit failed validations.
		cleanUp, err := s.responder.Present(s.ctx, tasks)
		defer s.cleanUp(cleanUp, len(tasks))
		if err != nil {
			return ownError{fmt.Errorf("publish challenges: %w", err)}
		}
	}
	if err := s.validate(tasks); err != nil {
		return err
	}
	if err := s.validated(); err != nil {
		return err
	}
	_, s.end = telemetry.Start(s.ctx, "acme.finalize")
	return nil
}

func (s *solver) ordered(name string) bool {
	return slices.ContainsFunc(s.names, func(n string) bool {
		ascii, err := idna.ToASCII(strings.TrimPrefix(n, "*."))
		return err == nil && strings.EqualFold(ascii, name)
	})
}

// redact removes key authorizations from an error. CAs can quote the one they expected.
func (s *solver) redact(err error) error {
	if err == nil || s.thumbprint == "" || !strings.Contains(err.Error(), s.thumbprint) {
		return err
	}
	return redactedError{err, strings.ReplaceAll(err.Error(), s.thumbprint, "[redacted]")}
}

// redactedError has another text than the error it wraps.
type redactedError struct {
	error
	text string
}

func (e redactedError) Error() string { return e.text }
func (e redactedError) Unwrap() error { return e.error }

func (s *solver) validate(tasks []task) error {
	ctx, cancel := context.WithTimeout(s.ctx, validationTimeout)
	defer cancel()
	submitted := make([]legoacme.ExtendedChallenge, len(tasks))
	ends := make([]func(error), len(tasks))
	for i, t := range tasks {
		var err error
		_, ends[i] = telemetry.Start(ctx, "acme.challenge", attribute.String("acme.challenge.type", string(s.kind)), attribute.String("acme.identifier", t.label))
		defer ends[i](context.Canceled) // if another challenge could not be submitted
		if submitted[i], err = s.core.Challenges.New(t.url); err != nil {
			ends[i](err)
			return fmt.Errorf("submit challenge for %s: %w", t.label, err)
		}
	}
	var failed []error
	for i, t := range tasks {
		err := s.waitValid(ctx, submitted[i])
		ends[i](err)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", t.label, err))
		}
	}
	return errors.Join(failed...)
}

func (s *solver) waitValid(ctx context.Context, c legoacme.ExtendedChallenge) error {
	wait := time.Second
	if after, err := api.ParseRetryAfter(c.RetryAfter); err == nil {
		wait = min(max(after, wait), 30*time.Second)
	}
	for {
		a, err := s.core.Authorizations.Get(c.AuthorizationURL)
		if err != nil {
			return err
		}
		switch a.Status {
		case legoacme.StatusValid:
			return nil
		case legoacme.StatusPending, legoacme.StatusProcessing:
		default:
			for _, c := range a.Challenges {
				if c.Error != nil {
					boundProblem(c.Error)
					return fmt.Errorf("the CA rejected the challenge: %w", c.Err())
				}
			}
			err := fmt.Errorf("the authorization is %s", a.Status)
			switch a.Status {
			case legoacme.StatusInvalid, legoacme.StatusDeactivated, legoacme.StatusExpired, legoacme.StatusRevoked:
				return ownError{err}
			}
			return err // it can be any text
		}
		select {
		case <-ctx.Done():
			return ownError{fmt.Errorf("waiting for the CA to validate: %w", ctx.Err())}
		case <-time.After(wait):
			wait = max(wait, min(wait*3/2, 10*time.Second))
		}
	}
}

// cleanUp runs even when the order's context has ended.
func (s *solver) cleanUp(remove func(context.Context) error, names int) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), cleanupTimeout+time.Duration(names)*cleanupTimeoutPerName)
	defer cancel()
	if err := remove(ctx); err != nil {
		slog.WarnContext(ctx, "could not remove all ACME challenges", "challenge", s.kind, "names", names, "error", err)
	}
}
