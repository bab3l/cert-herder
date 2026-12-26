package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/challenge"

	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	parallelChallenges = 10
	validationTimeout  = 5 * time.Minute
	cleanupTimeout     = 30 * time.Second
)

// responder publishes the answer to one challenge.
type responder interface {
	Present(ctx context.Context, domain, token, keyAuth string) error
	CleanUp(ctx context.Context, domain, token, keyAuth string) error
}

type dnsResponder struct{ solver port.DNS01Solver }

func (r dnsResponder) Present(ctx context.Context, domain, _, keyAuth string) error {
	fqdn, value := dnsRecord(domain, keyAuth)
	return r.solver.Present(ctx, fqdn, value)
}

func (r dnsResponder) CleanUp(ctx context.Context, domain, _, keyAuth string) error {
	fqdn, value := dnsRecord(domain, keyAuth)
	return r.solver.CleanUp(ctx, fqdn, value)
}

func dnsRecord(domain, keyAuth string) (fqdn, value string) {
	sum := sha256.Sum256([]byte(keyAuth))
	return "_acme-challenge." + domain + ".", base64.RawURLEncoding.EncodeToString(sum[:])
}

type httpResponder struct{ store port.HTTP01TokenStore }

func (r httpResponder) Present(ctx context.Context, _, token, keyAuth string) error {
	return r.store.Put(ctx, token, keyAuth)
}

func (r httpResponder) CleanUp(ctx context.Context, _, token, _ string) error {
	return r.store.Delete(ctx, token)
}

// solver answers the CA's challenges for one order. It replaces lego's own, which ignores
// contexts: that one sleeps between polls, looks up CNAMEs with the system's resolver, and would
// clean up with a context that may have ended.
type solver struct {
	ctx       context.Context
	core      *api.Core
	kind      challenge.Type
	responder responder
	// validated runs once all names are proven. An error stops the order before it is finalized.
	validated func() error
	started   bool
}

type task struct {
	domain         string // without "*."
	label          string
	token, keyAuth string
	url            string
}

// Solve is called by lego between creating the order and finalizing it.
func (s *solver) Solve(authzs []legoacme.Authorization) error {
	s.started = true
	var tasks []task
	for _, a := range authzs {
		if a.Status == legoacme.StatusValid {
			continue
		}
		label := challenge.GetTargetedDomain(a)
		c, err := challenge.FindChallenge(s.kind, a)
		if err != nil {
			return fmt.Errorf("%s: the CA does not offer %s: %w", label, s.kind, err)
		}
		keyAuth, err := s.core.GetKeyAuthorization(c.Token)
		if err != nil {
			return err
		}
		tasks = append(tasks, task{domain: a.Identifier.Value, label: label, token: c.Token, keyAuth: keyAuth, url: c.URL})
	}
	defer s.cleanUp(tasks)

	// No name is submitted unless all are ready: CAs limit failed validations.
	pctx, cancel := context.WithCancelCause(s.ctx)
	defer cancel(nil)
	each(tasks, func(t task) {
		if pctx.Err() != nil {
			return
		}
		if err := s.responder.Present(pctx, t.domain, t.token, t.keyAuth); err != nil {
			cancel(fmt.Errorf("publish challenge for %s: %w", t.label, err)) // the first one is kept
		}
	})
	if pctx.Err() != nil {
		return context.Cause(pctx)
	}
	if err := s.validate(tasks); err != nil {
		return err
	}
	return s.validated()
}

func (s *solver) validate(tasks []task) error {
	ctx, cancel := context.WithTimeout(s.ctx, validationTimeout)
	defer cancel()
	submitted := make([]legoacme.ExtendedChallenge, len(tasks))
	for i, t := range tasks {
		var err error
		if submitted[i], err = s.core.Challenges.New(t.url); err != nil {
			return fmt.Errorf("submit challenge for %s: %w", t.label, err)
		}
	}
	var failed []error
	for i, t := range tasks {
		if err := s.waitValid(ctx, submitted[i]); err != nil {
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
					return fmt.Errorf("the CA rejected the challenge: %w", c.Err())
				}
			}
			return fmt.Errorf("the authorization is %s", a.Status)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the CA to validate: %w", ctx.Err())
		case <-time.After(wait):
			wait = max(wait, min(wait*3/2, 10*time.Second))
		}
	}
}

// cleanUp runs even when the order's context has ended.
func (s *solver) cleanUp(tasks []task) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), cleanupTimeout)
	defer cancel()
	each(tasks, func(t task) {
		if err := s.responder.CleanUp(ctx, t.domain, t.token, t.keyAuth); err != nil {
			slog.Warn("could not remove ACME challenge", "domain", t.label, "challenge", s.kind, "error", err)
		}
	})
}

func each(tasks []task, f func(task)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallelChallenges)
	for _, t := range tasks {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			f(t)
		})
	}
	wg.Wait()
}
