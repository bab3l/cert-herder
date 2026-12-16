package acme

import (
	"context"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"

	"github.com/cert-herder/cert-herder/internal/port"
)

type dns01Adapter struct {
	solver port.DNS01Solver
	ctx    context.Context
}

var _ challenge.Provider = (*dns01Adapter)(nil)

func newDNS01Adapter(ctx context.Context, s port.DNS01Solver) *dns01Adapter {
	return &dns01Adapter{solver: s, ctx: ctx}
}

func (a *dns01Adapter) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return a.solver.Present(a.ctx, info.EffectiveFQDN, info.Value)
}

func (a *dns01Adapter) CleanUp(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return a.solver.CleanUp(a.ctx, info.EffectiveFQDN, info.Value)
}

type http01Adapter struct {
	store port.HTTP01TokenStore
	ctx   context.Context
}

var _ challenge.Provider = (*http01Adapter)(nil)

func newHTTP01Adapter(ctx context.Context, s port.HTTP01TokenStore) *http01Adapter {
	return &http01Adapter{store: s, ctx: ctx}
}

func (a *http01Adapter) Present(_, token, keyAuth string) error {
	return a.store.Put(a.ctx, token, keyAuth)
}

func (a *http01Adapter) CleanUp(_, token, _ string) error {
	return a.store.Delete(a.ctx, token)
}
