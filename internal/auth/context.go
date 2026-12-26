package auth

import (
	"context"

	"github.com/cert-herder/cert-herder/internal/domain"
)

type ctxKey int

const (
	actorKey ctxKey = iota + 1
	principalKey
)

// WithActor stores the authenticated principal for audit and logging.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey, actor)
}

// Actor returns the authenticated principal or "anonymous".
func Actor(ctx context.Context) string {
	v, _ := ctx.Value(actorKey).(string)
	if v == "" {
		return "anonymous"
	}
	return v
}

// WithPrincipal stores the authenticated caller, who is also the actor.
func WithPrincipal(ctx context.Context, p domain.Principal) context.Context {
	return WithActor(context.WithValue(ctx, principalKey, p), p.Actor)
}

// Principal returns the authenticated caller. ok is false if there is none; then nothing is allowed.
func Principal(ctx context.Context) (p domain.Principal, ok bool) {
	p, ok = ctx.Value(principalKey).(domain.Principal)
	return p, ok
}
