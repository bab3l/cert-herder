package auth

import "context"

type ctxKey int

const actorKey ctxKey = 1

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
