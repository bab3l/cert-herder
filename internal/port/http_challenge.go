package port

import "context"

// HTTP01TokenStore backs centralized http-01 validation: the app serves
// /.well-known/acme-challenge/{token} and origin sites may reverse-proxy to it.
type HTTP01TokenStore interface {
	Put(ctx context.Context, token, keyAuth string) error
	Get(ctx context.Context, token string) (keyAuth string, ok bool)
	Delete(ctx context.Context, token string) error
}
