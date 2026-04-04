package port

import "context"

// DNS01Solver publishes ACME dns-01 challenge TXT records.
type DNS01Solver interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
}
