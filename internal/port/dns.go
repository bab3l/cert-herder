package port

import "context"

// DNS01Solver publishes ACME dns-01 challenge TXT records.
type DNS01Solver interface {
	// Present publishes value at fqdn and returns once the CA can see it. Several values may be
	// presented for one name, also at the same time.
	Present(ctx context.Context, fqdn, value string) error
	// CleanUp removes value. It is called even if Present failed, and may be repeated.
	CleanUp(ctx context.Context, fqdn, value string) error
}
