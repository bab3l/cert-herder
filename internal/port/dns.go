package port

import "context"

// DNS01Record is a TXT value that answers an ACME dns-01 challenge.
type DNS01Record struct{ FQDN, Value string }

// DNS01Solver publishes ACME dns-01 challenge TXT records.
type DNS01Solver interface {
	// Present publishes the records of one order and returns once the CA can see them all.
	// Several values may be presented for one name, also by orders running at the same time.
	//
	// The returned function removes what this call may have written, and nothing else. It is
	// never nil and must be called even after an error. It may be repeated if it fails.
	Present(ctx context.Context, records []DNS01Record) (cleanUp func(context.Context) error, err error)
}
