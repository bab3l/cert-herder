package dns

import "errors"

// ErrNotConfigured means required cloud credentials or zone identifiers are missing.
var ErrNotConfigured = errors.New("dns solver not configured")
