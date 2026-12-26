// Package certimport reads certificates and private keys from untrusted files and
// works out what belongs together: keys to certificates, certificates to chains, and
// older versions to newer ones.
//
// Use [Parse] for uploads and [Scan] for a directory. Both return a [Report] that can
// be printed, logged and encoded as JSON: it never contains key material or passwords.
// Private keys are only available from [Certificate.PrivateKeyPEM] and [Key.PrivateKeyPEM].
//
// The package does not consult system roots or the network, so a complete chain says
// nothing about trust.
package certimport

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrTooLarge is returned by [Parse] when there are too many inputs or one is too big.
var ErrTooLarge = errors.New("import input is too large")

const (
	defaultExpiresSoon = 30 * 24 * time.Hour
	maxPasswords       = 64
)

// Limits bounds the work done for untrusted input. Zero values select the defaults.
type Limits struct {
	FileSize     int64 // bytes per file; default 1 MiB
	Files        int   // files examined, relevant or not; default 50,000
	Blocks       int   // PEM blocks or PKCS#12 entries per file; default 1,000
	Certificates int   // certificates and keys in total; default 20,000

	// KDFIterations is the password hashing allowed per file, summed over all keys
	// and passwords tried; default 5,000,000. PKCS#12 files name their own cost,
	// so without a limit a tiny file could keep a CPU busy for hours.
	KDFIterations int64
}

func (l Limits) withDefaults() Limits {
	if l.FileSize <= 0 {
		l.FileSize = 1 << 20
	}
	if l.Files <= 0 {
		l.Files = 50_000
	}
	if l.Blocks <= 0 {
		l.Blocks = 1_000
	}
	if l.Certificates <= 0 {
		l.Certificates = 20_000
	}
	if l.KDFIterations <= 0 {
		l.KDFIterations = 5_000_000
	}
	return l
}

// Options controls [Parse] and [Scan]. The zero value is usable.
type Options struct {
	Passwords   Passwords     // tried on every encrypted key and PKCS#12 file
	Now         time.Time     // default: the current time
	ExpiresSoon time.Duration // default: 30 days
	Limits      Limits
}

func (o Options) withDefaults() (Options, error) {
	if n := len(o.Passwords.all()); n > maxPasswords {
		return o, fmt.Errorf("%d passwords given, at most %d are allowed", n, maxPasswords)
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.ExpiresSoon <= 0 {
		o.ExpiresSoon = defaultExpiresSoon
	}
	o.Limits = o.Limits.withDefaults()
	return o, nil
}

// Parse examines the inputs of one upload together, so a certificate, its key and its
// chain may arrive separately. Problems with the content are findings in the report;
// an error means that nothing was examined or that ctx ended.
func Parse(ctx context.Context, opts Options, inputs ...Input) (*Report, error) {
	opts, err := opts.withDefaults()
	if err != nil {
		return nil, err
	}
	if len(inputs) > opts.Limits.Files {
		return nil, fmt.Errorf("%w: %d files, at most %d are allowed", ErrTooLarge, len(inputs), opts.Limits.Files)
	}
	for _, in := range inputs {
		if int64(len(in.bytes())) > opts.Limits.FileSize {
			return nil, fmt.Errorf("%w: at most %d bytes per file are allowed", ErrTooLarge, opts.Limits.FileSize)
		}
	}
	c := newCollector(opts)
	for _, in := range inputs {
		if err := c.read(ctx, in.name, in.bytes()); err != nil {
			return nil, err
		}
		if c.full {
			break
		}
	}
	return c.assemble(ctx)
}
