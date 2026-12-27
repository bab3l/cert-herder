// Package certimport reads certificates and private keys from untrusted files and
// works out what belongs together: keys to certificates, certificates to chains, and
// older versions to newer ones.
//
// Use [Parse] for uploads and [Scan] for a directory. Both return a [Report] that can
// be printed, logged and encoded as JSON: it never contains key material or passwords.
// Private keys are only available from [Certificate.PrivateKeyPEM] and [Key.PrivateKeyPEM].
//
// Issuers are confirmed by their signature, but the package does not consult system
// roots or the network, so a complete chain says nothing about trust.
//
// # Versions
//
// Certificates are versions of each other if they have the same names, key type and
// role: server, or else exactly the same extended key usages. A certificate without
// extended key usages counts as a server certificate that also allows client
// authentication. RSA and ECDSA certificates are kept apart because servers use both at
// once. Among versions:
//
//   - One supersedes the other only if both come from the same CA: their issuers have the
//     same organisation and country, and both or neither have a word such as "staging" or
//     "test" in their name. Issuers without an organisation must be equal. Self-signed
//     certificates are never the same CA as others. These are only names, which anybody
//     can put in a certificate.
//   - A valid certificate supersedes an expired one.
//   - Between two valid or two expired ones, the newer supersedes the older, by start and
//     then by end of validity, unless only the older has its private key or only the
//     older allows client authentication.
//   - A certificate that is not yet valid neither supersedes nor is superseded.
//
// So a certificate that can be used now is only superseded by another that can be used
// now. Several versions can be current at once; each then has its own suggested name.
// Importing every certificate with an empty SupersededBy loses nothing that is in use.
//
// # Encrypted files
//
// This package has no cryptography of its own. PKCS#12 files are opened by go-pkcs12, which
// takes one key with its certificates, or a Java trust store. Old encrypted PEM keys
// are opened by crypto/x509. Encrypted PKCS#8 keys are only reported.
//
// # Hostile PKCS#12 files
//
// A PKCS#12 file says how often the password is to be hashed, and go-pkcs12 obeys
// without a limit and cannot be interrupted. [Limits.KDFIterations] refuses files whose
// visible counts are too high. But a key may be wrapped in a second layer of encryption,
// where its count cannot be seen beforehand. So decode files from others in a process
// that can be killed: set [Options.PFXProcess], for which package pfxproc has an
// implementation.
//
// Without it, PKCS#12 files are decoded in this process, one at a time. Callers still
// return when their ctx ends, but a hostile file then occupies a CPU core and keeps
// every other PKCS#12 file waiting until the process ends.
package certimport

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrTooLarge is returned when there are too many inputs or passwords, or one input is too big.
var ErrTooLarge = errors.New("import input is too large")

const (
	defaultExpiresSoon = 30 * 24 * time.Hour
	maxPasswords       = 64
)

// Limits bounds the work done for untrusted input. Zero values select the defaults.
type Limits struct {
	FileSize     int64 // bytes per file; default 1 MiB
	Files        int   // files examined, relevant or not; default 20 for Parse, 50,000 for Scan
	Blocks       int   // PEM blocks per file; default 1,000
	Certificates int   // certificates and keys in total; default 20,000

	// KDFIterations is the password hashing allowed for the whole import: the visible
	// iteration counts, summed over all files and passwords tried. The default is
	// 5,000,000 for Parse, about two seconds, and 100,000,000 for Scan. See the package
	// documentation for what it cannot catch.
	KDFIterations int64
}

func (l Limits) withDefaults(files int, iterations int64) Limits {
	if l.FileSize <= 0 {
		l.FileSize = 1 << 20
	}
	if l.Files <= 0 {
		l.Files = files
	}
	if l.Blocks <= 0 {
		l.Blocks = 1_000
	}
	if l.Certificates <= 0 {
		l.Certificates = 20_000
	}
	if l.KDFIterations <= 0 {
		l.KDFIterations = iterations
	}
	return l
}

// Options controls [Parse] and [Scan]. The zero value is usable.
type Options struct {
	Passwords   Passwords     // tried on PKCS#12 files and old encrypted PEM keys
	Now         time.Time     // default: the current time
	ExpiresSoon time.Duration // default: 30 days
	Limits      Limits

	// PFXProcess opens PKCS#12 files in another process. See the package documentation.
	PFXProcess PFXProcess
}

func (o Options) withDefaults(files int, iterations int64) (Options, error) {
	if n := len(o.Passwords.all()); n > maxPasswords {
		return o, fmt.Errorf("%w: %d passwords, at most %d are allowed", ErrTooLarge, n, maxPasswords)
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.ExpiresSoon <= 0 {
		o.ExpiresSoon = defaultExpiresSoon
	}
	o.Limits = o.Limits.withDefaults(files, iterations)
	return o, nil
}

// Parse examines the inputs of one upload together, so a certificate, its key and its
// chain may arrive separately. Problems with the content are findings in the report;
// an error means that nothing was examined or that ctx ended.
func Parse(ctx context.Context, opts Options, inputs ...Input) (*Report, error) {
	opts, err := opts.withDefaults(20, 5_000_000)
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
