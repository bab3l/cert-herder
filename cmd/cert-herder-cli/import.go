package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/pfxproc"
)

// Actions and reasons of the server that matter here, and two of this program's own.
const (
	actionCreated    = "created"
	actionNewVersion = "new_version"
	actionPresent    = "present"
	actionSkipped    = "skipped"
	actionReady      = "ready"  // found, but no server was asked
	actionFailed     = "failed" // the request failed

	reasonSuperseded   = "superseded"
	reasonExpired      = "expired"
	reasonAmbiguous    = "ambiguous"
	reasonKeyNotStored = "key_not_stored"
)

const importHelp = `usage: cert-herder-cli import --dir DIR [options]

Finds certificates and private keys below DIR, shows what would be imported, and asks before it
imports. Importing again is harmless: what is already stored stays as it is.

The server and API key (role operator or admin) come from the environment:
  CERT_HERDER_URL                          such as https://certs.example.com
  CERT_HERDER_API_KEY or _API_KEY_FILE     the key, or a file that holds it
The certificates, without their private keys, are sent to the server first, which says what it would do.
The keys follow only after you confirm. Without CERT_HERDER_URL, --dry-run only reads the files.

Exit status: 0 if every certificate still of use is stored with its key (or, in a dry run, would be),
1 if not or if a file could not be read, 2 if nothing was tried.

Options:
`

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

type importOptions struct {
	dir, keyFile, passwordFile, consumer, profile   string
	destinations                                    list
	dryRun, json, yes, keyExposed, promptForSecrets bool
}

// row is one certificate that was found.
type row struct {
	certimport.Certificate
	outcome
}

// done reports whether everything of use about the certificate is stored, or would be.
func (r *row) done() bool {
	switch r.Action {
	case actionFailed:
		return false
	case actionSkipped:
		return r.Reason == reasonSuperseded || r.Reason == reasonExpired
	}
	return r.Reason != reasonKeyNotStored
}

func (r *row) planned() bool { return r.Action == actionCreated || r.Action == actionNewVersion }

func parseImportFlags(env environment, args []string) (*importOptions, error) {
	var o importOptions
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(env.stderr, importHelp)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.dir, "dir", "", "the `directory` to read")
	fs.BoolVar(&o.dryRun, "dry-run", false, "change nothing")
	fs.BoolVar(&o.json, "json", false, "print JSON; needs --dry-run or --yes")
	fs.BoolVar(&o.yes, "yes", false, "do not ask before importing")
	fs.BoolVar(&o.keyExposed, "key-exposed", true, "mark the keys as exposed, because everyone with a copy of the repository has them")
	fs.StringVar(&o.consumer, "consumer", "", "`name` or ID of the consumer that is to own the certificates")
	fs.StringVar(&o.profile, "profile", "", "`name` or ID of their profile")
	fs.Var(&o.destinations, "destination", "`name` or ID of a destination to deliver to; may be repeated")
	fs.StringVar(&o.passwordFile, "password-file", "", "`file` with passwords of PFX files and encrypted keys, one on each line")
	fs.BoolVar(&o.promptForSecrets, "ask-password", false, "ask for these passwords")
	fs.StringVar(&o.keyFile, "api-key-file", "", "`file` with the API key, instead of the environment")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	switch {
	case fs.NArg() > 0:
		return nil, errors.New("unexpected argument " + printable(fs.Arg(0)))
	case o.dir == "":
		return nil, errors.New("--dir is required")
	case o.json && !o.dryRun && !o.yes:
		return nil, errors.New("--json needs --dry-run or --yes")
	}
	return &o, nil
}

func runImport(ctx context.Context, env environment, args []string) int {
	complain := func(err error) int {
		_, _ = fmt.Fprintln(env.stderr, "cert-herder-cli: "+printable(err.Error()))
		return exitUsage
	}
	o, err := parseImportFlags(env, args)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		return complain(err)
	}
	c, err := newClient(env, o.keyFile)
	if err != nil {
		return complain(err)
	}
	if c == nil && !o.dryRun {
		return complain(errors.New("set CERT_HERDER_URL, or use --dry-run"))
	}
	template := importRequest{KeyExposed: o.keyExposed}
	if c != nil {
		if err := c.lookUpAll(ctx, o, &template); err != nil {
			return complain(err)
		}
	}
	passwords, err := readPasswords(ctx, env, o)
	if err != nil {
		return complain(err)
	}
	report, err := scan(ctx, o.dir, passwords)
	if err != nil {
		return complain(err)
	}

	rows := planLocally(report)
	if c != nil {
		if err := send(ctx, c, template, true, rows); err != nil {
			return complain(err)
		}
	}
	out := &printer{env: env, json: o.json, report: report, rows: rows, dryRun: o.dryRun}
	if o.dryRun {
		out.print()
		return exitCode(report, rows)
	}
	if report.Truncated {
		out.print()
		return complain(errors.New("nothing was imported, because not all files could be read; import parts of the directory"))
	}
	count := 0
	for i := range rows {
		if rows[i].planned() {
			count++
		}
	}
	if count > 0 {
		if !o.yes {
			out.dryRun = true
			out.print()
			out.dryRun = false
			yes, err := confirm(ctx, env, count, c, o.keyExposed)
			if err != nil {
				_, _ = fmt.Fprintln(env.stderr)
				return complain(err)
			}
			if !yes {
				_, _ = fmt.Fprintln(env.stderr, "Nothing was imported.")
				return exitUsage
			}
		}
		if err := send(ctx, c, template, false, rows); err != nil {
			out.print() // some may be stored
			_ = complain(err)
			return exitFailed
		}
	}
	out.print()
	return exitCode(report, rows)
}

func (c *client) lookUpAll(ctx context.Context, o *importOptions, req *importRequest) error {
	for _, ref := range []struct {
		path string
		name string
		set  func(id uuid.UUID)
	}{
		{"consumers", o.consumer, func(id uuid.UUID) { req.ConsumerID = &id }},
		{"profiles", o.profile, func(id uuid.UUID) { req.ProfileID = &id }},
	} {
		if ref.name == "" {
			continue
		}
		id, err := c.lookUp(ctx, ref.path, ref.name)
		if err != nil {
			return err
		}
		ref.set(id)
	}
	for _, name := range o.destinations {
		id, err := c.lookUp(ctx, "destinations", name)
		if err != nil {
			return err
		}
		req.DestinationIDs = append(req.DestinationIDs, id)
	}
	return nil
}

func readPasswords(ctx context.Context, env environment, o *importOptions) (certimport.Passwords, error) {
	var all []string
	if o.passwordFile != "" {
		b, err := os.ReadFile(o.passwordFile) // #nosec G304 G703 -- named by the user
		if err != nil {
			return certimport.Passwords{}, fmt.Errorf("passwords: %w", err)
		}
		for line := range strings.Lines(string(b)) {
			if line = strings.TrimRight(line, "\r\n"); line != "" {
				all = append(all, line)
			}
		}
	}
	for o.promptForSecrets {
		_, _ = fmt.Fprint(env.stderr, "Password of PFX files (Enter to finish): ")
		pw, err := env.readPassword(ctx)
		_, _ = fmt.Fprintln(env.stderr)
		if err != nil {
			return certimport.Passwords{}, err
		}
		if pw == "" {
			break
		}
		all = append(all, pw)
	}
	return certimport.NewPasswords(all...), nil
}

func scan(ctx context.Context, dir string, passwords certimport.Passwords) (*certimport.Report, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return certimport.Scan(ctx, root.FS(), certimport.Options{Passwords: passwords, PFXProcess: pfxproc.New(1, 1, 30*time.Second).For("")})
}

// planLocally leaves out what no server needs to be asked about.
func planLocally(report *certimport.Report) []row {
	rows := make([]row, len(report.Certificates))
	for i, c := range report.Certificates {
		rows[i] = row{c, outcome{Action: actionReady}}
		switch {
		case c.SupersededBy != "":
			rows[i].outcome = outcome{Action: actionSkipped, Reason: reasonSuperseded}
		case hasFinding(&c, certimport.CodeExpired):
			rows[i].outcome = outcome{Action: actionSkipped, Reason: reasonExpired}
		}
	}
	return rows
}

func hasFinding(c *certimport.Certificate, code certimport.Code) bool {
	return slices.ContainsFunc(c.Findings, func(f certimport.Finding) bool { return f.Code == code })
}

// send tells the server about each certificate by itself, so that one failure does not stop the others. It
// gives up only when no other request can succeed. A dry run says which private keys there are, but does
// not send them.
func send(ctx context.Context, c *client, template importRequest, dryRun bool, rows []row) error {
	for i := range rows {
		r := &rows[i]
		if (dryRun && r.Action != actionReady) || (!dryRun && !r.planned()) {
			continue
		}
		req := template
		req.DryRun, req.Name = dryRun, r.SuggestedName
		content := slices.Concat(r.CertificatePEM(), r.ChainPEM())
		if r.HasKey && dryRun {
			req.WithKey = []string{r.Fingerprint}
		} else if r.HasKey {
			key, err := r.PrivateKeyPEM()
			if err != nil {
				return err
			}
			content = append(content, key...)
		}
		req.Files = []importFile{{Name: strings.ToValidUTF8(r.Files[0], "\uFFFD"), Content: content}}
		result, err := c.importCertificate(ctx, req, r.Fingerprint)
		var refused *apiError
		switch {
		case err == nil && dryRun && result.Action == actionCreated && hasFinding(&r.Certificate, certimport.CodeOtherIssuer):
			// The server sees one at a time, so it cannot know.
			r.outcome = outcome{Action: actionSkipped, Reason: reasonAmbiguous, Message: "the directory holds another certificate with the same names from another CA; import the right one by itself"}
		case err == nil:
			r.outcome = result
		case ctx.Err() != nil:
			return errors.New("interrupted; run the import again to complete it")
		case errors.As(err, &refused) && (refused.status == http.StatusUnauthorized || refused.status == http.StatusForbidden):
			return err
		default:
			r.outcome = outcome{Action: actionFailed, Message: err.Error()}
		}
	}
	return nil
}

func confirm(ctx context.Context, env environment, count int, c *client, exposed bool) (bool, error) {
	mark := "NOT marked as exposed"
	if exposed {
		mark = "marked as exposed"
	}
	_, _ = fmt.Fprintf(env.stderr, "\nImport %d certificate(s) into %s, with their keys %s? [y/N] ", count, printable(c.base.String()), mark)
	answer, err := orInterrupted(ctx, func() (string, error) {
		text, _ := bufio.NewReader(env.stdin).ReadString('\n') // no input is a no
		return text, nil
	})
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", err
}

func exitCode(report *certimport.Report, rows []row) int {
	if report.Truncated {
		return exitFailed
	}
	for i := range rows {
		if !rows[i].done() {
			return exitFailed
		}
	}
	// What is in these files could have been a certificate.
	for _, f := range report.Files {
		if slices.ContainsFunc(f.Findings, func(f certimport.Finding) bool { return f.Severity == certimport.Error }) {
			return exitFailed
		}
	}
	return exitOK
}
