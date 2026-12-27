// Command cert-herder-cli works with a cert-herder server from the command line.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	"github.com/cert-herder/cert-herder/internal/pfxproc"
	"github.com/cert-herder/cert-herder/internal/version"
)

// Exit codes.
const (
	exitOK     = 0
	exitFailed = 1 // something was not imported
	exitUsage  = 2 // nothing was tried
)

const usage = `usage: cert-herder-cli import --dir DIR [options]

Imports the certificates and keys in a directory, such as a Git repository.
Run "cert-herder-cli import --help" for the options.

"cert-herder-cli version" prints the version.
`

// environment is what the program gets from outside, so that tests can replace it.
type environment struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	// readPassword reads a line from the terminal without showing it.
	readPassword func(context.Context) (string, error)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == pfxproc.Command {
		pfxproc.Main()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, environment{os.Stdin, os.Stdout, os.Stderr, os.Getenv, readPassword}, os.Args[1:])
	stop()
	os.Exit(code)
}

// orInterrupted waits for read, which cannot be stopped, no longer than for ctx. Then the program must end,
// because read still has the input.
func orInterrupted(ctx context.Context, read func() (string, error)) (string, error) {
	type result struct {
		text string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		text, err := read()
		done <- result{text, err}
	}()
	select {
	case r := <-done:
		return r.text, r.err
	case <-ctx.Done():
		return "", errors.New("interrupted")
	}
}

func readPassword(ctx context.Context) (string, error) {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a small number
	if !term.IsTerminal(fd) {
		return "", errors.New("--ask-password needs a terminal; use --password-file instead")
	}
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	// After an interruption, ReadPassword does not get to this.
	defer func() { _ = term.Restore(fd, state) }()
	return orInterrupted(ctx, func() (string, error) {
		b, err := term.ReadPassword(fd)
		return string(b), err
	})
}

func run(ctx context.Context, env environment, args []string) int {
	if len(args) == 1 && args[0] == "version" {
		_, _ = fmt.Fprintln(env.stdout, version.Version)
		return exitOK
	}
	if len(args) == 0 || args[0] != "import" {
		_, _ = fmt.Fprint(env.stderr, usage)
		return exitUsage
	}
	return runImport(ctx, env, args[1:])
}
