package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/keystore"
	"github.com/cert-herder/cert-herder/internal/pfxproc"
	"github.com/cert-herder/cert-herder/internal/telemetry"
	"github.com/cert-herder/cert-herder/internal/version"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == pfxproc.Command {
		pfxproc.Main()
	}
	if len(os.Args) > 1 {
		if err := command(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	slog.SetDefault(slog.New(telemetry.WithTraceIDs(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))))
	if err := run(RunDeps{}); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func command(args []string) error {
	name := ""
	if len(args) == 1 {
		name = args[0]
	}
	var out string
	var err error
	switch name {
	case "generate-master-key":
		out, err = keystore.GenerateMasterKey()
	case "version":
		out = version.Version
	case "hash-password":
		out, err = hashPassword(os.Stdin)
	default:
		return errors.New(`usage: cert-herder [command]

Without a command, runs the server.

  generate-master-key   print a new key for CERT_HERDER_MASTER_KEY
  version               print the version
  hash-password         read a password from standard input and print its hash
                        for CERT_HERDER_BASIC_USERS_FILE (lines of username:hash)`)
	}
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

func hashPassword(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	pw := strings.TrimRight(line, "\r\n")
	if len(pw) < 12 {
		return "", errors.New("the password must have at least 12 characters")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(h), err
}
