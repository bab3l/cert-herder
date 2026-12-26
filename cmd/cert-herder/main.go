package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/cert-herder/cert-herder/internal/keystore"
)

func main() {
	if len(os.Args) > 1 {
		if err := command(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(RunDeps{}); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func command(args []string) error {
	if len(args) != 1 || args[0] != "generate-master-key" {
		return fmt.Errorf("usage: cert-herder [generate-master-key]\nWithout arguments, runs the server")
	}
	key, err := keystore.GenerateMasterKey()
	if err != nil {
		return err
	}
	fmt.Println(key)
	return nil
}
