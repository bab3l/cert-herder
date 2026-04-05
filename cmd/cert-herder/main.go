package main

import (
	"log/slog"
	"os"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(RunDeps{}); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}
