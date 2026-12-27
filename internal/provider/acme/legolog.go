package acme

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	legolog "github.com/go-acme/lego/v4/log"
)

func init() { legolog.Logger = legoLogger{} }

// legoLogger passes on what lego logs, which has no context.
type legoLogger struct{}

func (legoLogger) Print(args ...any)                 { legoLog(fmt.Sprint(args...)) }
func (legoLogger) Println(args ...any)               { legoLog(fmt.Sprintln(args...)) }
func (legoLogger) Printf(format string, args ...any) { legoLog(fmt.Sprintf(format, args...)) }

// lego's library never calls these.
func (l legoLogger) Fatal(args ...any)                 { l.Print(args...); os.Exit(1) }
func (l legoLogger) Fatalln(args ...any)               { l.Println(args...); os.Exit(1) }
func (l legoLogger) Fatalf(format string, args ...any) { l.Printf(format, args...); os.Exit(1) }

func legoLog(msg string) {
	level := slog.LevelInfo
	msg, warning := strings.CutPrefix(strings.TrimSpace(msg), "[WARN] ")
	if warning {
		level = slog.LevelWarn
	}
	slog.Log(context.Background(), level, strings.TrimPrefix(msg, "[INFO] "), "logger", "lego")
}
