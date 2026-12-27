// Package pfxproc opens PKCS#12 files in a child process, because a hostile file can keep the
// decoder busy without end, and only a process can be stopped.
//
// The child is the running program itself, started with the argument [Command]; the program must call
// [Main] when it gets that. The file, its passwords and its content travel only through pipes. The
// child's environment is empty, so it is not given the master key or database settings. It still runs
// as the same user: this protects against files that cost too much, not against somebody who can
// make the decoder run code of theirs.
package pfxproc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/fairslots"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// Command is the argument that makes a program call [Main]. People have no use for it.
const Command = "decode-pfx"

const (
	softMemory = 128 << 20
	hardMemory = 256 << 20 // more than the child has at its start
)

// maxLife ends a child whose parent died before it could stop it. Only tests change it.
var maxLife = 2 * time.Minute

// Exit codes of the child. Go itself uses 2 when memory runs out.
const (
	exitFailed = 1
	exitLate   = 3
)

// Main handles one file and ends the process.
func Main() {
	time.AfterFunc(maxLife, func() { os.Exit(exitLate) })
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(softMemory)
	if limitMemory(hardMemory) != nil || certimport.ServePFX(os.Stdin, os.Stdout) != nil {
		os.Exit(exitFailed)
	}
	os.Exit(0)
}

// Runner starts the children.
type Runner struct {
	slots     *fairslots.Slots
	timeLimit time.Duration
}

// New returns a runner that has at most the given number of children at a time, in total and for each
// owner, and gives each file the given time.
func New(children, perOwner int, timeLimit time.Duration) *Runner {
	return &Runner{slots: fairslots.New(children, perOwner), timeLimit: timeLimit}
}

// For returns what opens the files of one owner, such as a tenant.
func (r *Runner) For(owner string) certimport.PFXProcess {
	return func(ctx context.Context, request []byte) ([]byte, error) {
		release, err := r.slots.Acquire(ctx, owner)
		if err != nil {
			return nil, err
		}
		defer release()
		return r.run(ctx, request)
	}
}

func (r *Runner) run(ctx context.Context, request []byte) (_ []byte, err error) {
	ctx, end := telemetry.Start(ctx, "pfx.decode")
	defer func() { end(err) }()
	path, err := program()
	if err != nil {
		return nil, err
	}
	limited, cancel := context.WithTimeout(ctx, r.timeLimit)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(limited, path, Command) // #nosec G204 -- this program itself
	cmd.Env = []string{}                               // nil would pass on everything
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout = bytes.NewReader(request), &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	dieWithParent(cmd)
	// Linux ends the child together with the thread that started it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return out.Bytes(), nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case limited.Err() != nil:
		return nil, certimport.ErrPFXLimit
	case errors.As(err, &exit) && exit.ExitCode() != exitFailed: // out of memory, or killed by the system
		return nil, certimport.ErrPFXLimit
	}
	return nil, fmt.Errorf("child process: %w", err)
}
