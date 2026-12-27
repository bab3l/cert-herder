package pfxproc

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// program names the running program even if its file was replaced since.
func program() (string, error) { return "/proc/self/exe", nil }

func dieWithParent(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} }

// limitMemory allows this process that much more address space than it has now, as Go reserves a lot when
// it starts. RLIMIT_DATA would not do: Go first reserves memory and then makes it usable, and Linux does
// not count that second step before it has happened, so one allocation of any size would get through.
func limitMemory(more uint64) error {
	statm, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return err
	}
	fields := bytes.Fields(statm)
	if len(fields) == 0 {
		return strconv.ErrSyntax
	}
	pages, err := strconv.ParseUint(string(fields[0]), 10, 64)
	if err != nil {
		return err
	}
	limit := pages*uint64(os.Getpagesize()) + more // #nosec G115 -- positive
	return syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: limit, Max: limit})
}
