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

// limitMemory allows this process that much more data than it has now. RLIMIT_AS would also count what
// Go only reserves.
func limitMemory(more uint64) error {
	statm, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return err
	}
	fields := bytes.Fields(statm)
	if len(fields) < 6 {
		return strconv.ErrSyntax
	}
	pages, err := strconv.ParseUint(string(fields[5]), 10, 64)
	if err != nil {
		return err
	}
	limit := pages*uint64(os.Getpagesize()) + more // #nosec G115 -- positive
	return syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: limit, Max: limit})
}
