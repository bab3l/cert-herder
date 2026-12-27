//go:build !linux

package pfxproc

import (
	"os"
	"os/exec"
)

func program() (string, error) { return os.Executable() }

// dieWithParent does nothing; the child ends itself after a while.
func dieWithParent(*exec.Cmd) {}

// limitMemory does nothing: there is no limit that suits Go everywhere.
func limitMemory(uint64) error { return nil }
