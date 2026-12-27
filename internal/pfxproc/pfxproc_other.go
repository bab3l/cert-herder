//go:build !linux

package pfxproc

import "os"

func program() (string, error) { return os.Executable() }

// limitMemory does nothing: there is no limit that suits Go everywhere.
func limitMemory(uint64) error { return nil }
