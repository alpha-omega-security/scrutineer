//go:build !windows

package worker

import (
	"errors"
	"os"
	"syscall"
)

// processRunning reports whether pid is a live process. EPERM means it exists
// under another user.
func processRunning(pid int) bool {
	process, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = process.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}
