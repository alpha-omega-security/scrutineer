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

// pidNamespace identifies this process's PID namespace, such as
// "pid:[4026531836]" on Linux. It is empty where /proc has no namespace link,
// as on macOS, which has a single PID namespace.
func pidNamespace() string {
	ns, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return ""
	}
	return ns
}
