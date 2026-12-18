//go:build !windows

package worker

import (
	"errors"
	"os"
	"runtime"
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
// "pid:[4026531836]" on Linux. It is empty when Linux hides the namespace
// link, which the sweep treats as unknown. Other systems, such as macOS, have
// a single PID namespace named after the system.
func pidNamespace() string {
	if ns, err := os.Readlink("/proc/self/ns/pid"); err == nil {
		return ns
	}
	if runtime.GOOS == "linux" {
		return ""
	}
	return runtime.GOOS
}
