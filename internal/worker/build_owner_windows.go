//go:build windows

package worker

import (
	"errors"
	"syscall"
)

// processRunning reports whether pid is a live process. Access denied means it
// exists under another user.
func processRunning(pid int) bool {
	const stillActive = 259
	handle, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, syscall.ERROR_ACCESS_DENIED)
	}
	defer func() { _ = syscall.CloseHandle(handle) }()
	var exitCode uint32
	if err := syscall.GetExitCodeProcess(handle, &exitCode); err != nil {
		return true
	}
	return exitCode == stillActive
}

// pidNamespace is empty on Windows, which has a single process ID space.
func pidNamespace() string { return "" }
