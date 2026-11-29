//go:build linux

package cli

import "syscall"

// deathSignal makes the kernel kill the client when the process that
// started it dies, even by SIGKILL (Linux only).
func deathSignal(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGKILL }
