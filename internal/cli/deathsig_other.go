//go:build unix && !linux

package cli

import "syscall"

// deathSignal: macOS and the BSDs have no parent-death signal; a client
// whose hook was killed with SIGKILL is stopped by its own --timeout.
func deathSignal(a *syscall.SysProcAttr) {}
