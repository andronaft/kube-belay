//go:build linux

package approve

import "golang.org/x/sys/unix"

// flushInput discards what was typed but not read yet.
func flushInput(fd int) { _ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
