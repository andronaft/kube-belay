//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package approve

import "golang.org/x/sys/unix"

// flushInput discards what was typed but not read yet.
func flushInput(fd int) { _ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fread) }

// fread is FREAD from <sys/fcntl.h>: flush the input queue only.
const fread = 0x1
