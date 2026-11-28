//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package approve

// flushInput is not available here; the guard time still applies.
func flushInput(fd int) {}
