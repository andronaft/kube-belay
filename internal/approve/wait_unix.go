//go:build unix

package approve

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitInput blocks until fd has input (true) or stop is closed (false).
func waitInput(fd int, stop <-chan struct{}) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		select {
		case <-stop:
			return false
		default:
		}
		n, err := unix.Poll(fds, 100)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return true // let the read report the problem
		}
		if n > 0 {
			return true
		}
	}
}
