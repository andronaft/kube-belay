//go:build unix

package approve

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitInput blocks until fd has input, stop is closed, or news arrives.
func waitInput(fd int, stop <-chan struct{}, news <-chan string) inputState {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		select {
		case <-stop:
			return inputStopped
		default:
		}
		if len(news) > 0 {
			return inputNews
		}
		n, err := unix.Poll(fds, 100)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return inputReady // let the read report the problem
		}
		if n > 0 {
			return inputReady
		}
	}
}
