//go:build !unix

package approve

// waitInput cannot wait for input here; the read blocks instead.
func waitInput(fd int, stop <-chan struct{}, news <-chan string) inputState { return inputReady }
