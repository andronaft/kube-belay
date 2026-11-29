//go:build !unix

package cli

import "os/exec"

// On systems without process groups only the client itself is killed.
func setProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {}
