// Command fakeclient runs the shell script next to it, named after itself
// with ".sh", with its own arguments: a fake kubectl or helm that is a
// binary, for the hook's tests.
package main

import (
	"os"
	"syscall"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(127)
	}
	argv := append([]string{"sh", exe + ".sh"}, os.Args[1:]...)
	if err := syscall.Exec("/bin/sh", argv, os.Environ()); err != nil {
		os.Exit(127)
	}
}
