//go:build !unix

package audit

import "os"

func lockFile(f *os.File) {}

func locked(path string) bool { return false }
