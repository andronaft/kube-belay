//go:build unix

package cli

import (
	"os"
	"syscall"
)

// linkCount is a file's number of hard links.
func linkCount(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}
