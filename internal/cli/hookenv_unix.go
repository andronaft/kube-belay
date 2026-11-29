//go:build unix

package cli

import (
	"os"
	"syscall"
)

// privateFolder says why dir is not a folder only you control, or "": it
// must be yours (or root's with the sticky bit, as /tmp is), and not
// writable by group or others without the sticky bit.
func privateFolder(dir string) string {
	st, err := os.Stat(dir)
	if err != nil {
		return "cannot be checked"
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	sticky := st.Mode()&os.ModeSticky != 0
	switch {
	case int(s.Uid) != os.Getuid() && !(s.Uid == 0 && sticky):
		return "belongs to someone else"
	case st.Mode().Perm()&0o022 != 0 && !sticky:
		return "can be written by group or others"
	}
	return ""
}
