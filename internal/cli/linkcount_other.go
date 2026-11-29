//go:build !unix

package cli

import "os"

func linkCount(fi os.FileInfo) (uint64, bool) { return 0, false }
