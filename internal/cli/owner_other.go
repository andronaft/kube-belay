//go:build !unix

package cli

import "os"

func ownedByMe(fi os.FileInfo) bool { return false }
