//go:build !unix

package cli

func privateFolder(dir string) string { return "" }
