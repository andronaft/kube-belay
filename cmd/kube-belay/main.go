// Command kube-belay is a local proxy between an AI coding agent and a
// Kubernetes API server. Installed as kubectl-belay it is also a kubectl
// plugin ("kubectl belay serve").
package main

import (
	"os"

	"github.com/andronaft/kube-belay/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
