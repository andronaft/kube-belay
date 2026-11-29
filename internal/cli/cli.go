// Package cli is the kube-belay command line.
package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Version is set at build time with -ldflags "-X github.com/andronaft/kube-belay/internal/cli.Version=…".
var Version = "0.1.0-dev"

const usage = `kube-belay: a local proxy between an AI agent and Kubernetes. Reads pass;
every write is dry-run on the API server, explained, and waits for your yes.

Usage:
  kube-belay serve [flags]          start the proxy; approve requests in this terminal
  kube-belay preview -- <kubectl or helm command>
                                    show what the command would do to your cluster; changes nothing
  kube-belay hook claude-code       a Claude Code PreToolUse hook: the preview inside its permission prompt
  kube-belay log [flags]            show the log of requests and decisions
  kube-belay log verify [files]     check the log's hash chain
  kube-belay policy check [file]    validate belay.yaml (--print-default shows the built-in rules)
  kube-belay doctor                 list easy ways around kube-belay on this machine
  kube-belay agent-rules            print instructions for your agent (>> CLAUDE.md, AGENTS.md)
  kube-belay --version

Run "kube-belay <command> --help" for the flags of a command.
The same binary works as a kubectl plugin when named kubectl-belay.

kube-belay is a seat belt, not a security boundary: an agent that uses
another credential is not seen by it. See "kube-belay doctor".
`

// Main runs the command line and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	// Every command prints text from the log, the policy file or the
	// environment; it goes through a sanitising writer so control
	// characters in it cannot drive the terminal (M3 of the round-1
	// review). serve's stdout is its console, which sanitises everything
	// and also draws the prompt; its stderr (YAML errors quote the policy
	// file) is wrapped like the others (R2-L1 of the round-2 review).
	se := textsafe.NewWriter(stderr)
	defer se.Flush()
	stderr = se
	if args[0] != "serve" {
		so := textsafe.NewWriter(stdout)
		defer so.Flush()
		stdout = so
	}
	switch args[0] {
	case "--version", "-v", "version":
		fmt.Fprintf(stdout, "kube-belay %s\n", Version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "serve":
		return Serve(args[1:], stdout, stderr)
	case "preview":
		return Preview(args[1:], stdout, stderr)
	case "hook":
		return Hook(args[1:], stdout, stderr)
	case "log":
		return Log(args[1:], stdout, stderr)
	case "policy":
		return Policy(args[1:], stdout, stderr)
	case "doctor":
		return Doctor(args[1:], stdout, stderr)
	case "agent-rules":
		return AgentRulesCmd(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "kube-belay: unknown command %q\n\n%s", args[0], usage)
	return 2
}

func home(p string) string {
	h, err := os.UserHomeDir()
	if err == nil && h != "" && strings.HasPrefix(p, h+string(filepath.Separator)) {
		return "~" + p[len(h):]
	}
	return p
}
