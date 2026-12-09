package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
)

// Policy runs `kube-belay policy check`.
func Policy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "usage: kube-belay policy check [file] [--print-default] [--rules]")
		return 2
	}
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	printDefault := fs.Bool("print-default", false, "print the built-in policy and exit")
	listRules := fs.Bool("rules", false, "list the consequence rules (KB…) and exit")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *printDefault {
		fmt.Fprint(stdout, policy.BuiltIn)
		return 0
	}
	if *listRules {
		for _, r := range consequence.Rules {
			fmt.Fprintf(stdout, "%s  %-20s %-8s %s\n", r.ID, r.Name, r.Severity, r.Description)
		}
		if len(consequence.Planned) > 0 {
			fmt.Fprintln(stdout, "\nPlanned, not in this version:")
			for _, r := range consequence.Planned {
				fmt.Fprintf(stdout, "%s  %-20s %-8s %s\n", r.ID, r.Name, r.Severity, r.Description)
			}
		}
		return 0
	}
	path := fs.Arg(0)
	if path == "" && policy.LocalIgnored("") {
		path = "belay.yaml" // checking a file is safe; serve needs --policy to use it
	}
	if path == "" {
		var err error
		if path, err = policy.Find(""); err != nil {
			fmt.Fprintln(stderr, "kube-belay:", err)
			return 1
		}
	}
	p, err := policy.Load(path)
	if err != nil {
		fmt.Fprintln(stdout, "INVALID:", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: %s, %d rule(s), hold %s, blast budget %s\n", p.Source, len(p.Rules), p.HoldTimeout.Duration, p.BlastBudget.Duration)
	d := p.Defaults
	fmt.Fprintf(stdout, "defaults: read %s, sensitiveRead %s, write %s, connect %s, credential %s, impersonation %s, unknown %s\n",
		d.Read, d.SensitiveRead, d.Write, d.Connect, d.Credential, d.Impersonation, d.Unknown)
	fmt.Fprintf(stdout, "sha256: %s\n", p.SHA256)
	for _, w := range p.Warnings() {
		fmt.Fprintln(stdout, "warning:", w)
	}
	weaker := p.LetsThrough(policy.Target{})
	if len(weaker) == 0 {
		fmt.Fprintln(stdout, "nothing in it is weaker than the built-in defaults")
	}
	for _, w := range weaker {
		fmt.Fprintln(stdout, "WEAKER THAN THE BUILT-IN DEFAULTS:", w)
	}
	return 0
}
