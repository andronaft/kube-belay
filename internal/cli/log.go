package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Log runs `kube-belay log` and `kube-belay log verify`.
func Log(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		return logVerify(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("log-dir", "", "log directory, as serve --log-dir (default: ~/.local/state/kube-belay/audit)")
	fs.StringVar(dir, "dir", "", "the same as --log-dir")
	since := fs.Duration("since", 0, "only requests newer than this (e.g. 1h)")
	summary := fs.Bool("summary", false, "one summary per session: passed, asked, approved, rejected, timed out, changes not through kube-belay")
	writes := fs.Bool("writes", false, "only writes, connects and refused requests")
	all := fs.Bool("all", false, "also discovery requests (hidden by default)")
	asJSON := fs.Bool("json", false, "print the raw JSON lines")
	sess := fs.String("session", "", "only this session")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	d := logDir(*dir)
	files, err := audit.Files(d)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	events, err := audit.Read(files)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	cutoff := time.Time{}
	if *since > 0 {
		cutoff = time.Now().Add(-*since)
	}
	if *summary {
		var keep []audit.Event
		for _, e := range events {
			ts, _ := time.Parse("2006-01-02T15:04:05.000Z", e.TS)
			if (*sess == "" || e.Session == *sess) && (cutoff.IsZero() || !ts.Before(cutoff)) {
				keep = append(keep, e)
			}
		}
		sums := Summarize(keep)
		if len(sums) == 0 {
			fmt.Fprintf(stdout, "no sessions in %s\n", home(d))
		}
		for _, s := range sums {
			s.Print(stdout)
		}
		return 0
	}
	// One row per request: its last request/decision line wins.
	type row struct {
		first audit.Event
		last  audit.Event
	}
	rows := map[string]*row{}
	var order []string
	for _, e := range events {
		if *sess != "" && e.Session != *sess {
			continue
		}
		ts, _ := time.Parse("2006-01-02T15:04:05.000Z", e.TS)
		if !cutoff.IsZero() && ts.Before(cutoff) {
			continue
		}
		if *asJSON {
			b, _ := json.Marshal(e)
			fmt.Fprintln(stdout, string(b))
			continue
		}
		if e.Event != "request" && e.Event != "decision" {
			continue
		}
		if e.Req == "" {
			continue
		}
		k := e.Session + e.Req
		r, ok := rows[k]
		if !ok {
			r = &row{first: e}
			rows[k] = r
			order = append(order, k)
		}
		r.last = e
	}
	if *asJSON {
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tSESSION\tREQ\tCLASS\tVERDICT\tREQUEST\tDECIDED BY")
	counts := map[string]int{}
	n := 0
	for _, k := range order {
		r := rows[k]
		f, l := r.first, r.last
		v := verdictWord(l)
		if *writes && f.Class == "read" || *writes && f.Class == "discovery" {
			if v == "pass" {
				continue
			}
		}
		if f.Class == "discovery" && !*all && v == "pass" {
			continue
		}
		n++
		counts[f.Class+" "+v]++
		ts, _ := time.Parse("2006-01-02T15:04:05.000Z", f.TS)
		req := strings.TrimSpace(f.Verb + " " + f.Target)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", ts.Local().Format("15:04:05"), textsafe.Cut(f.Session, 40), textsafe.Cut(f.Req, 12), textsafe.Cut(f.Class, 16), v, textsafe.Cut(req, 60), textsafe.Cut(decidedBy(l, f), 60))
	}
	tw.Flush()
	var parts []string
	for k, c := range counts {
		parts = append(parts, fmt.Sprintf("%d %s", c, k))
	}
	sort.Strings(parts)
	fmt.Fprintf(stdout, "%d requests: %s.\nfull records: %s\n", n, strings.Join(parts, ", "), home(d))
	return 0
}

func verdictWord(e audit.Event) string {
	if e.Verdict == nil {
		return "?"
	}
	switch e.Verdict.Action {
	case "allow":
		switch e.Verdict.By {
		case "person":
			return "approved"
		case "grant":
			return "approved"
		}
		return "pass"
	case "deny":
		if e.Verdict.By == "person" {
			return "rejected"
		}
		return "denied"
	case "rejected-by-server":
		return "refused"
	case "abandoned":
		return "abandoned"
	}
	return e.Verdict.Action
}

func decidedBy(l, f audit.Event) string {
	v := l.Verdict
	if v == nil {
		return ""
	}
	switch v.By {
	case "kube-belay":
		switch {
		case v.Action == "allow" && v.Reason != "":
			return "kube-belay: " + v.Reason
		case v.Reason != "" && strings.Contains(v.Reason, "stopped"):
			return "kube-belay was stopped"
		}
	case "agent":
		return "the agent stopped waiting"
	case "observe":
		return "observe mode: " + v.Reason
	case "person":
		s := "you"
		if v.WaitMs > 0 {
			s += fmt.Sprintf(" (%ds)", (v.WaitMs+500)/1000)
		}
		if v.Reason != "" {
			s += ", note"
		}
		if l.Note != "" {
			s += ", late"
		}
		return s
	case "grant":
		return "your earlier answer (" + v.Grant + ")"
	case "api-server":
		return "API server dry run"
	}
	if f.Policy != nil {
		return "rule " + f.Policy.Rule
	}
	return v.By
}

func logDir(d string) string {
	if d != "" {
		return d
	}
	return filepath.Join(session.StateDir(), "audit")
}

func logVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("log verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("log-dir", "", "log directory, as serve --log-dir (default: ~/.local/state/kube-belay/audit)")
	fs.StringVar(dir, "dir", "", "the same as --log-dir")
	expect := fs.String("expect", "", "the \"Last log hash\" serve printed when it stopped: proves nothing was cut after it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		var err error
		files, err = audit.Files(logDir(*dir))
		if err != nil {
			fmt.Fprintln(stderr, "kube-belay:", err)
			return 1
		}
	}
	if len(files) == 0 {
		fmt.Fprintln(stdout, "no log files found")
		return 0
	}
	rep, err := audit.VerifyFiles(files)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	code := 0
	for _, s := range rep.Sessions {
		id := s.ID
		if id == "" {
			id = "(v0.1 shared chain)"
		}
		state := "ended normally"
		switch {
		case s.Problem != nil:
			state = "BROKEN: " + s.Problem.Error()
			code = 1
		case s.Running:
			state = "still running"
		case !s.Ended:
			state = "has no session_end: kube-belay crashed, or its last lines were cut off"
		}
		start := "complete from its first line"
		if !s.FromStart {
			start = "starts mid-chain (its first lines or files are missing)"
		}
		fmt.Fprintf(stdout, "%-28s %4d lines, %s, %s\n", id, s.Lines, start, state)
	}
	if *expect != "" {
		if s, found, last := rep.Find(*expect); found && last {
			fmt.Fprintf(stdout, "OK: %s is the last line of session %s: nothing was cut after it.\n", *expect, s.ID)
		} else {
			fmt.Fprintf(stdout, "BROKEN: no session ends with %s: lines were cut from the end, or the log was rewritten.\n", *expect)
			code = 1
		}
	}
	if code == 0 {
		fmt.Fprintf(stdout, "OK: %d lines in %d file(s), %d session(s), every hash chain intact.\n", rep.Lines, len(files), len(rep.Sessions))
	} else if p := rep.Problem(); p != nil {
		fmt.Fprintf(stdout, "BROKEN: %s (checked %d lines)\n", p, rep.Lines)
	}
	fmt.Fprintln(stdout, "Note: a chain shows edited and removed lines, but not lines cut from its end, unless you pass --expect with the hash serve printed. Someone with write access to the files can still rewrite all of it consistently.")
	return code
}
