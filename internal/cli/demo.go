//go:build belaydemo

// This file exists only in builds with -tags belaydemo (the demo and the
// kind end-to-end test). It lets `serve --answers <file>` take answers from
// a script instead of a person. Release builds and `go install` do not
// include it, so a normal kube-belay binary has no file-based approval.

package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

func init() {
	demoFrontend = func(path string, c *approve.Console) (approve.Frontend, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var lines []string
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
		return &scripted{lines: lines, c: c}, nil
	}
}

type scripted struct {
	lines []string
	c     *approve.Console
}

func (s *scripted) Run(ctx context.Context, q *approve.Queue) error {
	for {
		a, err := q.Next(ctx)
		if err != nil {
			return err
		}
		s.c.Block(approve.Render(a, false))
		v := approve.Verdict{Action: policy.Deny, Note: "no scripted answer left"}
	lines:
		for len(s.lines) > 0 {
			l := s.lines[0]
			s.lines = s.lines[1:]
			if d, ok := strings.CutPrefix(l, "sleep "); ok {
				dur, err := time.ParseDuration(d)
				if err == nil {
					time.Sleep(dur)
				}
				continue
			}
			switch {
			case l == "y":
				v = approve.Verdict{Action: policy.Allow}
			case l == "n":
				v = approve.Verdict{Action: policy.Deny}
			case strings.HasPrefix(l, "m "):
				v = approve.Verdict{Action: policy.Deny, Note: strings.TrimPrefix(l, "m ")}
			default:
				return fmt.Errorf("answers file: unknown line %q", l)
			}
			break lines
		}
		s.c.Block(fmt.Sprintf("%s  [scripted answer: %s %s]", approve.Keys(a), v.Action, v.Note))
		q.Answer(a, v)
	}
}
