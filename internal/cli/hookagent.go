package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The folders the agent can write (review round 6, R6-2). Claude Code
// lets sandboxed commands write "the working directory, a per-user temp
// directory, and directories you've added" (code.claude.com/docs/en/
// sandboxing, checked 2026-11-29): sandbox.filesystem.allowWrite and
// permissions.additionalDirectories in the user, project, local and
// managed settings files, merged across them. The hook treats each of them
// as the agent's, together with the command's folder and
// CLAUDE_PROJECT_DIR. Its own guess at what the agent can write is only
// as good as these files: a folder the agent can write by another way (a
// --add-dir for one session, which the hook cannot see) is not known.

// managedSettingsFiles are where Claude Code's managed settings file lives
// on macOS and Linux.
var managedSettingsFiles = []string{"/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json"}

// settingsDirs reads the settings files that apply to a session in cwd.
func settingsDirs(cwd string) ([]string, error) { return readSettingsDirs(cwd) }

func readSettingsDirs(cwd string) ([]string, error) {
	home, _ := os.UserHomeDir()
	userDir := filepath.Join(home, ".claude")
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		userDir = d
	}
	// base is where a relative sandbox path and a "/path" permission rule
	// anchor for this file.
	type source struct{ file, base, ruleRoot string }
	primary := os.Getenv("CLAUDE_PROJECT_DIR")
	if primary == "" {
		primary = cwd
	}
	sources := []source{{filepath.Join(userDir, "settings.json"), userDir, userDir}}
	// The project's files: in CLAUDE_PROJECT_DIR, in the command's folder,
	// and at the git root above either (Claude Code keeps the local file
	// there).
	seen := map[string]bool{}
	for _, d := range []string{os.Getenv("CLAUDE_PROJECT_DIR"), cwd, gitRoot(os.Getenv("CLAUDE_PROJECT_DIR")), gitRoot(cwd)} {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		sources = append(sources, source{filepath.Join(d, ".claude", "settings.json"), d, primary}, source{filepath.Join(d, ".claude", "settings.local.json"), d, primary})
	}
	for _, m := range managedSettingsFiles {
		sources = append(sources, source{m, "/", ""})
	}
	var dirs []string
	for _, src := range sources {
		b, err := os.ReadFile(src.file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("Claude Code's settings file %s cannot be read (%s), so kube-belay cannot tell which folders the agent can write", quoted(src.file, 120), quoted(err.Error(), 80))
		}
		var s struct {
			Sandbox struct {
				Filesystem struct {
					AllowWrite []string `json:"allowWrite"`
				} `json:"filesystem"`
			} `json:"sandbox"`
			Permissions struct {
				AdditionalDirectories []string `json:"additionalDirectories"`
				Allow                 []string `json:"allow"`
			} `json:"permissions"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("Claude Code's settings file %s cannot be parsed (%s), so kube-belay cannot tell which folders the agent can write", quoted(src.file, 120), quoted(err.Error(), 80))
		}
		for _, p := range s.Sandbox.Filesystem.AllowWrite {
			dirs = append(dirs, sandboxPath(p, src.base, home))
		}
		// Edit allow rules "Grant write access to specific paths, the same
		// way sandbox.filesystem.allowWrite does" (sandboxing page, review
		// round 7, A1).
		for _, r := range s.Permissions.Allow {
			roots := []string{src.ruleRoot}
			if src.ruleRoot == "" { // managed: the docs do not say; both
				roots = []string{primary, "/"}
			}
			for _, root := range roots {
				if d, ok := editRuleDir(r, root, cwd, home); ok {
					dirs = append(dirs, d)
				}
			}
		}
		for _, p := range s.Permissions.AdditionalDirectories {
			// Relative entries: against the settings file's base and the
			// command's folder, both (the docs do not say which).
			dirs = append(dirs, sandboxPath(p, src.base, home))
			if !filepath.IsAbs(p) && !strings.HasPrefix(p, "~") {
				dirs = append(dirs, sandboxPath(p, cwd, home))
			}
		}
	}
	// The sandbox's per-user temporary folder.
	uid := fmt.Sprint(os.Getuid())
	dirs = append(dirs, filepath.Join("/tmp", "claude-"+uid), filepath.Join("/private/tmp", "claude-"+uid))
	if d := os.Getenv("CLAUDE_CODE_TMPDIR"); d != "" {
		dirs = append(dirs, filepath.Join(d, "claude-"+uid))
	}
	return dirs, nil
}

// sandboxPath resolves a sandbox filesystem path as the settings
// reference says: "/" (or "//") is absolute, "~/" is the home folder, "./"
// or no prefix is relative to the project root for project settings and
// to ~/.claude for user settings (base). A trailing slash and a trailing
// "/**" mean the folder; any other wildcard makes the path the folder
// before it, which covers at least as much.
func sandboxPath(p, base, home string) string {
	switch {
	case strings.HasPrefix(p, "//"):
		p = p[1:]
	case p == "~":
		p = home
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(home, p[2:])
	case filepath.IsAbs(p):
	default:
		p = filepath.Join(base, p)
	}
	p = strings.TrimSuffix(strings.TrimSuffix(p, "/**"), "/")
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		p = filepath.Dir(p[:i] + "x")
	}
	return filepath.Clean(p)
}

func gitRoot(d string) string {
	for d != "" {
		if st, err := os.Stat(filepath.Join(d, ".git")); err == nil && st != nil {
			return d
		}
		parent := filepath.Dir(d)
		if parent == d {
			return ""
		}
		d = parent
	}
	return ""
}

// editRuleDir is the folder an Edit allow rule lets the agent write, by the
// permissions page's pattern table (checked 2026-11-29): "//path" absolute,
// "~/path" from the home folder, "/path" relative to the settings source
// (root: the primary working folder for project and local settings,
// ~/.claude for user settings), "path" or "./path" relative to the current
// folder; a wildcard makes it the folder before it. A bare "Edit",
// "Edit(*)" and "Edit(**)" are taken as everything. Write, MultiEdit and
// NotebookEdit rules with a path "don't match" anything by that page, but
// are read the same way, to be safe.
func editRuleDir(rule, root, cwd, home string) (string, bool) {
	name, arg, hasArg := strings.Cut(strings.TrimSpace(rule), "(")
	switch name {
	case "Edit", "Write", "MultiEdit", "NotebookEdit":
	default:
		return "", false
	}
	if !hasArg {
		return "/", true
	}
	arg = strings.TrimSpace(strings.TrimSuffix(arg, ")"))
	switch {
	case arg == "" || arg == "*" || arg == "**" || arg == "/**" || arg == "//**":
		return "/", true
	case strings.HasPrefix(arg, "//"):
		arg = arg[1:]
	case arg == "~" || strings.HasPrefix(arg, "~/"):
		arg = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(arg, "~"), "/"))
	case strings.HasPrefix(arg, "/"):
		arg = filepath.Join(root, arg)
	default:
		arg = filepath.Join(cwd, arg)
	}
	arg = strings.TrimSuffix(strings.TrimSuffix(arg, "/**"), "/")
	if i := strings.IndexAny(arg, "*?["); i >= 0 {
		arg = filepath.Dir(arg[:i] + "x")
	}
	if arg == "" {
		arg = "/"
	}
	return filepath.Clean(arg), true
}
