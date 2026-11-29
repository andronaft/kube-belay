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
	type source struct{ file, base string }
	sources := []source{{filepath.Join(userDir, "settings.json"), userDir}}
	// The project's files: in CLAUDE_PROJECT_DIR, in the command's folder,
	// and at the git root above either (Claude Code keeps the local file
	// there).
	seen := map[string]bool{}
	for _, d := range []string{os.Getenv("CLAUDE_PROJECT_DIR"), cwd, gitRoot(os.Getenv("CLAUDE_PROJECT_DIR")), gitRoot(cwd)} {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		sources = append(sources, source{filepath.Join(d, ".claude", "settings.json"), d}, source{filepath.Join(d, ".claude", "settings.local.json"), d})
	}
	for _, m := range managedSettingsFiles {
		sources = append(sources, source{m, "/"})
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
			} `json:"permissions"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("Claude Code's settings file %s cannot be parsed (%s), so kube-belay cannot tell which folders the agent can write", quoted(src.file, 120), quoted(err.Error(), 80))
		}
		for _, p := range s.Sandbox.Filesystem.AllowWrite {
			dirs = append(dirs, sandboxPath(p, src.base, home))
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
