package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// insideDir reports whether p is dir or inside it. It does not compare
// text (review round 4, N3: /tmp/proj and /private/tmp/proj, a path in
// another letter case, /System/Volumes/Data/Users/… and /Users/… are the
// same folders): p's symlinks are resolved, and p and each of its
// ancestors are compared with dir by device and inode (os.SameFile). The
// text comparison is kept as well, for paths that do not exist.
func insideDir(p, dir string) bool {
	if dir == "" || p == "" {
		return false
	}
	if within(filepath.Clean(p), filepath.Clean(dir)) {
		return true
	}
	ds, err := os.Stat(dir)
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	for {
		if st, err := os.Stat(p); err == nil && os.SameFile(st, ds) {
			return true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		p = parent
	}
}

// sameDir reports whether a and b are the same folder.
func sameDir(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// agentFolders are the folders the agent can write, as far as the hook can
// tell: the folder the command runs in and the project.
//
// The command's folder is always one of them, whatever CLAUDE_PROJECT_DIR
// says; when CLAUDE_PROJECT_DIR is set, it is one too, also when it does not
// exist or does not contain the command's folder (review round 5, R5-3).
//
// Since review round 6 they are also every folder Claude Code's settings
// let the agent write (settingsDirs: allowWrite, additionalDirectories,
// the sandbox's temporary folder). When the settings cannot be read the
// hook does not preview (agentFoldersErr).
func agentFolders(cwd string) []string {
	var out []string
	for _, d := range []string{cwd, os.Getenv("CLAUDE_PROJECT_DIR")} {
		if d != "" {
			out = append(out, d)
		}
	}
	if dirs, err := settingsDirs(cwd); err == nil {
		out = append(out, dirs...)
	}
	return out
}

// agentFoldersErr is why the agent's folders cannot be known, or nil.
func agentFoldersErr(cwd string) error {
	_, err := settingsDirs(cwd)
	return err
}

// shimFolders are where version managers put their shims: a shim named
// kubectl picks the real binary by what it finds in the current folder
// (.tool-versions, .prototools, mise.toml). A compiled shim cannot be told
// from the real binary otherwise.
func shimFolders() []string {
	home, _ := os.UserHomeDir()
	var out []string
	for _, d := range []string{".proto/shims", ".asdf/shims", ".local/share/mise/shims", ".mise/shims", ".local/share/aquaproj-aqua/bin"} {
		if home != "" {
			out = append(out, filepath.Join(home, d))
		}
	}
	for _, v := range []string{"ASDF_DATA_DIR", "MISE_DATA_DIR", "PROTO_HOME"} {
		if d := os.Getenv(v); d != "" {
			out = append(out, filepath.Join(d, "shims"))
		}
	}
	return out
}

// checkProgram is the check the hook makes on every program it runs or
// lets run before the person agreed (the client, a credential plugin):
// found is the path PATH gave (or the absolute path named), real its
// resolved file. It says why not, or "".
func checkProgram(what, found, real, cwd string, allowScript bool) string {
	for _, dir := range agentFolders(cwd) {
		for _, p := range []string{found, filepath.Dir(found), real} {
			if insideDir(p, dir) {
				return fmt.Sprintf("%s (%s) is inside a folder the agent can write (the one it works in, the project, or one Claude Code's settings let it write)", what, quoted(p, 120))
			}
		}
	}
	for _, s := range shimFolders() {
		for _, p := range []string{found, real} {
			if insideDir(p, s) {
				return fmt.Sprintf("%s (%s) is a version manager's shim, which picks a program by the folder it runs in; point Claude Code's PATH at the real one", what, quoted(p, 120))
			}
		}
	}
	for _, p := range []string{real, filepath.Dir(real)} {
		st, err := os.Stat(p)
		if err != nil {
			return fmt.Sprintf("%s cannot be checked", quoted(p, 120))
		}
		if st.Mode().Perm()&0o022 != 0 {
			return fmt.Sprintf("%s can be written by group or others", quoted(p, 120))
		}
	}
	if !allowScript {
		f, err := os.Open(real)
		if err != nil {
			return fmt.Sprintf("%s cannot be read", quoted(real, 120))
		}
		head := make([]byte, 2)
		n, _ := io.ReadFull(f, head)
		f.Close()
		if n == 2 && string(head) == "#!" {
			return fmt.Sprintf("%s is a wrapper script (%s); point Claude Code's PATH at the real binary", what, quoted(real, 120))
		}
	}
	return ""
}

// lookProgram finds name as exec would, on path (a PATH value), and
// resolves it. A relative PATH entry is refused.
func lookProgram(name, path string) (found, real string, err error) {
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			return "", "", fmt.Errorf("%s is a relative path", name)
		}
		found = name
	} else {
		for _, dir := range filepath.SplitList(path) {
			if dir == "" || !filepath.IsAbs(dir) {
				continue // a relative entry would resolve in the current folder
			}
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				found = p
				break
			}
		}
		if found == "" {
			return "", "", exec.ErrNotFound
		}
	}
	real, err = filepath.EvalSymlinks(found)
	if err == nil {
		real, err = filepath.Abs(real)
	}
	return found, real, err
}

// pluginPATH is the PATH a credential plugin gets in the hook: the hook's
// own, without relative entries and without the agent's folders.
func pluginPATH(cwd string) string {
	var keep []string
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" || !filepath.IsAbs(d) {
			continue
		}
		bad := false
		for _, a := range agentFolders(cwd) {
			if insideDir(d, a) {
				bad = true
			}
		}
		if !bad {
			keep = append(keep, d)
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}

// credentialEnv are variables that point a credential plugin (or kubectl)
// at its configuration files. In the hook they must not point into the
// agent's folders; pointing elsewhere they are your setup and are kept.
var credentialEnv = []string{"KUBECONFIG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "BOTO_CONFIG",
	"CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CONFIG_DIR", "KUBELOGIN_CACHE_DIR"}

// errCredentials is a refusal of the person's kubeconfig or its plugin.
var errCredentials = errors.New("credentials")

// hookCredentials checks, in the hook, what of the person's kubeconfig
// runs before they agreed (review round 4, N1): the selected context's exec
// credential plugin. client-go would look a bare name such as `aws` up on
// Claude Code's PATH (where `.venv/bin` may come first) and run it with
// the hook's environment and folder. It is found once here, checked like
// the client binary (scripts allowed: aws is one), pinned to that absolute
// path, given a PATH without the agent's folders, refused when it would
// ask for input (interactiveMode: Always); the hook runs in an empty
// folder of its own, so the plugin reads nothing from the agent's
// (.tool-versions, .envrc, .aws/).
func hookCredentials(cwd string) func(cfg *clientcmdapi.Config, name string) error {
	return func(cfg *clientcmdapi.Config, name string) error {
		for _, v := range credentialEnv {
			for _, p := range filepath.SplitList(os.Getenv(v)) {
				for _, a := range agentFolders(cwd) {
					if p != "" && insideDir(p, a) {
						return fmt.Errorf("%w: %s points inside a folder the agent can write (%s)", errCredentials, v, quoted(p, 120))
					}
				}
			}
		}
		ctx := cfg.Contexts[name]
		if ctx == nil {
			return fmt.Errorf("%w: context %s is not in the kubeconfig", errCredentials, quoted(name, 60))
		}
		ai := cfg.AuthInfos[ctx.AuthInfo]
		if ai == nil || ai.Exec == nil {
			return nil
		}
		if ai.Exec.InteractiveMode == clientcmdapi.AlwaysExecInteractiveMode {
			return fmt.Errorf("%w: your kubeconfig's credential plugin %s asks for input (interactiveMode: Always), which a hook cannot give", errCredentials, quoted(ai.Exec.Command, 60))
		}
		found, real, err := lookProgram(ai.Exec.Command, os.Getenv("PATH"))
		if err != nil {
			return fmt.Errorf("%w: your kubeconfig's credential plugin %s cannot be found as an absolute path (%s)", errCredentials, quoted(ai.Exec.Command, 60), quoted(err.Error(), 120))
		}
		if why := checkProgram("your kubeconfig's credential plugin "+quoted(ai.Exec.Command, 60), found, real, cwd, true); why != "" {
			return fmt.Errorf("%w: %s", errCredentials, why)
		}
		// The plugin runs under kube-belay's own small supervisor (review
		// round 5, R5-4, R5-3): a process group of its own, killed when the
		// hook goes away, and an allowlisted environment with the pinned
		// PATH. The kubeconfig's own env entries for the plugin are yours
		// and are passed as they are.
		self, err := selfExecutable()
		if err != nil {
			return fmt.Errorf("%w: kube-belay cannot find its own program to run the credential plugin under", errCredentials)
		}
		args := []string{"hook", "exec-plugin", "--path", pluginPATH(cwd)}
		for _, e := range ai.Exec.Env {
			args = append(args, "--env", e.Name+"="+e.Value)
		}
		args = append(append(args, "--", real), ai.Exec.Args...)
		ai.Exec.Command, ai.Exec.Args, ai.Exec.Env = self, args, nil
		ai.Exec.InteractiveMode = clientcmdapi.NeverExecInteractiveMode
		return nil
	}
}

// hookKubeconfig loads your kubeconfig as kube-belay will (reading files
// only, running nothing), and returns its current context, or why the hook
// does not preview with it: a kubeconfig file the agent can write (inside
// its folders: it could name any plugin), or a current context whose
// credential plugin hookCredentials refuses.
func hookKubeconfig(cwd string) (string, string, string) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	for _, f := range rules.GetLoadingPrecedence() {
		if _, err := os.Stat(f); err != nil {
			continue
		}
		for _, a := range agentFolders(cwd) {
			if insideDir(f, a) {
				return "", "", "your kubeconfig (" + quoted(f, 120) + ") is inside a folder the agent can write (the one it works in, the project, or one Claude Code's settings let it write)"
			}
		}
	}
	cfg, err := rules.Load()
	if err != nil {
		return "", "", "your kubeconfig cannot be read (" + quoted(err.Error(), 120) + ")"
	}
	if cfg.CurrentContext == "" {
		return "", "", "your kubeconfig has no current context"
	}
	if err := hookCredentials(cwd)(cfg, cfg.CurrentContext); err != nil {
		return "", "", strings.TrimPrefix(err.Error(), errCredentials.Error()+": ")
	}
	ns := ""
	if ctx := cfg.Contexts[cfg.CurrentContext]; ctx != nil {
		ns = ctx.Namespace
	}
	return cfg.CurrentContext, ns, ""
}
