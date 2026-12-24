package gitdiff

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Git runs git in dir with every repository-controlled execution path disabled.
// A crafted .git/config, include, filter, hook, pager, or upload-pack must never
// run a command during a scan.
func Git(dir string, args ...string) (string, error) {
	out, err := gitOutput(dir, args...)
	return string(out), err
}

// GitBytes is Git that returns raw stdout.
func GitBytes(dir string, args ...string) ([]byte, error) {
	return gitOutput(dir, args...)
}

func gitOutput(dir string, args ...string) ([]byte, error) {
	cmd, err := GitCmd(dir, args...)
	if err != nil {
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", firstArg(args), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// GitCmd builds a git command that cannot execute repository-controlled helpers.
func GitCmd(dir string, args ...string) (*exec.Cmd, error) {
	env, extra, err := safeGitEnv(dir)
	if err != nil {
		return nil, err
	}
	full := append([]string{"-C", dir}, extra...)
	full = append(full, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = env
	return cmd, nil
}

type cachedSafe struct {
	env   []string
	extra []string
	err   error
}

var safeCache sync.Map // dir -> cachedSafe

func safeGitEnv(dir string) ([]string, []string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	if v, ok := safeCache.Load(abs); ok {
		c := v.(cachedSafe)
		return c.env, c.extra, c.err
	}
	env, extra, err := buildSafeGit(abs)
	safeCache.Store(abs, cachedSafe{env, extra, err})
	return env, extra, err
}

func buildSafeGit(dir string) ([]string, []string, error) {
	pairs := staticOverrides()
	pairs = append(pairs, safeDirectoryPairs()...)

	// Discover driver names with the static overrides already applied so the
	// listing itself cannot execute a filter, hook, or pager.
	names, err := listConfigNames(dir, pairs)
	if err != nil {
		return nil, nil, fmt.Errorf("git config listing failed closed: %w", err)
	}
	pairs = append(pairs, driverOverrides(names)...)

	env := append([]string{}, os.Environ()...)
	env = append(env,
		"GIT_CONFIG_NOSYSTEM=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=none",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_ASKPASS=",
		"SSH_ASKPASS=",
		"GCM_INTERACTIVE=never",
		"GIT_PAGER=cat",
		"PAGER=cat",
	)
	env = append(env, configEnv(pairs)...)
	extra := []string{
		"-c", "core.quotepath=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.pager=cat",
		"-c", "core.editor=true",
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=",
		"-c", "log.showSignature=false",
		"-c", "commit.gpgsign=false",
		"-c", "tag.gpgsign=false",
		"-c", "gpg.program=false",
		"-c", "diff.external=",
		"-c", "interactive.diffFilter=",
		"-c", "diff.ignoreSubmodules=all",
		"-c", "submodule.recurse=false",
		"-c", "fetch.recurseSubmodules=false",
		"-c", "protocol.allow=never",
	}
	return env, extra, nil
}

func staticOverrides() [][2]string {
	return [][2]string{
		{"core.quotepath", "false"},
		{"core.fsmonitor", "false"},
		{"core.hooksPath", os.DevNull},
		{"core.pager", "cat"},
		{"core.editor", "true"},
		{"core.sshCommand", "false"},
		{"core.askPass", ""},
		{"core.gitProxy", ""},
		{"sequence.editor", "true"},
		{"log.showSignature", "false"},
		{"commit.gpgsign", "false"},
		{"tag.gpgsign", "false"},
		{"gpg.program", "false"},
		{"gpg.ssh.program", "false"},
		{"gpg.x509.program", "false"},
		{"diff.external", ""},
		{"interactive.diffFilter", ""},
		{"diff.ignoreSubmodules", "all"},
		{"submodule.recurse", "false"},
		{"fetch.recurseSubmodules", "false"},
		{"protocol.allow", "never"},
		{"uploadpack.packObjectsHook", ""},
		{"credential.helper", ""},
		{"init.templateDir", ""},
		{"alias.scanbase-probe", ""},
	}
}

func safeDirectoryPairs() [][2]string {
	var out [][2]string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, [2]string{"safe.directory", v})
	}
	for _, scope := range []string{"--global", "--system", "--local"} {
		cmd := exec.Command("git", "config", scope, "--get-all", "safe.directory")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
		b, err := cmd.Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			add(line)
		}
	}
	return out
}

func listConfigNames(dir string, pairs [][2]string) ([]string, error) {
	env := append([]string{}, os.Environ()...)
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=none",
		"GIT_PAGER=cat",
	)
	env = append(env, configEnv(pairs)...)
	cmd := exec.Command("git", "-C", dir, "config", "--list", "--name-only", "-z")
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Not a repository: callers that only need rev-parse still work.
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "not a git repository") || strings.Contains(msg, "not a git repo") {
			return nil, nil
		}
		return nil, fmt.Errorf("%v: %s", err, msg)
	}
	var names []string
	for _, n := range strings.Split(stdout.String(), "\x00") {
		if n != "" {
			names = append(names, n)
		}
	}
	return names, nil
}

func driverOverrides(names []string) [][2]string {
	var out [][2]string
	seen := map[string]bool{}
	add := func(k, v string) {
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, [2]string{k, v})
	}
	for _, name := range names {
		lower := strings.ToLower(name)
		switch {
		case strings.HasPrefix(lower, "filter."):
			base := filterBase(name)
			if base == "" {
				continue
			}
			add(base+".clean", "")
			add(base+".smudge", "")
			add(base+".process", "")
			add(base+".required", "false")
		case strings.HasPrefix(lower, "diff."):
			base := diffBase(name)
			if base == "" {
				continue
			}
			add(base+".command", "")
			add(base+".textconv", "")
			add(base+".cachetextconv", "false")
		case strings.HasPrefix(lower, "merge."):
			base := mergeBase(name)
			if base == "" {
				continue
			}
			add(base+".driver", "")
		case strings.HasSuffix(lower, ".uploadpack") || strings.HasSuffix(lower, ".receivepack"):
			add(name, "false")
		case strings.HasPrefix(lower, "gpg.") && strings.HasSuffix(lower, ".program"):
			add(name, "false")
		case lower == "include.path" || strings.HasPrefix(lower, "includeif."):
			// includes are followed by git; drivers inside them appear in --list
		}
	}
	return out
}

func filterBase(name string) string {
	// filter.<name>.clean — name may contain '=' or dots.
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, "filter.") {
		return ""
	}
	for _, suf := range []string{".clean", ".smudge", ".process", ".required"} {
		if strings.HasSuffix(lower, suf) {
			return name[:len(name)-len(suf)]
		}
	}
	return ""
}

func diffBase(name string) string {
	for _, suf := range []string{".command", ".textconv", ".cachetextconv", ".binary", ".xfuncname", ".wordregex"} {
		if strings.HasSuffix(strings.ToLower(name), suf) {
			return name[:len(name)-len(suf)]
		}
	}
	return ""
}

func mergeBase(name string) string {
	for _, suf := range []string{".driver", ".name", ".recursive"} {
		if strings.HasSuffix(strings.ToLower(name), suf) {
			return name[:len(name)-len(suf)]
		}
	}
	return ""
}

func configEnv(pairs [][2]string) []string {
	env := []string{"GIT_CONFIG_COUNT=" + strconv.Itoa(len(pairs))}
	for i, p := range pairs {
		env = append(env,
			"GIT_CONFIG_KEY_"+strconv.Itoa(i)+"="+p[0],
			"GIT_CONFIG_VALUE_"+strconv.Itoa(i)+"="+p[1],
		)
	}
	return env
}

// InvalidateSafeCache drops cached git hardening for dir (tests).
func InvalidateSafeCache(dir string) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	safeCache.Delete(abs)
}
