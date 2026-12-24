package iac

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

var (
	rePipeShell  = regexp.MustCompile(`\b(curl|wget|fetch)\b[^|;&\n]*\|\s*(sudo\s+)?((ba|z|a|da)?sh|python3?)\b`)
	reChecksum   = regexp.MustCompile(`\b(sha256sum|sha512sum|gpg\s+--verify|cosign\s+verify)\b`)
	reSecretName = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|private_?key|credential)`)
	reNotSecret  = regexp.MustCompile(`(?i)(_file|_path|_url|_uri|_dir|_name|_expir\w*|_ttl|_length|public)\b`)
	reRCSecret   = regexp.MustCompile(`(?i)(_authtoken|_auth|_password|password|token)\s*[=:]\s*[^\s$]`)
	reChmod      = regexp.MustCompile(`\bchmod\s+(-\w+\s+)*(0?777|a\+rwx)\b`)
	reSecretFile = regexp.MustCompile(`^(\.env(\..+)?|\.npmrc|\.pypirc|\.netrc|id_(rsa|ed25519|ecdsa)|.+\.(pem|key|p12|pfx)|credentials(\.json)?|service[-_]account.*\.json)$`)
)

func placeholder(v string) bool {
	l := strings.ToLower(strings.Trim(v, `"' `))
	return l == "" || strings.Contains(l, "$") || strings.Contains(l, "<") || strings.Contains(l, "example") || strings.Contains(l, "placeholder") || strings.Contains(l, "xxxx") || l == "true" || l == "false" || l == "null"
}

func secretFile(name string) bool {
	l := strings.ToLower(name)
	for _, s := range []string{".example", ".sample", ".template", ".dist", ".pub"} {
		if strings.HasSuffix(l, s) {
			return false
		}
	}
	return reSecretFile.MatchString(l)
}

// carriesSecret reports whether a secret-named file really holds a credential.
// Package manager rc files are often plain settings.
func carriesSecret(dir, name string) bool {
	switch strings.ToLower(name) {
	case ".npmrc", ".pypirc":
		b, err := os.ReadFile(filepath.Join(dir, name))
		return err == nil && reRCSecret.Match(b)
	}
	return true
}

// ignored applies .dockerignore patterns to a top-level name.
func ignored(patterns []string, name string) bool {
	out := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(p, "!"), "/"), "**/"), "/")
		if ok, _ := filepath.Match(p, name); ok {
			out = !neg
		}
	}
	return out
}

// context inspects the Dockerfile's directory: whether a .dockerignore exists and which secret files it lets through.
func buildContext(f cfgparse.File) (hasIgnore bool, leaks []string) {
	dir := onDisk(f)
	if dir == "" {
		return false, nil
	}
	var patterns []string
	for _, name := range []string{path.Base(f.Rel) + ".dockerignore", ".dockerignore"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			hasIgnore = true
			for _, l := range strings.Split(string(b), "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
					patterns = append(patterns, l)
				}
			}
			break
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() && secretFile(e.Name()) && !ignored(patterns, e.Name()) && carriesSecret(dir, e.Name()) {
			leaks = append(leaks, e.Name())
		}
	}
	sort.Strings(leaks)
	return hasIgnore, leaks
}

func dockerfile(f cfgparse.File) []finding.Finding {
	stages := cfgparse.Dockerfile(f.Lines)
	if len(stages) == 0 {
		return nil
	}
	var out []finding.Finding
	add := func(line int, rule string, sev finding.Severity, conf finding.Confidence, cat finding.Category, cwe, title, desc, fix string) {
		out = append(out, f.Issue(line, rule, sev, conf, cat, cwe, title, desc, fix))
	}
	const high, med = finding.ConfidenceHigh, finding.ConfidenceMedium
	docker := finding.CatDocker
	aliases := map[string]bool{}
	var unpinned []string
	unpinnedLine := 0
	final := stages[len(stages)-1]
	for _, s := range stages {
		img := s.Image
		if img != "scratch" && !aliases[img] && !strings.Contains(img, "@sha256:") && !strings.Contains(img, "$") {
			last := img[strings.LastIndex(img, "/")+1:]
			if !strings.Contains(last, ":") || strings.HasSuffix(last, ":latest") {
				unpinned = append(unpinned, img)
				if unpinnedLine == 0 {
					unpinnedLine = s.Line
				}
			}
		}
		aliases[s.Alias] = true
		for _, in := range s.Instr {
			switch in.Cmd {
			case "ADD", "COPY":
				var srcs []string
				from := false
				for _, a := range strings.Fields(strings.NewReplacer("[", " ", "]", " ", ",", " ", `"`, "").Replace(in.Args)) {
					if strings.HasPrefix(a, "--") {
						from = from || strings.HasPrefix(a, "--from=")
						continue
					}
					srcs = append(srcs, a)
				}
				if len(srcs) < 2 {
					continue
				}
				for _, src := range srcs[:len(srcs)-1] {
					low := strings.ToLower(src)
					switch {
					case in.Cmd == "ADD" && (strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")):
						add(in.Line, "docker.add-remote", finding.SeverityMedium, high, docker, "CWE-494", "ADD downloads a remote file", "The content is not verified against a checksum.", "Download in RUN, verify a checksum, or COPY a vendored file.")
					case !from && (src == "." || src == "./"):
						hasIgnore, leaks := buildContext(f)
						if len(leaks) > 0 {
							add(in.Line, "docker.copy-all-leaks-env", finding.SeverityHigh, high, docker, "CWE-538", "Build context copies secret files into the image", "Not excluded by .dockerignore: "+strings.Join(leaks, ", "), "Add these files to .dockerignore.")
						} else if !hasIgnore {
							add(in.Line, "docker.copy-all-no-ignore", finding.SeverityMedium, med, docker, "CWE-538", "COPY of the whole context without .dockerignore", "Local .env files, keys and .git can end up in the image.", "Add a .dockerignore.")
						}
					case !from && secretFile(path.Base(src)) && carriesSecret(filepath.Join(onDisk(f), filepath.FromSlash(path.Dir(src))), path.Base(src)):
						add(in.Line, "docker.secret-copy", finding.SeverityHigh, high, finding.CatSecret, "CWE-798", "Secret file copied into the image", "The file stays readable in the image layers.", "Use BuildKit secret mounts.")
					}
				}
			case "RUN":
				if rePipeShell.MatchString(in.Args) && !reChecksum.MatchString(in.Args) {
					add(in.Line, "docker.remote-pipe-shell", finding.SeverityHigh, high, docker, "CWE-494", "Remote script piped into an interpreter", "Downloading and executing remote code skips integrity checks.", "Pin the version, verify sha256 or a signature, then run.")
				}
				if reChmod.MatchString(in.Args) {
					add(in.Line, "docker.chmod-777", finding.SeverityMedium, high, docker, "CWE-732", "World-writable permissions in image", "chmod 777 lets any process tamper with the files.", "Use 755 or 644.")
				}
			case "ENV", "ARG":
				var pairs [][2]string
				fields := strings.Fields(in.Args)
				if len(fields) > 1 && !strings.Contains(fields[0], "=") && in.Cmd == "ENV" {
					pairs = append(pairs, [2]string{fields[0], strings.Join(fields[1:], " ")})
				} else {
					for _, kv := range fields {
						if k, v, ok := strings.Cut(kv, "="); ok {
							pairs = append(pairs, [2]string{k, v})
						}
					}
				}
				for _, kv := range pairs {
					if reSecretName.MatchString(kv[0]) && !reNotSecret.MatchString(kv[0]) && !placeholder(kv[1]) && !strings.HasPrefix(kv[1], "/") {
						add(in.Line, "docker.secret-env", finding.SeverityHigh, high, finding.CatSecret, "CWE-798", "Secret value in "+in.Cmd+" "+kv[0], "ENV and ARG values persist in image history.", "Inject at runtime or use BuildKit secret mounts.")
					}
				}
			case "EXPOSE":
				for _, p := range strings.Fields(in.Args) {
					if p == "22" || p == "22/tcp" {
						add(in.Line, "docker.ssh-port", finding.SeverityLow, med, docker, "CWE-284", "Container exposes SSH", "Running SSH in a container widens the attack surface.", "Remove SSH from the image.")
					}
				}
			}
		}
	}
	// The effective user is the last USER in the final stage, inherited from earlier stages it builds on.
	user, userLine := "", 0
	chain := []cfgparse.Stage{final}
	for i := len(stages) - 2; i >= 0; i-- {
		if stages[i].Alias != "" && stages[i].Alias == chain[0].Image {
			chain = append([]cfgparse.Stage{stages[i]}, chain...)
		}
	}
	for _, s := range chain {
		for _, in := range s.Instr {
			if in.Cmd == "USER" {
				user, userLine = in.Args, in.Line
			}
		}
	}
	name, _, _ := strings.Cut(user, ":")
	switch {
	case user == "" && !strings.Contains(chain[0].Image, "nonroot"):
		add(final.Line, "docker.missing-user", finding.SeverityMedium, high, docker, "CWE-250", "Dockerfile has no USER instruction", "The container runs as root unless the base image sets a user.", "Create a non-root user and add USER before CMD.")
	case name == "root" || name == "0":
		add(userLine, "docker.user-root", finding.SeverityMedium, high, docker, "CWE-250", "Dockerfile runs as root", "The final stage ends with USER root.", "Switch to a non-root user.")
	}
	if len(unpinned) > 0 {
		add(unpinnedLine, "docker.latest-tag", finding.SeverityLow, high, docker, "CWE-1104", "Base image not pinned", "Untagged or :latest: "+strings.Join(unpinned, ", "), "Pin a version or digest.")
	}
	return out
}
