package cfgparse

import (
	"regexp"
	"strings"
)

// Instr is one Dockerfile instruction with continuations joined.
type Instr struct {
	Cmd  string
	Args string
	Line int
}

// Stage is one build stage.
type Stage struct {
	Image string
	Alias string
	Line  int
	Instr []Instr
}

var reHeredoc = regexp.MustCompile(`<<-?["']?([A-Za-z_]\w*)["']?`)

// Dockerfile parses instructions into stages.
func Dockerfile(lines []string) []Stage {
	var stages []Stage
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		start := i
		var parts []string
		for {
			cont := strings.HasSuffix(t, "\\")
			parts = append(parts, strings.TrimSpace(strings.TrimSuffix(t, "\\")))
			if !cont {
				break
			}
			// Skip blank and comment lines inside a continuation.
			for i++; i < len(lines); i++ {
				t = strings.TrimSpace(lines[i])
				if t != "" && !strings.HasPrefix(t, "#") {
					break
				}
			}
			if i >= len(lines) {
				break
			}
		}
		full := strings.TrimSpace(strings.Join(parts, " "))
		if m := reHeredoc.FindStringSubmatch(full); m != nil {
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != m[1]; i++ {
				full += "\n" + lines[i]
			}
		}
		cmd, args, _ := strings.Cut(full, " ")
		in := Instr{Cmd: strings.ToUpper(cmd), Args: strings.TrimSpace(args), Line: start + 1}
		if in.Cmd == "FROM" {
			f := strings.Fields(in.Args)
			for len(f) > 0 && strings.HasPrefix(f[0], "--") {
				f = f[1:]
			}
			s := Stage{Line: in.Line}
			if len(f) > 0 {
				s.Image = f[0]
			}
			if len(f) > 2 && strings.EqualFold(f[1], "as") {
				s.Alias = f[2]
			}
			stages = append(stages, s)
		}
		if len(stages) > 0 {
			s := &stages[len(stages)-1]
			s.Instr = append(s.Instr, in)
		}
	}
	return stages
}
