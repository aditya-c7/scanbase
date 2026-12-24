package shell

import (
	"strings"
)

// Command is a parsed slash command.
type Command struct {
	Name string
	Args []string
	Raw  string
}

// Commands is the slash-command catalog used by autocomplete.
var Commands = []string{
	"/scan", "/rescan", "/diff", "/baseline",
	"/filter", "/explain", "/fix", "/suppress",
	"/show", "/surface", "/supply", "/deps", "/combos", "/secrets",
	"/report", "/help", "/quit",
}

// Parse parses a slash command line.
func Parse(line string) (Command, bool) {
	line = strings.TrimSpace(line)
	if line == "" || !strings.HasPrefix(line, "/") {
		return Command{}, false
	}
	fields := strings.Fields(line)
	name := strings.ToLower(fields[0])
	return Command{Name: name, Args: fields[1:], Raw: line}, true
}

// Complete returns catalog entries matching the current prefix.
func Complete(prefix string) []string {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if prefix == "" || prefix == "/" {
		return append([]string{}, Commands...)
	}
	var out []string
	for _, c := range Commands {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}
