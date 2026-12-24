// Package ui holds the terminal palette and the welcome screen.
package ui

import (
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/term"
	"github.com/mattn/go-runewidth"
)

// SGR parameters. 256-color codes so terminals without truecolor match.
const (
	Bold   = "1;38;5;255"
	Muted  = "38;5;245"
	Accent = "38;5;69" // cobalt
	Green  = "38;5;71"
	Red    = "38;5;203"
	Amber  = "38;5;178"
	Hunk   = "2;36" // diff @@ lines
)

// Paint wraps s in an SGR sequence when color is on.
func Paint(color bool, code, s string) string {
	if !color || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Width is the terminal width of f, else $COLUMNS, else 100.
func Width(f *os.File) int {
	if f != nil {
		if w, _, err := term.GetSize(f.Fd()); err == nil && w > 0 {
			return w
		}
	}
	if w, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && w > 0 {
		return w
	}
	return 100
}

// mark is a shield with a scan aperture, one character per square pixel:
// l and d are the lit and shaded faces, w is the lens, '.' is empty.
var mark = []string{
	"lllllllllldddddddddd",
	"lllllllllldddddddddd",
	"lllllllllldddddddddd",
	"lllllllllldddddddddd",
	"lllllll......ddddddd",
	"llllll........dddddd",
	"lllll...lldd...ddddd",
	"lllll..llwwdd..ddddd",
	"lllll..lwwwwd..ddddd",
	"lllll..lwwwwd..ddddd",
	".llll..llwwdd..dddd.",
	".llll...lldd...dddd.",
	"..llll........dddd..",
	"...llll......dddd...",
	"....lllllldddddd....",
	".....lllllddddd.....",
	"......lllldddd......",
	".......lllddd.......",
	"........lldd........",
	".........ld.........",
}

var shades = map[byte]int{'l': 69, 'd': 26, 'w': 153}

var asciiMark = []string{
	"  ______________  ",
	" |              | ",
	" |     .--.     | ",
	" |    / .. \\    | ",
	" |    \\ '' /    | ",
	" |     '--'     | ",
	"  \\            /  ",
	"   \\          /   ",
	"    '.      .'    ",
	"      '.__.'      ",
}

// halfBlocks folds two pixel rows into one terminal row.
func halfBlocks(px []string) []string {
	out := make([]string, 0, len(px)/2)
	for y := 0; y+1 < len(px); y += 2 {
		var b strings.Builder
		for x := 0; x < len(px[y]); x++ {
			top, bot := shades[px[y][x]], shades[px[y+1][x]]
			fg := func(c int, s string) { b.WriteString("\x1b[38;5;" + strconv.Itoa(c) + "m" + s + "\x1b[0m") }
			switch {
			case top == 0 && bot == 0:
				b.WriteByte(' ')
			case top == bot:
				fg(top, "█")
			case bot == 0:
				fg(top, "▀")
			case top == 0:
				fg(bot, "▄")
			default:
				b.WriteString("\x1b[38;5;" + strconv.Itoa(top) + ";48;5;" + strconv.Itoa(bot) + "m▀\x1b[0m")
			}
		}
		out = append(out, b.String())
	}
	return out
}

var engines = [][2]string{
	{"SAST & Taint", "Go, JS/TS, Python AST"},
	{"SCA & Reachability", "12+ lockfiles, EPSS, KEV, SBOM"},
	{"IaC & CI/CD", "Actions, Docker, K8s, Terraform"},
	{"Secrets & History", "CRC32 checksums, git history"},
	{"Autofix & Diff", "safe patches, PR diff mode"},
}

// short descriptions fit terminals under 80 columns.
var short = map[string]string{
	"SAST & Taint":       "Go, JS/TS, Python AST",
	"SCA & Reachability": "lockfiles, EPSS, KEV",
	"IaC & CI/CD":        "Actions, K8s, Terraform",
	"Secrets & History":  "CRC32, git history",
	"Autofix & Diff":     "patches, PR diff",
}

// Welcome options.
type Welcome struct {
	Version string
	Color   bool
	Width   int
	Shell   bool // inside the interactive shell
}

// Render draws the two-column landing screen. Below 72 columns the mark is
// dropped; without color everything is plain ASCII.
func (w Welcome) Render() string {
	if w.Width <= 0 {
		w.Width = 100
	}
	p := func(code, s string) string { return Paint(w.Color, code, s) }
	check := "ok"
	if w.Color {
		check = "✓"
	}
	wide := w.Width >= 72
	const markWidth = 20
	gap, pad := 4, 20
	if w.Width < 80 {
		gap, pad = 2, 19
	}
	room := w.Width - 1
	if wide {
		room -= markWidth + gap + 1
	}
	// fit truncates plain text before it is painted.
	fit := func(s string, used int) string { return runewidth.Truncate(s, max(0, room-used), "") }

	right := []string{
		p(Bold, "Scanbase CLI") + "  " + p(Muted, w.Version),
		p(Muted, fit("Zero-slop security audits from your terminal", 0)),
		"",
		p(Green, check) + " " + p(Bold, "Ready"),
	}
	for _, e := range engines {
		name := runewidth.FillRight(e[0], pad)
		if w.Width < 80 {
			e[1] = short[e[0]]
		}
		right = append(right, "  "+p(Green, check)+" "+name+p(Muted, fit(e[1], 3+len(check)+pad)))
	}
	lead, scan, fix := "In this shell, try:", "/scan .", "/fix"
	if !w.Shell {
		lead, scan, fix = "In your terminal, try:", "scanbase scan .", "scanbase fix"
	}
	right = append(right, "", lead, p(Accent, `"`+scan+`"`)+p(Muted, " or ")+p(Accent, `"`+fix+`"`))

	var art []string
	if wide {
		if w.Color {
			art = halfBlocks(mark)
		} else {
			art = asciiMark
		}
	}
	var b strings.Builder
	b.WriteByte('\n')
	for i, line := range right {
		if wide {
			cell, used := "", 0
			if i < len(art) {
				cell, used = art[i], markWidth
				if !w.Color {
					used = len(art[i])
				}
			}
			line = cell + strings.Repeat(" ", markWidth-used+gap) + line
		}
		b.WriteString(strings.TrimRight(" "+line, " ") + "\n")
	}
	return b.String()
}

// ColorDiff colors unified diff lines inside fix output.
func ColorDiff(color bool, s string) string {
	if !color {
		return s
	}
	lines := strings.Split(s, "\n")
	in := false
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "--- a/") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ b/"):
			in = true
			lines[i] = Paint(true, Bold, l)
		case in && strings.HasPrefix(l, "+++ b/"):
			lines[i] = Paint(true, Bold, l)
		case in && strings.HasPrefix(l, "@@"):
			lines[i] = Paint(true, Hunk, l)
		case in && strings.HasPrefix(l, "+"):
			lines[i] = Paint(true, Green, l)
		case in && strings.HasPrefix(l, "-"):
			lines[i] = Paint(true, Red, l)
		case in && (strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\\")):
		default:
			in = false
			switch {
			case strings.HasPrefix(l, "[safe]"):
				lines[i] = Paint(true, Green, "[safe]") + l[len("[safe]"):]
			case strings.HasPrefix(l, "[unsafe"):
				lines[i] = Paint(true, Amber, l)
			}
		}
	}
	return strings.Join(lines, "\n")
}
