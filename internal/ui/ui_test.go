package ui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"
)

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestWelcomeFitsEveryWidth(t *testing.T) {
	for _, color := range []bool{true, false} {
		for _, width := range []int{60, 72, 79, 80, 120} {
			out := Welcome{Version: "3.0.0", Color: color, Width: width, Shell: true}.Render()
			plain := ansi.ReplaceAllString(out, "")
			for _, line := range strings.Split(plain, "\n") {
				if runewidth.StringWidth(line) >= width {
					t.Fatalf("color=%v width=%d overflow: %q", color, width, line)
				}
			}
			for _, want := range []string{"Scanbase CLI  3.0.0", "Ready", "SCA & Reachability", "Autofix & Diff", "In this shell, try:", "/fix"} {
				if !strings.Contains(plain, want) {
					t.Fatalf("color=%v width=%d missing %q\n%s", color, width, want, plain)
				}
			}
			if hasArt := strings.ContainsAny(out, "█▀▄"); hasArt != (color && width >= 72) {
				t.Fatalf("color=%v width=%d art=%v", color, width, hasArt)
			}
			if !color {
				for _, r := range out {
					if r > 127 || r == 0x1b {
						t.Fatalf("plain output has %q", r)
					}
				}
			}
		}
	}
}

func TestMarkRows(t *testing.T) {
	if len(mark)%2 != 0 {
		t.Fatal("odd pixel rows")
	}
	for _, r := range mark {
		if len(r) != 20 {
			t.Fatalf("row width %d: %q", len(r), r)
		}
	}
}

func TestColorDiffOnlyInsideHunks(t *testing.T) {
	in := "[safe] a  f:1\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n ctx\n\n- not a diff\n"
	out := ColorDiff(true, in)
	for _, want := range []string{Paint(true, Red, "-old"), Paint(true, Green, "+new"), Paint(true, Hunk, "@@ -1 +1 @@")} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if !strings.Contains(out, "\n- not a diff") || ansi.ReplaceAllString(out, "") != in || ColorDiff(false, in) != in {
		t.Fatalf("%q", out)
	}
}
