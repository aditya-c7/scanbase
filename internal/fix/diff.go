package fix

import (
	"fmt"
	"strings"
)

type op struct {
	kind byte // ' ', '-', '+'
	text string
}

// lineDiff is a Myers diff over lines, after trimming the common ends.
func lineDiff(a, b []string) []op {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	x, y := a[pre:len(a)-suf], b[pre:len(b)-suf]
	n, m := len(x), len(y)
	v := map[int]int{1: 0}
	var trace []map[int]int
search:
	for d := 0; d <= n+m; d++ {
		snap := make(map[int]int, len(v))
		for k, val := range v {
			snap[k] = val
		}
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var i int
			if k == -d || (k != d && v[k-1] < v[k+1]) {
				i = v[k+1]
			} else {
				i = v[k-1] + 1
			}
			j := i - k
			for i < n && j < m && x[i] == y[j] {
				i, j = i+1, j+1
			}
			v[k] = i
			if i >= n && j >= m {
				break search
			}
		}
	}
	var rev []op
	i, j := n, m
	for d := len(trace) - 1; d > 0; d-- {
		v := trace[d]
		k := i - j
		prevK := k - 1
		if k == -d || (k != d && v[k-1] < v[k+1]) {
			prevK = k + 1
		}
		pi := v[prevK]
		pj := pi - prevK
		for i > pi && j > pj && x[i-1] == y[j-1] {
			rev = append(rev, op{' ', x[i-1]})
			i, j = i-1, j-1
		}
		if i == pi {
			rev = append(rev, op{'+', y[j-1]})
		} else {
			rev = append(rev, op{'-', x[i-1]})
		}
		i, j = pi, pj
	}
	for i > 0 && j > 0 {
		rev = append(rev, op{' ', x[i-1]})
		i, j = i-1, j-1
	}
	var out []op
	for _, l := range a[:pre] {
		out = append(out, op{' ', l})
	}
	for k := len(rev) - 1; k >= 0; k-- {
		out = append(out, rev[k])
	}
	for _, l := range a[len(a)-suf:] {
		out = append(out, op{' ', l})
	}
	return out
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.SplitAfter(strings.TrimSuffix(s, "\n")+"\n", "\n")[:strings.Count(strings.TrimSuffix(s, "\n"), "\n")+1]
}

// Unified renders a unified diff with three lines of context.
func Unified(name, before, after string) string {
	ops := lineDiff(splitLines(before), splitLines(after))
	const ctx = 3
	var b strings.Builder
	aLine, bLine := 1, 1
	i := 0
	for i < len(ops) {
		if ops[i].kind == ' ' {
			aLine, bLine, i = aLine+1, bLine+1, i+1
			continue
		}
		start := max(0, i-ctx)
		end, quiet := i, 0
		for end < len(ops) && quiet <= 2*ctx {
			if ops[end].kind == ' ' {
				quiet++
			} else {
				quiet = 0
			}
			end++
		}
		end -= max(0, quiet-ctx)
		a0, b0 := aLine-(i-start), bLine-(i-start)
		an, bn := 0, 0
		var body strings.Builder
		for _, o := range ops[start:end] {
			if o.kind != '+' {
				an++
			}
			if o.kind != '-' {
				bn++
			}
			body.WriteByte(o.kind)
			body.WriteString(strings.TrimRight(o.text, "\r\n") + "\n")
		}
		if b.Len() == 0 {
			fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", name, name)
		}
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n%s", a0, an, b0, bn, body.String())
		for ; i < end; i++ {
			if ops[i].kind != '+' {
				aLine++
			}
			if ops[i].kind != '-' {
				bLine++
			}
		}
	}
	return b.String()
}
