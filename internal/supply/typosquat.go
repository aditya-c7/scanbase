package supply

import "strings"

var confusables = strings.NewReplacer(
	"а", "a", "е", "e", "о", "o", "р", "p", "с", "c", "х", "x", "у", "y", "і", "i", "ѕ", "s", "ј", "j", "ԁ", "d",
	"ο", "o", "α", "a", "ν", "v", "ι", "i", "κ", "k",
)

var lookalikes = strings.NewReplacer("0", "o", "1", "l", "rn", "m", "vv", "w")

func skeleton(s string) string { return lookalikes.Replace(confusables.Replace(s)) }

func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, s)
}

// typosquat reports whether name imitates a popular package of the ecosystem.
// dist is the edit distance from the returned target.
func typosquat(name, ecosystem string) (bool, int, string) {
	list := popularNPM
	switch ecosystem {
	case "PyPI":
		list = popularPyPI
	case "crates.io":
		list = popularCrates
	}
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "@") {
		return false, 0, "" // scoped names are owned by their scope
	}
	if ecosystem == "PyPI" {
		n = strings.ReplaceAll(strings.ReplaceAll(n, "_", "-"), ".", "-")
	}
	for _, p := range list {
		if n == p {
			return false, 0, ""
		}
	}
	if legitNearNames[n] {
		return false, 0, ""
	}
	for _, p := range list {
		d := damerau(n, p)
		if d == 0 {
			continue
		}
		// Homoglyph and separator tricks ("cross-env" written "crossenv").
		if len(p) >= 4 && (skeleton(n) == skeleton(p) || (len(p) >= 6 && squash(n) == squash(p))) {
			return true, d, p
		}
		if d != 1 || len(p) < 4 {
			continue
		}
		// Four-letter names only count for swapped or doubled letters.
		if len(p) == 4 && !(sameLetters(n, p) || doubled(n, p)) {
			continue
		}
		return true, d, p
	}
	return false, 0, ""
}

func sameLetters(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var c [256]int
	for i := 0; i < len(a); i++ {
		c[a[i]]++
		c[b[i]]--
	}
	return c == [256]int{}
}

func doubled(n, p string) bool {
	if len(n) != len(p)+1 {
		return false
	}
	for i := 1; i < len(n); i++ {
		if n[i] == n[i-1] && n[:i]+n[i+1:] == p {
			return true
		}
	}
	return false
}

func damerau(a, b string) int {
	ar, br := []rune(a), []rune(b)
	la, lb := len(ar), len(br)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ar[i-1] == br[j-2] && ar[i-2] == br[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[la][lb]
}
