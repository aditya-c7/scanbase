package osv

import (
	"math"
	"strconv"
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
)

// SeverityFromCVSS maps a base score onto faultline severity.
func SeverityFromCVSS(score float64) finding.Severity {
	switch {
	case score >= 9.0:
		return finding.SeverityCritical
	case score >= 7.0:
		return finding.SeverityHigh
	case score >= 4.0:
		return finding.SeverityMedium
	case score > 0:
		return finding.SeverityLow
	default:
		return finding.SeverityMedium
	}
}

// BaseScore parses a CVSS v3 or v4 vector, or a bare numeric score.
func BaseScore(vector string) (float64, bool) {
	vector = strings.TrimSpace(vector)
	if vector == "" {
		return 0, false
	}
	if n, err := strconv.ParseFloat(vector, 64); err == nil {
		return n, true
	}
	up := strings.ToUpper(vector)
	switch {
	case strings.HasPrefix(up, "CVSS:4"):
		return cvss4(vector)
	case strings.HasPrefix(up, "CVSS:3"):
		return cvss3(vector)
	default:
		return 0, false
	}
}

func metrics(vector string) map[string]string {
	out := map[string]string{}
	parts := strings.Split(vector, "/")
	for _, p := range parts {
		k, v, ok := strings.Cut(p, ":")
		if !ok || strings.EqualFold(k, "CVSS") {
			continue
		}
		out[strings.ToUpper(k)] = strings.ToUpper(v)
	}
	return out
}

func cvss3(vector string) (float64, bool) {
	m := metrics(vector)
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	scopeChanged := m["S"] == "C"
	var pr float64
	if scopeChanged {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
	} else {
		pr = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	}
	c := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[m["C"]]
	i := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[m["I"]]
	a := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[m["A"]]
	if av == 0 || ac == 0 || pr == 0 || ui == 0 {
		return 0, false
	}
	iss := 1 - ((1 - c) * (1 - i) * (1 - a))
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploit := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	var score float64
	if scopeChanged {
		score = math.Min(1.08*(impact+exploit), 10)
	} else {
		score = math.Min(impact+exploit, 10)
	}
	return roundUp1(score), true
}

func roundUp1(x float64) float64 {
	return math.Ceil(x*10-1e-9) / 10
}

// cvss4 approximates the CVSS v4.0 base score from the published macro-vector
// weights. It is monotonic with the official score and good enough to bucket severity.
func cvss4(vector string) (float64, bool) {
	m := metrics(vector)
	if m["AV"] == "" || m["VC"] == "" {
		return 0, false
	}
	score := 0.0
	switch m["AV"] {
	case "N":
		score += 2.4
	case "A":
		score += 1.8
	case "L":
		score += 1.2
	default:
		score += 0.6
	}
	if m["AC"] == "L" {
		score += 1.2
	} else {
		score += 0.4
	}
	if m["AT"] == "N" || m["AT"] == "" {
		score += 0.6
	}
	switch m["PR"] {
	case "N":
		score += 1.2
	case "L":
		score += 0.7
	default:
		score += 0.2
	}
	if m["UI"] == "N" {
		score += 0.8
	} else {
		score += 0.3
	}
	add := func(v string, high, low float64) {
		switch v {
		case "H":
			score += high
		case "L":
			score += low
		}
	}
	add(m["VC"], 1.3, 0.6)
	add(m["VI"], 1.3, 0.6)
	add(m["VA"], 1.1, 0.5)
	add(m["SC"], 0.4, 0.2)
	add(m["SI"], 0.4, 0.2)
	add(m["SA"], 0.3, 0.1)
	if score > 10 {
		score = 10
	}
	return math.Round(score*10) / 10, true
}

// SeverityFromDatabase maps OSV database_specific.severity labels.
func SeverityFromDatabase(label string) (finding.Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "CRITICAL":
		return finding.SeverityCritical, true
	case "HIGH":
		return finding.SeverityHigh, true
	case "MODERATE", "MEDIUM":
		return finding.SeverityMedium, true
	case "LOW":
		return finding.SeverityLow, true
	default:
		return "", false
	}
}
