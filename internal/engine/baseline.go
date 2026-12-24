package engine

import (
	"encoding/json"
	"os"
	"time"
)

// Baseline is a saved set of finding fingerprints.
type Baseline struct {
	Version      int       `json:"version"`
	GeneratedAt  time.Time `json:"generated_at"`
	Fingerprints []string  `json:"fingerprints"`
}

// SaveBaseline writes fingerprints for the given findings.
func SaveBaseline(path string, fs []Finding) error {
	AssignFingerprints(fs)
	seen := map[string]bool{}
	var fps []string
	for _, f := range fs {
		if seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		fps = append(fps, f.Fingerprint)
	}
	b := Baseline{Version: 1, GeneratedAt: time.Now().UTC(), Fingerprints: fps}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (Baseline, error) {
	var b Baseline
	data, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	err = json.Unmarshal(data, &b)
	return b, err
}

// FilterBaseline drops findings whose fingerprints are in the baseline.
func FilterBaseline(fs []Finding, b Baseline) []Finding {
	AssignFingerprints(fs)
	known := map[string]bool{}
	for _, fp := range b.Fingerprints {
		known[fp] = true
	}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if known[f.Fingerprint] {
			continue
		}
		out = append(out, f)
	}
	return out
}
