package engine

import (
	"encoding/json"
	"os"
	"sort"
	"time"
)

// Baseline is a saved set of finding fingerprints.
type Baseline struct {
	Version      int             `json:"version"`
	GeneratedAt  time.Time       `json:"generated_at"`
	Fingerprints []string        `json:"fingerprints"`
	Entries      []BaselineEntry `json:"entries,omitempty"`
}

// BaselineEntry describes one accepted finding so reviewers can read the file.
type BaselineEntry struct {
	Fingerprint string   `json:"fingerprint"`
	RuleID      string   `json:"rule_id"`
	File        string   `json:"file"`
	Severity    Severity `json:"severity"`
}

// SaveBaseline writes fingerprints for the given findings.
func SaveBaseline(path string, fs []Finding) error {
	AssignFingerprints(fs)
	seen := map[string]bool{}
	entries := []BaselineEntry{}
	for _, f := range fs {
		if seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		entries = append(entries, BaselineEntry{f.Fingerprint, f.RuleID, f.File, f.Severity})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Fingerprint < entries[j].Fingerprint })
	fps := make([]string, len(entries))
	for i, e := range entries {
		fps[i] = e.Fingerprint
	}
	b := Baseline{Version: 1, GeneratedAt: time.Now().UTC(), Fingerprints: fps, Entries: entries}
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

// Comparison splits current findings against a baseline.
type Comparison struct {
	New      []Finding
	Existing []Finding
	Fixed    []BaselineEntry
}

// CompareBaseline classifies findings as new or existing and lists fixed entries.
func CompareBaseline(fs []Finding, b Baseline) Comparison {
	AssignFingerprints(fs)
	known := map[string]bool{}
	for _, fp := range b.Fingerprints {
		known[fp] = true
	}
	var c Comparison
	current := map[string]bool{}
	for _, f := range fs {
		current[f.Fingerprint] = true
		if known[f.Fingerprint] {
			c.Existing = append(c.Existing, f)
		} else {
			c.New = append(c.New, f)
		}
	}
	meta := map[string]BaselineEntry{}
	for _, e := range b.Entries {
		meta[e.Fingerprint] = e
	}
	for _, fp := range b.Fingerprints {
		if current[fp] {
			continue
		}
		e, ok := meta[fp]
		if !ok {
			e = BaselineEntry{Fingerprint: fp}
		}
		c.Fixed = append(c.Fixed, e)
	}
	return c
}

// FilterBaseline drops findings whose fingerprints are in the baseline.
func FilterBaseline(fs []Finding, b Baseline) []Finding {
	out := CompareBaseline(fs, b).New
	if out == nil {
		return []Finding{}
	}
	return out
}
