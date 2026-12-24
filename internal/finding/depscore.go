package finding

import "math"

// ScoreDependency ranks a vulnerable dependency on the 0-1000 scale from CVSS,
// EPSS, CISA KEV, reachability and production versus development scope.
func ScoreDependency(f Finding) int {
	c := f.CVSS / 10
	if c <= 0 {
		switch f.Severity {
		case SeverityCritical:
			c = 0.95
		case SeverityHigh:
			c = 0.75
		case SeverityMedium:
			c = 0.45
		default:
			c = 0.2
		}
	}
	e := 0.05 // neutral when unknown
	if f.EPSS != nil {
		e = *f.EPSS
	}
	w := 0.60
	switch f.Reachability {
	case ReachReachable:
		w = 1
	case ReachPotentially:
		if len(f.DepPath) > 1 {
			w = 0.75
		}
	case ReachDevOnly:
		w = 0.25
		if f.Scope == "build" {
			w = 0.35
		}
	case ReachUnreachable:
		w = 0.15
	case ReachTestOnly:
		w = 0.10
	}
	exploit := 250 * e
	if f.KEV {
		exploit = 250
	}
	if f.Ransomware {
		exploit += 50
	}
	score := 400*c + exploit + 250*w
	if f.Direct && w >= 0.6 {
		score += 20
	}
	p := int(math.Round(score))
	dev := f.Reachability == ReachDevOnly || f.Reachability == ReachTestOnly
	if f.KEV && w >= 0.75 {
		p = max(p, 920)
	}
	if f.KEV && dev {
		p = max(p, 600)
	}
	if f.EPSS != nil && *f.EPSS >= 0.5 && f.Reachability == ReachReachable {
		p = max(p, 800)
	}
	if f.Reachability == ReachUnreachable && !f.KEV && !f.Malicious {
		p = min(p, 250)
	}
	if dev && !f.KEV {
		p = min(p, 350)
	}
	if f.Malicious {
		if dev {
			p = max(p, 750)
		} else {
			p = max(p, 900)
		}
	}
	return min(max(p, 0), 1000)
}
