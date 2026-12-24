package engine

import "github.com/aditya-c7/faultline/internal/finding"

type Severity = finding.Severity
type Confidence = finding.Confidence
type Category = finding.Category
type TraceKind = finding.TraceKind
type TraceStep = finding.TraceStep
type Finding = finding.Finding

const (
	SeverityLow      = finding.SeverityLow
	SeverityMedium   = finding.SeverityMedium
	SeverityHigh     = finding.SeverityHigh
	SeverityCritical = finding.SeverityCritical

	ConfidenceLow    = finding.ConfidenceLow
	ConfidenceMedium = finding.ConfidenceMedium
	ConfidenceHigh   = finding.ConfidenceHigh

	CatSQLi        = finding.CatSQLi
	CatCMDi        = finding.CatCMDi
	CatPath        = finding.CatPath
	CatSSRF        = finding.CatSSRF
	CatXSS         = finding.CatXSS
	CatLeak        = finding.CatLeak
	CatDoS         = finding.CatDoS
	CatCrypto      = finding.CatCrypto
	CatError       = finding.CatError
	CatSecret      = finding.CatSecret
	CatDependency  = finding.CatDependency
	CatPolyglot    = finding.CatPolyglot
	CatDocker      = finding.CatDocker
	CatK8s         = finding.CatK8s
	CatConcurrency = finding.CatConcurrency
	CatRedirect    = finding.CatRedirect
	CatCookie      = finding.CatCookie
	CatJWT         = finding.CatJWT
	CatSupply      = finding.CatSupply
	CatToxic       = finding.CatToxic
	CatSurface     = finding.CatSurface

	TraceSource      = finding.TraceSource
	TracePropagation = finding.TracePropagation
	TraceSink        = finding.TraceSink
	TraceSanitize    = finding.TraceSanitize
)

func ParseSeverity(s string) (Severity, error) { return finding.ParseSeverity(s) }
func StableFingerprint(f Finding) string       { return finding.StableFingerprint(f) }
func AssignFingerprints(fs []Finding)          { finding.AssignFingerprints(fs) }
func SortFindings(fs []Finding)                { finding.SortFindings(fs) }
func Dedup(fs []Finding) []Finding             { return finding.Dedup(fs) }
func Relativize(fs []Finding, root string)     { finding.Relativize(fs, root) }
func FilterSeverity(fs []Finding, min Severity) []Finding {
	return finding.FilterSeverity(fs, min)
}
func MeetsFailOn(fs []Finding, failOn Severity) bool { return finding.MeetsFailOn(fs, failOn) }
func FailFindings(fs []Finding, includeUnreachable bool) []Finding {
	return finding.FailFindings(fs, includeUnreachable)
}
func RiskScore(fs []Finding) int              { return finding.RiskScore(fs) }
func GradeFindings(fs []Finding) []Finding    { return finding.GradeFindings(fs) }
func Counts(fs []Finding) map[Severity]int    { return finding.Counts(fs) }
func LineAt(src []byte, line int) string      { return finding.LineAt(src, line) }
func Lines(src []byte) []string               { return finding.Lines(src) }
func HasIgnore(lines []string, line int) bool { return finding.HasIgnore(lines, line) }
func IsBinary(data []byte) bool               { return finding.IsBinary(data) }
func ReadFileLimited(path string, max int64) ([]byte, error) {
	return finding.ReadFileLimited(path, max)
}
func IsTooLarge(err error) bool { return finding.IsTooLarge(err) }
