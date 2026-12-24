package taintir

import (
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Trust ranks who controls a value. Higher is worse.
type Trust uint8

// Trust levels.
const (
	TrustNone     Trust = iota // constant or program-controlled
	TrustOperator              // environment, CLI arguments, local files
	TrustUnknown               // parameter or name with no known origin
	TrustRemote                // network request data
)

func (t Trust) String() string {
	switch t {
	case TrustRemote:
		return "remote"
	case TrustUnknown:
		return "unknown"
	case TrustOperator:
		return "operator"
	}
	return "constant"
}

// San is a set of sink classes a value has been made safe for.
type San uint32

// Sanitizer bits.
const (
	SanSQL San = 1 << iota
	SanShell
	SanHTML
	SanPath
	SanSSRF
	SanRedirect
	SanNoSQL
	SanCode
	SanDeser
	SanSSTI
	SanAll San = 1<<32 - 1
)

// Val is the abstract value of an expression.
type Val struct {
	Trust    Trust
	Safe     San
	Trace    []finding.TraceStep
	Const    bool   // fully known at analysis time
	Str      string // literal text seen while building the value
	Prefix   string // constant leading text
	Built    bool   // assembled by concatenation or formatting
	Type     string // canonical module, function or constructor path
	Fields   map[string]Val
	Fn       *Node
	scope    *scope
	WeakPath bool // prefix check without a trailing separator
}

// Tainted reports whether v carries data that is unsafe for class s.
func (v Val) Tainted(s San) bool { return v.Trust > TrustNone && v.Safe&s == 0 }

// Const returns a constant string value.
func constVal(s string) Val { return Val{Const: true, Str: s, Prefix: s, Safe: SanAll} }

// Join merges two possible values of the same expression.
func Join(a, b Val) Val {
	out := a
	switch {
	case a.Trust == TrustNone && b.Trust == TrustNone:
		out.Safe = a.Safe & b.Safe
	case a.Trust == TrustNone:
		out.Safe = b.Safe
		out.Trace = b.Trace
	case b.Trust == TrustNone:
		out.Safe = a.Safe
	default:
		out.Safe = a.Safe & b.Safe
		if b.Trust > a.Trust {
			out.Trace = b.Trace
		}
	}
	if b.Trust > out.Trust {
		out.Trust = b.Trust
	}
	out.Const = a.Const && b.Const
	out.Built = a.Built || b.Built
	if a.Prefix != b.Prefix {
		// keep a prefix only when both sides start with a fixed, safe one
		if !(SameOriginPrefix(a.Prefix) && SameOriginPrefix(b.Prefix)) {
			out.Prefix = ""
		}
	}
	if len(b.Str) > 0 && !strings.Contains(a.Str, b.Str) {
		out.Str = a.Str + b.Str
	}
	if out.Type == "" {
		out.Type = b.Type
	}
	if out.Fn == nil {
		out.Fn, out.scope = b.Fn, b.scope
	}
	if out.Fields == nil {
		out.Fields = b.Fields
	}
	return out
}

// SameOriginPrefix reports whether a destination that starts with p cannot
// leave the current origin.
func SameOriginPrefix(p string) bool {
	if len(p) < 2 || p[0] != '/' {
		return false
	}
	return p[1] != '/' && p[1] != '\\'
}

// FixedHostPrefix reports whether p pins the scheme and host of a URL.
func FixedHostPrefix(p string) bool {
	for _, s := range []string{"https://", "http://", "wss://", "ws://"} {
		if rest, ok := strings.CutPrefix(p, s); ok {
			i := strings.IndexByte(rest, '/')
			return i > 0 && !strings.ContainsAny(rest[:i], "%{")
		}
	}
	return SameOriginPrefix(p)
}

type scope struct {
	vars   map[string]Val
	parent *scope
}

func newScope(p *scope) *scope { return &scope{vars: map[string]Val{}, parent: p} }

func (s *scope) lookup(name string) (Val, bool) {
	for c := s; c != nil; c = c.parent {
		if v, ok := c.vars[name]; ok {
			return v, true
		}
	}
	return Val{}, false
}

func (s *scope) snapshot() map[string]Val {
	m := make(map[string]Val, len(s.vars))
	for k, v := range s.vars {
		m[k] = v
	}
	return m
}
