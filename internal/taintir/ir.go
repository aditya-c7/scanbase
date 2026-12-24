// Package taintir is a small language-neutral IR and taint engine shared by
// the JavaScript/TypeScript and Python frontends.
package taintir

// Kind is the node type.
type Kind uint8

// Node kinds. Frontends lower anything unknown to KOther so nested calls are
// still analyzed.
const (
	KOther   Kind = iota // children evaluated, result carries no taint
	KUnion               // result is the join of the children (ternary, await, or)
	KBlock               // statements
	KFunc                // Name, Params, Kids[0] body
	KAssign              // Kids[0] target or pattern, Kids[1] value; Name is "+=" when augmented
	KIf                  // Kids: cond, then, optional else
	KLoop                // Kids[0] target (may be nil), Kids[1] iterable (may be nil), rest body
	KReturn              // Name is "throw" for raise/throw
	KIdent               // Name
	KMember              // Kids[0] object, Name property
	KIndex               // Kids[0] object, Kids[1] index
	KCall                // Kids[0] callee, Kids[1:] arguments; Name is "new" or "tagged"
	KConcat              // string building: concatenation, template, format
	KString              // Text
	KLit                 // other literal
	KObject              // Kids are KPair or spread expressions
	KPair                // Name key, Kids[0] value
	KArray               // elements
	KImport              // Name is the canonical module or member path
	KNot                 // negation
	KCompare             // Name is "in", "not in", "==", "!="
	KPattern             // object destructuring: Kids are KPair(key, target)
	KList                // array destructuring: Kids are targets
)

// Node is one IR node.
type Node struct {
	Kind      Kind
	Name      string
	Text      string
	Line, Col int
	Kids      []*Node
	Params    []*Node // KFunc parameters; Text "remote" marks a request-bound parameter
}

// N builds a node.
func N(k Kind, line, col int, kids ...*Node) *Node {
	return &Node{Kind: k, Line: line, Col: col, Kids: kids}
}

// Kid returns the i-th child or nil.
func (n *Node) Kid(i int) *Node {
	if n == nil || i < 0 || i >= len(n.Kids) {
		return nil
	}
	return n.Kids[i]
}
