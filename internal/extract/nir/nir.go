// Package nir is the Normalized IR (docs/20) — the coherent representation
// Every language frontend targets.
//
// This is where "AST node coherence" lives. Tree-sitter, go/ast, CPython ast,
// acorn/ESTree, and Ripper produce structurally unrelated trees; each frontend
// translates its parse tree into THIS small, uniform node set. The shared
// lowering engine (package lowering) then does dataflow + import/type resolution
// ONCE over NIR — so adding a language (or swapping a parser) is a frontend only,
// never resolution or rule code.
//
// NIR is semantic-shaped, not syntax-shaped: it carries exactly what the
// dataflow + resolution engine needs and nothing language-specific. loc strings
// are display paths ("rel/file.py:12"); module/import keys are source-root keys
// used for resolution (may differ from display paths).
package nir

import "encoding/gob"

// JSArgumentsParam is a synthetic parameter used by the JavaScript frontend for
// exported functions that read the `arguments` object.
const JSArgumentsParam = "__arguments__"

// CVarargsParam is a synthetic parameter the C/C++ frontend appends for the
// `...` tail of a variadic definition whose body opens a va_list. va_start
// binds the list onto it, so the tail arguments a caller passes flow into the
// wrapper's own body instead of stopping at the call boundary.
const CVarargsParam = "__varargs__"

// register every concrete Expr/Stmt so gob can (de)serialize the interface fields of Module
// — used by the parse cache and the incremental-lowering delta cache.
func init() {
	for _, v := range []any{
		Name{}, Const{}, Attr{}, Index{}, Call{}, Format{}, Seq{}, Pair{}, Lambda{}, Thru{},
		BinOp{}, Unary{}, Ternary{},
		Assign{}, AugAssign{}, Return{}, ExprStmt{}, FuncDef{}, ClassDef{}, Block{}, If{},
		Loop{}, Switch{}, Try{}, Defer{}, BodyRef{}, Validation{}, Terminate{},
	} {
		gob.Register(v)
	}
}

// Expr is the NIR expression interface (a closed set, switched on in lowering).
type Expr interface{ isExpr() }

// Name is a variable reference.
type Name struct {
	ID  string
	Loc string
}

// Const is a literal / constant (carries no taint of its own).
type Const struct {
	Loc string
	// Value is the unquoted literal text for STRING constants, used by
	// binding value matchers (`val "..."`, e.g. option names or modes); empty otherwise.
	Value string
}

// Attr is an attribute access base.attr; Path is the dotted callee path for
// binding matching, e.g. "req.body".
type Attr struct {
	Base Expr
	Attr string
	Path string
	Loc  string
}

// Index is a subscript x[k]; Path is the dotted callee path. Key is the index/key
// expression (may be nil) — used for container element-sensitivity (x[a] vs x[b]).
type Index struct {
	Base Expr
	Key  Expr
	Path string
	Loc  string
}

// Call is a call expression; Path is the callee path (e.g. "db.query") and
// Method is its last segment (e.g. "query").
type Call struct {
	Callee  Expr
	Args    []Expr
	Path    string
	Method  string
	Loc     string
	Effects []CallEffect
	// IsCtor marks a constructor / `new T(args)` call: the constructed object contains its
	// arguments, so the lowerer flows tainted args into the call result (wrapper-object taint).
	IsCtor bool
}

// CallEffect is binding-declared dataflow for calls with out-parameters or accumulator
// arguments. It is intentionally generic: binding applicators name the API, while lowering only
// applies "argument/result flows into destination argument".
type CallEffect struct {
	DestArg      int
	SourceArg    int
	SourceResult bool
	Identity     bool
	Receiver     bool
	// InPlace marks a call that rewrites the destination argument's own storage instead of
	// producing a new value — a C void function handed a pointer. The destination re-binds to
	// the call's ARGUMENT SLOT, so a later read of that variable is a successor of the slot the
	// call mutated through and whatever a binding labelled there sits on the path. Identity
	// re-binds to the argument's VALUE, which leaves later reads siblings of the call rather
	// than successors of it.
	InPlace bool
}

// Format is a taint-propagating string build (f-string, %, +, .format).
type Format struct {
	Parts []Expr
	Text  string
	Loc   string
}

// Seq is a tuple / list / array.
type Seq struct {
	Parts   []Expr
	Loc     string
	KeyPath []string
}

// Pair is a named key/value entry: a keyword argument (`enabled=false`), a
// dict/object/hash entry (`{mode: "fast"}`), or a struct field
// (`Options{Limit: 10}`). Key is the literal name; taint flows
// through Value. Used by named-value matching (`val "key=value"`); frontends that
// don't emit Pair keep flattening such entries to their Value (no key).
type Pair struct {
	Key        string
	Value      Expr
	Loc        string
	DynamicKey bool // true when Key names an evaluated expression rather than a literal key
}

// Lambda is an inline anonymous function (e.g. an Express arrow handler).
type Lambda struct {
	Params        []string
	ParamTypes    map[string]string
	ParamEntries  []ParamEntry
	Body          []Stmt
	Loc           string
	ContextTokens []string
	// BindsThis marks a lambda with a `this` of its own — a JavaScript function
	// expression, which every call re-binds, as against an arrow, which keeps the
	// lexical one. An iteration helper that invokes its callback with the iterated
	// element as `this` ($.each) can only route the element into lambdas that carry
	// this mark; routing it into an arrow would rewrite the enclosing `this`.
	BindsThis bool
}

// Thru is a transparent wrapper (await, starred) that passes taint through.
type Thru struct{ Inner Expr }

// BinOp is a binary arithmetic/comparison/logical operation that preserves its operator
// (e.g. `-`, `*`, `>`, `==`, `&&`). Used for compile-time constant evaluation of opaque
// branch conditions so the dead branch can be pruned. String `+` stays a Format (concat).
type BinOp struct {
	Op          string
	Left, Right Expr
	Loc         string
}

// Unary is a unary operation preserving its operator (`!`, `-`), for constant evaluation.
type Unary struct {
	Op      string
	Operand Expr
	Loc     string
}

// Ternary is a conditional expression `Cond ? Then : Else`. When Cond is a compile-time
// constant the dead arm is pruned; otherwise both arms flow (over-approximation).
type Ternary struct {
	Cond, Then, Else Expr
	Loc              string
}

func (Name) isExpr()    {}
func (Const) isExpr()   {}
func (Attr) isExpr()    {}
func (Index) isExpr()   {}
func (Call) isExpr()    {}
func (Format) isExpr()  {}
func (Seq) isExpr()     {}
func (Pair) isExpr()    {}
func (Lambda) isExpr()  {}
func (Thru) isExpr()    {}
func (BinOp) isExpr()   {}
func (Unary) isExpr()   {}
func (Ternary) isExpr() {}

// Stmt is the NIR statement interface (a closed set, switched on in lowering).
type Stmt interface{ isStmt() }

// Assign binds Value to each of Targets. Type is the DECLARED type name when the
// frontend knows it (e.g. Java `UserService svc = …` or an uninitialized field
// `UserService svc;`), enabling cross-file method resolution on the variable even
// without a constructor on the RHS; empty when unknown.
type Assign struct {
	Targets []string
	Value   Expr
	Type    string
	Decl    bool // true when this assignment came from a declaration (let/const/var, etc.)
	Loc     string
}

// AugAssign is x += y.
type AugAssign struct {
	Target string
	Value  Expr
	Loc    string
}

// Return returns Value from the enclosing function.
type Return struct{ Value Expr }

// Validation records a frontend-proven postcondition on Target. Evidence is
// deliberately domain-neutral; bindings decide what security concept it means.
type Validation struct {
	Target   string
	Evidence Expr
	Kind     string
	Loc      string
}

// Terminate evaluates Value and then exits the current function without a
// normal return. Kind records syntax such as "raise" or framework "abort".
type Terminate struct {
	Value Expr
	Kind  string
	Loc   string
}

// ExprStmt is an expression evaluated for effect.
type ExprStmt struct{ Value Expr }

// FuncDef is a function/method definition.
type FuncDef struct {
	Name string
	// Recv is the declared receiver type of a method whose declaration is written OUTSIDE
	// the type it belongs to (Go's `func (c *T) M()`). Languages that nest a method inside
	// its type leave this empty and are keyed by the enclosing ClassDef instead; both end
	// up registered under the same "module::Type.method" resolution key.
	Recv string
	// RecvName is the receiver's own variable name in that declaration — the `c` of
	// `func (c *T) M()`. Go binds the receiver outside the parameter list, so without this
	// the name is free in the body and nothing types it; languages that pass the receiver
	// as param[0] (Python) or leave it implicit (C#'s `this`) leave it empty.
	RecvName string
	// Returns is the declared type name of the value this function evaluates to (the FIRST
	// declared result where a language has several). It is the declaration's own text with
	// no resolution attached — what type that names, and whether a call site can be typed by
	// it, is the lowering's question.
	Returns    string
	Params     []string
	ParamTypes map[string]string
	Body       []Stmt
	Loc        string
	// ContextTokens records syntax-level evidence attached to the enclosing function
	// itself (for example its name or language-native annotations). Lowering preserves
	// these on generic function-return events; binding applicators decide what any token means.
	ContextTokens []string
	// Decorators records syntax-level annotation/decorator tokens attached to this function.
	// Lowering preserves them on generic function-return events; binding applicators decide what any
	// specific decorator means for a domain.
	Decorators []string
	// ParamEntries records syntax-level evidence that a parameter is populated by an
	// external caller or framework. Lowering emits generic parameter-entry events from this
	// data; binding applicators decide which events are source concepts.
	ParamEntries []ParamEntry
	// ResultEntries records syntax-level evidence attached to values returned by this
	// function. Lowering emits generic result events; binding applicators decide which events are
	// controls, sinks, or other domain concepts.
	ResultEntries []ResultEntry
	// Exported marks a function/method as part of the PUBLIC API surface, per the language's own
	// visibility rules: Go capitalization, `pub`, `public`, `export`, no leading underscore, and
	// so on. This is an observation about visibility and nothing more -- what it MEANS is a
	// question for the layers above, the same way Validation above records a postcondition and
	// leaves bindings to say which security concept it is. (Today the library/SDK archetype is
	// the consumer that treats exported parameters as an external entry point, but that is the
	// archetype's decision to change, not a property of the IR.)
	Exported bool
	// Static marks a CLASS-LEVEL declaration: one invoked on the class itself rather than on an
	// instance of it (Ruby `def self.x` and the bodies of `class << self`). A class may declare a
	// static and an instance method of the same name, and they are different methods with
	// different bodies; without this the two collapse onto one qualified name and a call to
	// either reaches only whichever was declared last. Frontends that have no such distinction
	// leave it false, which is exactly the behaviour they had before it existed.
	Static bool
}

type ParamEntry struct {
	Param  string
	Tokens []string
}

type ResultEntry struct {
	Tokens []string
}

// ClassDef is a class definition.
type ClassDef struct {
	Name string
	Body []Stmt
	Loc  string
	// Bases are the base class / interface short names (generics stripped) — used for
	// inheritance-aware implicit-`this` member resolution.
	Bases []string
	// Members are the data-member names (fields + properties) declared on this class, so a
	// bare member reference inside a method can be resolved to `this.<member>`.
	Members []string
	// Annotations are the syntax annotation/decorator names written on THIS class's own
	// declaration (both the spelled form and its last segment, e.g. `hudson.Extension` and
	// `Extension`). They are the declaration's own text with no framework meaning attached --
	// what an annotation means is a binding's decision. A class's annotations otherwise reach
	// only code written inside it, so an enclosing class cannot see that it declares an
	// annotated nested class; the lowering turns these into the enclosing class's context.
	Annotations []string
	// FieldAnnotations are the syntax-level annotation tokens of the class's own field
	// declarations, name and arguments together (`field_annotation:Pattern`,
	// `field_annotation_arg:Pattern:regexp=...`). A field lowers to a bare assignment, so
	// no node and no function context carries its modifiers; these ride the class's own
	// context event, which is the one place a class that declares no methods can still be
	// asked what its fields promise. Like Annotations, they say what the syntax is and
	// nothing about what it means.
	FieldAnnotations []string
	// Exported marks a class as part of the PUBLIC API surface, per the language's own
	// visibility rules (`public`, `pub`, `export`, and so on) -- an observation about who
	// can name and construct the type, and nothing more. What construing it MEANS (for
	// instance that a value narrowed by `x instanceof T` is bounded to a type an input
	// channel cannot construct only while T is not exported) is a question for the layers
	// above, the same way Exported on FuncDef records the entry-point fact and leaves the
	// library/SDK archetype to decide what it admits.
	Exported bool
}

// NestedClassContextTokens is the evidence a nested class contributes to the class that
// declares it: its own annotations, and nothing else -- its members keep their own
// class-context event. One spelling, because two walks produce it (the lowering's
// class-context walk and the parse cache's body summariser) and a deferred body must yield
// the same tokens as a resident one.
func NestedClassContextTokens(cd ClassDef) []string {
	var out []string
	for _, a := range cd.Annotations {
		if a != "" {
			out = append(out, "nested_class_annotation:"+a)
		}
	}
	return out
}

// Block is a flattened control-flow body, processed once in scope
// (flow-approximate, like the per-language extractors).
type Block struct{ Stmts []Stmt }

// If is one of the structured control-flow nodes (B1 / WS0). Frontends emit these
// instead of a flat Block when they preserve branch structure, and the lowering
// builds a real CFG (CONTROL edges) from them. A frontend that has not been
// converted lowers them like a Block (flatten), so they are fully additive and
// behaviour-preserving. Cond is retained for taint and, later, path feasibility.
type If struct {
	Cond Expr
	Then []Stmt
	Else []Stmt
	Loc  string
}

// Loop covers while/for/foreach. Cond may be nil for infinite/range loops.
// Iter/Vars are optional foreach/range metadata: values from Iter may bind to
// each variable in Vars before the loop body.
type Loop struct {
	Cond Expr
	Iter Expr
	Vars []string
	Body []Stmt
	Loc  string
}

// Switch is a multi-way branch: each Cases entry is one arm's body, Default the fallthrough.
// Labels[i] holds the case-label expressions for Cases[i] (parallel slice; empty when the
// frontend doesn't capture them) — used to prune to the matching arm when Subject is constant.
type Switch struct {
	Subject Expr
	Cases   [][]Stmt
	Labels  [][]Expr
	Default []Stmt
	Loc     string
}

// Try models exception control flow: Body, zero+ Handlers (catch/except bodies), Finally.
type Try struct {
	Body          []Stmt
	Handlers      [][]Stmt
	HandlerParams []string
	Finally       []Stmt
	Loc           string
}

// Defer registers Body to run when the enclosing function returns, by whatever path it
// returns. Body is a statement list because the construct is: Go defers one call
// (`defer f()`), Swift a block (`defer { … }`).
//
// Placement is the lowerer's job: it emits Body after the whole function body, so those
// nodes' `order` follows everything the function did — which is what lets a deferred
// release post-dominate an acquisition above it — while keeping the control region the
// `defer` was written in, so registering one inside a branch only releases on that branch.
type Defer struct {
	Body []Stmt
	Loc  string
}

// BodyRef is an internal, storage-backed statement list. Frontends replace completed
// function/control bodies with these references when a body cache is available, allowing
// extraction to release NIR before the whole repository has been parsed. Lowering expands
// each key in order and otherwise treats the referenced statements exactly as if they were
// inline. It is deliberately not a language construct and must never create a graph node.
type BodyRef struct {
	Keys       []string
	Summarized bool
	Summary    BodySummary
}

// BodySummary is the compact information global/preparatory lowering passes need before a
// body is emitted. Keeping it beside the references avoids decoding the same body for symbol
// registration, closure capture, class context, and dynamic-callback discovery.
type BodySummary struct {
	Declarations  []Stmt
	LocalDecls    []string
	UsedNames     []string
	AddressTaken  []string
	ContextTokens []string
}

func (Assign) isStmt()     {}
func (AugAssign) isStmt()  {}
func (Return) isStmt()     {}
func (Validation) isStmt() {}
func (Terminate) isStmt()  {}
func (ExprStmt) isStmt()   {}
func (FuncDef) isStmt()    {}
func (ClassDef) isStmt()   {}
func (Block) isStmt()      {}
func (If) isStmt()         {}
func (Loop) isStmt()       {}
func (Switch) isStmt()     {}
func (Try) isStmt()        {}
func (Defer) isStmt()      {}
func (BodyRef) isStmt()    {}

// Import is one import binding. Module is the target module key (source-root
// key) or file path; Symbol is set for `from m import s` (empty for plain module
// import); IsModule distinguishes `import m` (true) from `from m import s`.
type Import struct {
	Local    string
	Module   string
	Symbol   string
	IsModule bool
}

// Module is a source file with its imports and top-level body. Key is the
// source-root module key used for resolution; File is the display path.
type Module struct {
	Key     string
	File    string
	Imports []Import
	Body    []Stmt
	// Hash is a content hash of the source file this module was parsed from (set by the
	// frontend). It identifies the module's parse result for the incremental lowering cache;
	// empty means "not content-addressed" (e.g. the native Go frontend) → always re-lowered.
	Hash string
	// CacheKey is TRANSIENT (excluded from gob via being set only post-decode): when a module is
	// returned as a stub (Body/Imports nil, to skip decoding an unchanged file), it carries the
	// parse cache's content key so the lowerer can decode the full NIR on demand if a signature
	// change elsewhere invalidates this module's cached body sub-graph.
	CacheKey string
}

// Program is a set of modules plus the receiver name used for self/this
// resolution (defaults to "self" when zero).
type Program struct {
	Modules  []Module
	SelfName string
	// Properties holds resolved key→value pairs from bundled config files
	// (.properties, etc.), so a config-read like `getProperty("featureMode")` can be
	// const-folded to its real value during lowering.
	Properties map[string]string
}

// Self returns the configured receiver name, defaulting to "self".
func (p Program) Self() string {
	if p.SelfName == "" {
		return "self"
	}
	return p.SelfName
}
