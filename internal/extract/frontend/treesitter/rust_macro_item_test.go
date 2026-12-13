package treesitter

import (
	"slices"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/nir"
)

// A macro used at item position can declare items in its token trees, and the
// Rust grammar parses those as flat tokens rather than as items, so the same
// two functions lower inside a macro and outside one or not at all.

// rustFuncDefs returns the module's function definitions, flattened, named.
func rustFuncDefs(t *testing.T, src string) map[string]nir.FuncDef {
	t.Helper()
	out := map[string]nir.FuncDef{}
	for _, st := range rustNirFor(t, src) {
		if fn, ok := st.(nir.FuncDef); ok {
			out[fn.Name] = fn
		}
	}
	return out
}

// rustFnCalls lists the callee paths of the calls in one function's body,
// whether the call stands alone or is the value a let binds, and however
// deeply the branch it lives in nests. Nested function definitions are not
// entered: their calls are theirs.
func rustFnCalls(fn nir.FuncDef) []string {
	var out []string
	for _, st := range rustBodyStmts(fn) {
		var val nir.Expr
		switch s := st.(type) {
		case nir.ExprStmt:
			val = s.Value
		case nir.Assign:
			val = s.Value
		}
		if call, ok := val.(nir.Call); ok {
			out = append(out, call.Path)
		}
	}
	return out
}

// rustBodyStmts flattens a function body's statements through the control
// flow that carries them -- an if's branches, a block's interior.
func rustBodyStmts(fn nir.FuncDef) []nir.Stmt {
	var out []nir.Stmt
	var walk func(stmts []nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, st := range stmts {
			out = append(out, st)
			switch s := st.(type) {
			case nir.If:
				walk(s.Then)
				walk(s.Else)
			case nir.Block:
				walk(s.Stmts)
			}
		}
	}
	walk(fn.Body)
	return out
}

const rustMacroItemControl = `
fn alpha(x: &str) -> usize {
    let n = beta(x);
    n + 1
}

fn beta(y: &str) -> usize {
    let m = alpha(y);
    m + 2
}
`

// The identical two functions, wrapped in a macro at item position.
const rustMacroItemWrapped = `
wrapping! {
    fn alpha(x: &str) -> usize {
        let n = beta(x);
        n + 1
    }

    fn beta(y: &str) -> usize {
        let m = alpha(y);
        m + 2
    }
}
`

func TestRustMacroItemPositionLowersDeclaredFunctions(t *testing.T) {
	outside := rustFuncDefs(t, rustMacroItemControl)
	inside := rustFuncDefs(t, rustMacroItemWrapped)
	if len(outside) != 2 {
		t.Fatalf("control: expected 2 functions outside a macro, got %d (%v)", len(outside), rustFuncNames(outside))
	}
	if len(inside) != 2 {
		t.Fatalf("expected the same 2 functions inside a macro, got %d (%v)", len(inside), rustFuncNames(inside))
	}
	for _, name := range []string{"alpha", "beta"} {
		in, ok := inside[name]
		if !ok {
			t.Fatalf("function %q was not lowered from inside the macro", name)
		}
		if in.Loc == "" || !strings.Contains(in.Loc, "main.rs:") {
			t.Fatalf("function %q lowered with no file location: %q", name, in.Loc)
		}
		other := "beta"
		if name == "beta" {
			other = "alpha"
		}
		if !rustCallsPath(in, other) {
			t.Fatalf("function %q lost its call to %q; body=%#v", name, other, in.Body)
		}
	}
}

// The recursion the control pair states has to survive too: alpha calls beta
// and beta calls alpha, whichever scope the two were declared in.
func TestRustMacroItemPositionKeepsParamsAndCycle(t *testing.T) {
	inside := rustFuncDefs(t, rustMacroItemWrapped)
	if got := inside["alpha"].Params; len(got) != 1 || got[0] != "x" {
		t.Fatalf("alpha params = %v, want [x]", got)
	}
	if got := inside["beta"].Params; len(got) != 1 || got[0] != "y" {
		t.Fatalf("beta params = %v, want [y]", got)
	}
	if !rustCallsPath(inside["alpha"], "beta") || !rustCallsPath(inside["beta"], "alpha") {
		t.Fatalf("mutual recursion lost: alpha calls %v, beta calls %v",
			rustFnCalls(inside["alpha"]), rustFnCalls(inside["beta"]))
	}
}

// peg::parser! is the shape the gap was found through: a grammar macro at item
// position whose own header is not Rust but whose pub fns are.
const rustPegGrammarSrc = `
peg::parser! {
    grammar scim() for str {
        rule _ = quiet{ " " }

        pub fn parse(filter: &'static str) -> bool {
            let depth = count(filter);
            depth < 32
        }
    }
}
`

func TestRustMacroItemPositionLowersPegGrammarFunctions(t *testing.T) {
	fns := rustFuncDefs(t, rustPegGrammarSrc)
	fn, ok := fns["parse"]
	if !ok {
		t.Fatalf("peg::parser! fn parse was not lowered; functions = %v", rustFuncNames(fns))
	}
	if !fn.Exported {
		t.Fatal("pub fn inside the grammar lowered as unexported")
	}
	if len(fn.Params) != 1 || fn.Params[0] != "filter" {
		t.Fatalf("parse params = %v, want [filter]", fn.Params)
	}
	if !rustCallsPath(fn, "count") {
		t.Fatalf("parse lost its call to count; body=%#v", fn.Body)
	}
	// The grammar's rule header is not a function and must not become one.
	if _, ok := fns["rule"]; ok {
		t.Fatalf("the grammar's rule header lowered as a function: %v", rustFuncNames(fns))
	}
}

// The invocation itself is still the call expr() makes of it, so facts about
// the macro's own name survive the item-level walk.
func TestRustMacroItemPositionKeepsInvocationCall(t *testing.T) {
	var paths []string
	for _, st := range rustNirFor(t, rustMacroItemWrapped) {
		if es, ok := st.(nir.ExprStmt); ok {
			if call, ok := es.Value.(nir.Call); ok && call.Path == "wrapping" {
				paths = append(paths, call.Path)
			}
		}
	}
	if len(paths) != 1 {
		t.Fatalf("expected one call fact for the wrapping! invocation, got %v", paths)
	}
}

// A `fn` token that names a type rather than a declaration must not be
// re-parsed into a phantom function.
func TestRustMacroItemPositionIgnoresFunctionPointerTypes(t *testing.T) {
	fns := rustFuncDefs(t, `
table! {
    static HANDLERS: [(&str, fn(&str) -> bool); 2] = [
        ("a", is_a),
        ("b", is_b),
    ];
    fn is_a(s: &str) -> bool { s == "a" }
    fn is_b(s: &str) -> bool { s == "b" }
}
`)
	for _, name := range []string{"is_a", "is_b"} {
		if _, ok := fns[name]; !ok {
			t.Fatalf("function %q was not lowered; functions = %v", name, rustFuncNames(fns))
		}
	}
	if len(fns) != 2 {
		t.Fatalf("expected exactly 2 functions, got %v", rustFuncNames(fns))
	}
}

// A macro inside an impl block still declares that impl's methods, and what it
// declares has to lower as the same method the impl spells directly.
func TestRustMacroItemPositionInImplMatchesDirectDeclaration(t *testing.T) {
	direct := rustFuncDefs(t, `
impl Handler {
    pub(crate) fn handle(&self, req: &Request) -> Response {
        decode(req)
    }
}
`)
	wrapped := rustFuncDefs(t, `
impl Handler {
    accessor! {
        pub(crate) fn handle(&self, req: &Request) -> Response {
            decode(req)
        }
    }
}
`)
	in, ok := wrapped["handle"]
	if !ok {
		t.Fatalf("impl method inside a macro was not lowered; functions = %v", rustFuncNames(wrapped))
	}
	if _, ok := direct["handle"]; !ok {
		t.Fatal("control: the directly-declared method did not lower")
	}
	if in.Exported != direct["handle"].Exported || !in.Exported {
		t.Fatalf("visibility differed: wrapped=%v direct=%v", in.Exported, direct["handle"].Exported)
	}
	if got, want := joinParams(in.Params), joinParams(direct["handle"].Params); got != want {
		t.Fatalf("params differed: wrapped=%q direct=%q", got, want)
	}
	if !rustCallsPath(in, "decode") {
		t.Fatalf("handle lost its call to decode; body=%#v", in.Body)
	}
}

func joinParams(params []string) string { return strings.Join(params, ",") }

func rustCallsPath(fn nir.FuncDef, path string) bool {
	for _, got := range rustFnCalls(fn) {
		if got == path {
			return true
		}
	}
	return false
}

func rustFuncNames(fns map[string]nir.FuncDef) []string {
	var out []string
	for name := range fns {
		out = append(out, name)
	}
	return out
}

// The grammar CVE-2026-46689 lived in, at the revision that recursed without a
// budget: parse calls itself from inside its own precedence table, and no rule
// anywhere mentions a depth.
const rustPegUnbudgetedSrc = `
peg::parser! {
    grammar scimfilter() for str {
        pub rule parse() -> ScimFilter = precedence!{
            a:(@) separator()+ "or" separator()+ b:@ {
                ScimFilter::Or(Box::new(a), Box::new(b))
            }
            --
            "not" separator()+ "(" e:parse() ")" {
                ScimFilter::Not(Box::new(e))
            }
            --
            "(" e:parse() ")" { e }
        }
    }
}
`

// The same grammar after the fix: the recursion still exists, but it runs
// parse -> parse_depth -> parse_inner -> parse_depth and every turn of it pays
// into a max_depth the action checks before recursing.
const rustPegBudgetedSrc = `
peg::parser! {
    grammar scimfilter() for str {
        pub rule parse() -> ScimFilter =
            f:parse_depth(SCIM_FILTER_MAX_DEPTH) { f }

        pub(crate) rule parse_depth(max_depth: usize) -> ScimFilter =
            a:parse_inner(max_depth.saturating_sub(1)) {?
                if max_depth == 0 { Err("too deeply nested") } else { Ok(a) }
            }

        rule parse_inner(max_depth: usize) -> ScimFilter = precedence!{
            "not" separator()+ "(" e:parse_depth(max_depth) ")" {
                ScimFilter::Not(Box::new(e))
            }
            --
            "(" e:parse_depth(max_depth) ")" { e }
        }
    }
}
`

// A reference followed by a block -- no `=` between them -- is a call with a
// body, not a declaration, and the `=` is the only thing that tells the two
// apart at token level.
func TestRustMacroItemPositionIgnoresBlockCalls(t *testing.T) {
	fns := rustFuncDefs(t, `
bench! {
    measure(cases) {
        run(cases)
    }
}
`)
	if _, ok := fns["measure"]; ok {
		t.Fatalf("a call with a block lowered as a declaration: %v", rustFuncNames(fns))
	}
}

// The unbudgeted revision has to state its recursion: parse calls parse, with
// no depth-carrying rule to carry it instead.
func TestRustMacroItemPositionKeepsUnbudgetedRecursion(t *testing.T) {
	fns := rustFuncDefs(t, rustPegUnbudgetedSrc)
	parse, ok := fns["parse"]
	if !ok {
		t.Fatalf("the grammar's parse rule was not lowered; functions = %v", rustFuncNames(fns))
	}
	if !parse.Exported {
		t.Fatal("pub rule parse lowered as unexported")
	}
	if !rustCallsPath(parse, "parse") {
		t.Fatalf("parse lost its self-recursion; calls = %v", rustFnCalls(parse))
	}
	for _, name := range []string{"parse_depth", "parse_inner"} {
		if _, ok := fns[name]; ok {
			t.Fatalf("revision with no depth rule lowered one: %v", rustFuncNames(fns))
		}
	}
}

// The budgeted revision has to state the budget instead: the three rules
// lower with their parameters, the recursion runs through parse_depth, and
// the check on max_depth -- not a string, a comparison -- lowers with it.
func TestRustMacroItemPositionLowersBudgetedRecursion(t *testing.T) {
	fns := rustFuncDefs(t, rustPegBudgetedSrc)
	for _, name := range []string{"parse", "parse_depth", "parse_inner"} {
		if _, ok := fns[name]; !ok {
			t.Fatalf("rule %q was not lowered; functions = %v", name, rustFuncNames(fns))
		}
	}
	if got := fns["parse_depth"].Params; len(got) != 1 || got[0] != "max_depth" {
		t.Fatalf("parse_depth params = %v, want [max_depth]", got)
	}
	if got := fns["parse_inner"].Params; len(got) != 1 || got[0] != "max_depth" {
		t.Fatalf("parse_inner params = %v, want [max_depth]", got)
	}
	if !fns["parse_depth"].Exported || fns["parse_inner"].Exported {
		t.Fatalf("visibility differed: parse_depth=%v parse_inner=%v",
			fns["parse_depth"].Exported, fns["parse_inner"].Exported)
	}
	if !rustCallsPath(fns["parse"], "parse_depth") {
		t.Fatalf("parse does not call parse_depth; calls = %v", rustFnCalls(fns["parse"]))
	}
	if !rustCallsPath(fns["parse_depth"], "parse_inner") {
		t.Fatalf("parse_depth does not call parse_inner; calls = %v", rustFnCalls(fns["parse_depth"]))
	}
	if !rustCallsPath(fns["parse_inner"], "parse_depth") {
		t.Fatalf("parse_inner does not call parse_depth; calls = %v", rustFnCalls(fns["parse_inner"]))
	}
	if !rustComparesToZero(fns["parse_depth"]) {
		t.Fatalf("parse_depth lost its max_depth check; body=%#v", fns["parse_depth"].Body)
	}
	if rustComparesToZero(fns["parse"]) {
		t.Fatal("the unbudgeted entry rule grew a depth check it does not have")
	}
}

// rustComparesToZero reports whether a function's body compares some name
// against zero -- the shape a depth budget's check takes, whether the frontend
// stated it as an if or as the conditional expression an action spells.
func rustComparesToZero(fn nir.FuncDef) bool {
	var zero func(e nir.Expr) bool
	zero = func(e nir.Expr) bool {
		switch e := e.(type) {
		case nir.BinOp:
			if e.Op == "==" {
				for _, side := range []nir.Expr{e.Left, e.Right} {
					if c, ok := side.(nir.Const); ok && c.Value == "0" {
						return true
					}
				}
			}
			return zero(e.Left) || zero(e.Right)
		case nir.Seq:
			for _, p := range e.Parts {
				if zero(p) {
					return true
				}
			}
		case nir.Ternary:
			return zero(e.Cond) || zero(e.Then) || zero(e.Else)
		case nir.Unary:
			return zero(e.Operand)
		case nir.Thru:
			return zero(e.Inner)
		case nir.Call:
			for _, a := range e.Args {
				if zero(a) {
					return true
				}
			}
		}
		return false
	}
	for _, st := range rustBodyStmts(fn) {
		var val nir.Expr
		switch s := st.(type) {
		case nir.ExprStmt:
			val = s.Value
		case nir.Assign:
			val = s.Value
		case nir.If:
			val = s.Cond
		}
		if val != nil && zero(val) {
			return true
		}
	}
	return false
}

// A macro-declared function is parsed against its own snippet buffer, so the
// converter lowering it must never inherit parent-file sibling AST nodes (whose
// byte offsets point into the full file, past the end of the snippet) or share
// the parent's calleeFacts memoisation map.
func TestRustMacroItemDoesNotLeakParentSiblingsOrPoisonCalleeFacts(t *testing.T) {
	padding := strings.Repeat("// padding line pushing beta's byte offsets well past the macro snippet length\n", 40)
	src := `fn early(y: &str) { verify_early(y); }

wrapping! {
    fn alpha(x: &str) {
        early(x);
        beta(x);
    }
}
` + padding + `
fn caller(x: &str) {
    early(x);
    beta(x);
}

fn beta(y: &str) {
    verify_target(y);
}
`
	fns := rustFuncDefs(t, src)
	for _, name := range []string{"early", "alpha", "caller", "beta"} {
		if _, ok := fns[name]; !ok {
			t.Fatalf("expected function %q to lower, got %v", name, rustFuncNames(fns))
		}
	}
	if !rustCallsPath(fns["alpha"], "beta") {
		t.Fatalf("alpha lost its call to beta; calls = %v", rustFnCalls(fns["alpha"]))
	}
	callerTokens := rustFnContextArgs(fns["caller"])
	for _, want := range []string{"callee:call=verify_early", "callee:call=verify_target"} {
		if !slices.Contains(callerTokens, want) {
			t.Fatalf("caller lost delegated callee fact %q (calleeFacts poisoned?); tokens=%q", want, callerTokens)
		}
	}
	for _, tok := range rustFnContextArgs(fns["alpha"]) {
		if strings.HasPrefix(tok, "callee:") {
			t.Fatalf("macro-declared alpha unexpectedly carried parent-file delegated fact %q", tok)
		}
	}
}

// rustFnContextArgs returns the string arguments of the analysis.function.context
// call emitted in fn's body.
func rustFnContextArgs(fn nir.FuncDef) []string {
	var out []string
	for _, st := range fn.Body {
		es, ok := st.(nir.ExprStmt)
		if !ok {
			continue
		}
		call, ok := es.Value.(nir.Call)
		if !ok || call.Path != "analysis.function.context" {
			continue
		}
		for _, arg := range call.Args {
			if c, ok := arg.(nir.Const); ok {
				out = append(out, c.Value)
			}
		}
	}
	return out
}

// Match scrutinee locals (__vyql_matchN) are file-scoped, so lowering macro
// snippets must advance the file's matchSubjects counter rather than copying
// it by value and minting colliding local names across snippets and outer code.
func TestRustMacroItemMatchSubjectsStayUniqueAcrossFile(t *testing.T) {
	src := `
fn before(v: Option<i32>) -> i32 {
    match v {
        Some(n) => n,
        None => 0,
    }
}

wrapping! {
    fn inside_a(v: Option<i32>) -> i32 {
        match v {
            Some(n) => n,
            None => 0,
        }
    }

    fn inside_b(v: Option<i32>) -> i32 {
        match v {
            Some(n) => n,
            None => 0,
        }
    }
}

fn after(v: Option<i32>) -> i32 {
    match v {
        Some(n) => n,
        None => 0,
    }
}
`
	fns := rustFuncDefs(t, src)
	seen := map[string]string{}
	for _, name := range []string{"before", "inside_a", "inside_b", "after"} {
		fn, ok := fns[name]
		if !ok {
			t.Fatalf("expected function %q to lower, got %v", name, rustFuncNames(fns))
		}
		var matches []string
		for _, st := range rustBodyStmts(fn) {
			sw, ok := st.(nir.Switch)
			if !ok {
				continue
			}
			if nm, ok := sw.Subject.(nir.Name); ok && strings.HasPrefix(nm.ID, "__vyql_match") {
				matches = append(matches, nm.ID)
			}
		}
		if len(matches) != 1 {
			t.Fatalf("function %q: expected 1 __vyql_match subject, got %v", name, matches)
		}
		if prev, dup := seen[matches[0]]; dup {
			t.Fatalf("match subject %q collided between %q and %q", matches[0], prev, name)
		}
		seen[matches[0]] = name
	}
}
