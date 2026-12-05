package treesitter_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/nir"
	"github.com/vyprai/vyql/internal/usg"
)

// A defaulted parameter's initializer is code the function runs, not comment
// material in the signature. CVE-2024-1631 is the shape that makes it matter:
// dfinity/agent-js shipped `public static generate(seed = new Uint8Array(32))`,
// so a caller passing nothing got an all-zero seed, and every identity the
// library generated derived from the same key. Nothing in the graph described
// that — the initializer lowered to no node at all, so no binding could label
// the construction the signature performs.
const defaultParamSrc = `
export function run(key = new Uint8Array(32)) {
  return consume(key)
}

export function main(userInput) {
  return run(userInput)
}
`

// The TypeScript spelling of the same signature, where the grammar wraps the
// default in a required_parameter rather than an assignment_pattern. This is
// the form the vulnerable agent-js source actually takes.
const defaultParamTSSrc = `
export class Ed25519KeyIdentity {
  public static generate(seed = new Uint8Array(32)): Ed25519KeyIdentity {
    return consume(seed)
  }
}
`

// The initializer a defaulted parameter carries lowers into the function's
// graph: the construction the signature spells is a node a binding can reach.
func TestDefaultParameterInitializerIsLowered(t *testing.T) {
	fn, ok := findFuncDef(extractJS(t, "core.js", defaultParamSrc), "run")
	if !ok {
		t.Fatal("run was not extracted")
	}
	if !funcBodyHasCall(fn.Body, "Uint8Array") {
		t.Fatalf("the default parameter's initializer lowered to no node; params=%v body=%#v", fn.Params, fn.Body)
	}
}

// The TypeScript spelling — a required_parameter carrying the initializer in
// its `value` field — lowers the same way. Only the parse shape differs.
func TestDefaultParameterInitializerIsLoweredInTypeScript(t *testing.T) {
	fn, ok := findFuncDef(extractJS(t, "identity.ts", defaultParamTSSrc), "generate")
	if !ok {
		t.Fatal("Ed25519KeyIdentity.generate was not extracted")
	}
	if !funcBodyHasCall(fn.Body, "Uint8Array") {
		t.Fatalf("the TypeScript default parameter's initializer lowered to no node; params=%v body=%#v", fn.Params, fn.Body)
	}
}

// The initializer is one of the values the parameter can hold, and the argument
// a caller does pass is the other: a use of the parameter must be reachable
// from BOTH, because rebinding the parameter to the initializer alone would
// cut the caller's value out of the function.
func TestDefaultParameterMergesInitializerWithCallersArgument(t *testing.T) {
	g := lowerJSFile(t, defaultParamSrc)
	def := soleCallByPath(t, g, "Uint8Array")
	if def == "" {
		t.Fatal("the default parameter's initializer lowered to no node")
	}
	use := callArgOf(g, "consume", 0)
	if use == "" {
		t.Fatal("consume(key) lowered no argument slot")
	}
	if !reaches(t, g, def, use) {
		t.Fatal("the initializer a defaulted parameter carries does not reach a use of that parameter")
	}
	caller := paramOf(g, "main", "userInput")
	if caller == "" {
		t.Fatal("main's parameter never lowered")
	}
	if !reaches(t, g, caller, use) {
		t.Fatal("an argument passed for a defaulted parameter no longer reaches the parameter's uses")
	}
}

// A destructuring pattern carrying a default names no single slot to bind, so
// its initializer is not a value any one parameter can hold. It must lower
// without disturbing the parameters around it.
func TestDefaultedDestructuringParameterStillLowers(t *testing.T) {
	src := `
export function pat(first = new Uint8Array(16), {a, b} = {a: 1, b: 2}) {
  return [first, a, b]
}
`
	fn, ok := findFuncDef(extractJS(t, "core.js", src), "pat")
	if !ok {
		t.Fatal("pat was not extracted")
	}
	if !funcBodyHasCall(fn.Body, "Uint8Array") {
		t.Fatalf("the identifier default lowered to no node; params=%v body=%#v", fn.Params, fn.Body)
	}
	lowered := 0
	for _, st := range fn.Body {
		if s, ok := st.(nir.Assign); ok && len(s.Targets) == 1 && s.Targets[0] == "b" {
			lowered++
		}
	}
	if lowered != 1 {
		t.Fatalf("the destructuring parameter's own binding was disturbed; body=%#v", fn.Body)
	}
}

// The function's context carries the initializer too, not just the body: a
// binding scoped to the function reads node.context.callPath to name what the
// function constructs, and the signature's construction is one of those. A
// context built from the body alone leaves the vulnerable signature
// indistinguishable from one whose parameter arrives already-made.
func TestDefaultParameterInitializerReachesTheFunctionsContext(t *testing.T) {
	got := functionContextTokens(t, "run", "core.js", defaultParamSrc)
	for _, want := range []string{"call_path:Uint8Array", "call:Uint8Array"} {
		if !strings.Contains(got, want) {
			t.Fatalf("the default parameter's initializer is missing from the function context (%q absent); tokens=%q", want, got)
		}
	}

	got = functionContextTokens(t, "generate", "identity.ts", defaultParamTSSrc)
	if !strings.Contains(got, "call_path:Uint8Array") {
		t.Fatalf("the TypeScript default parameter's initializer is missing from the function context; tokens=%q", got)
	}
}

// Only the initializer reaches the context, not the parameter's plain name: a
// defaulted parameter is not a call the function makes, and reading it as one
// would let a binding mistake the signature's shape for its behaviour.
func TestDefaultParameterInitializerAddsNoBodylessContextNoise(t *testing.T) {
	got := functionContextTokens(t, "plain", "plain.js", `
export function plain(untouched = fallback()) {
  return 1
}
`)
	if !strings.Contains(got, "call_path:fallback") {
		t.Fatalf("the initializer's call is missing from the function context; tokens=%q", got)
	}
	if strings.Contains(got, "untouched") {
		t.Fatalf("the defaulted parameter's own name reached the function context; tokens=%q", got)
	}
	// A function with no defaulted parameter keeps exactly the context it had:
	// the initializer route must not widen what the body alone reports.
	withDefault := functionContextTokens(t, "withDefault", "wd.js", `
export function withDefault(a = new Uint8Array(32)) {
  return consume(a)
}
`)
	withoutDefault := functionContextTokens(t, "withoutDefault", "wd.js", `
export function withoutDefault(a) {
  return consume(a)
}
`)
	if withDefault == withoutDefault {
		t.Fatalf("a defaulted parameter changed nothing in the function context; tokens=%q", withDefault)
	}
	if !strings.Contains(withoutDefault, "call_path:consume") {
		t.Fatalf("the body's own call is missing from the function context; tokens=%q", withoutDefault)
	}
}

func extractJS(t *testing.T, name, src string) nir.Program {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{path}, filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// soleCallByPath returns the one call node with a callee path, failing when
// there are several — a test that means to name "the" construction cannot
// tolerate an ambiguous match.
func soleCallByPath(t *testing.T, g usg.Store, path string) string {
	t.Helper()
	ids, err := g.NodesOfType("code.Call")
	if err != nil {
		t.Fatal(err)
	}
	var found string
	for _, id := range ids {
		n, ok, err := g.GetNode(id)
		if err != nil || !ok || n.Prop("callee_path") != path {
			continue
		}
		if found != "" {
			t.Fatalf("more than one call node has callee_path %q", path)
		}
		found = id
	}
	return found
}
