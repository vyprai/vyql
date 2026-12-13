package bindings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// The two revisions of nanoid's draw are identical on the taint path: the fix's
// `fillPool((size -= 0))` still carries the caller's value to the pool. What
// separates them is only that the fix collapses the count to one numeric read,
// and the JavaScript frontend records that as an `augassign:` token in the
// function's own context -- so a binding that names the reduction separates
// the revisions, and one that cannot leaves both unlabelled or both flagged.
//
// The binding is written against the context the frontend really produces for
// the draw, because the anchor decides whether it separates anything: the draw
// itself calls `fillPool`, and it is `fillPool` that calls `crypto.randomFillSync`
// -- reachable from the draw as a `callee:` fact one hop out, not as the draw's
// own call. Anchored on `callPath contains "crypto.randomFillSync"` the binding
// lands on `fillPool`, whose body is the same in both revisions and which never
// carries the coercion, so it reports both revisions or neither and the fix is
// invisible.

const augAssignBindingSource = `
module bindings.javascript.test;

binding uncoercedDraw {
  query pattern presenceNode where node.scope == "function" and node.context.language == "javascript" and node.context.callPath contains "fillPool" and node.context.calleeCallPath contains "crypto.randomFillSync" and not (node.context.augAssign contains "-=0")
  emit issue custom.PoolCountUncoerced at node
}
`

// jsPoolFunctionContextNode lays out the draw's context the way the frontend
// does: its own call to the pool helper, the helper's randomFillSync one hop
// out, and whatever augmented assignments its own body performs.
func jsPoolFunctionContextNode(id, loc, name string, augTokens ...string) usg.Node {
	tokens := []string{
		"lang=javascript\x00name=" + name,
		"call_path:fillPool",
		"call_path:pool.subarray",
		"callee:call_path=crypto.randomFillSync",
		"callee:call=randomFillSync",
	}
	for _, tok := range augTokens {
		tokens = append(tokens, "augassign:"+tok)
	}
	return usg.Node{ID: id, Type: "code.Call", Props: map[string]string{
		"loc":         loc,
		"callee_path": "analysis.function.context",
		"method":      "context",
		"str_args":    strings.Join(tokens, "\x00"),
	}}
}

func TestPresenceAugAssignTokenSeparatesCoercedDraw(t *testing.T) {
	sets, err := compileV2BindingsForTest(augAssignBindingSource)
	if err != nil {
		t.Fatalf("compile augmented assignment binding: %v", err)
	}
	spec := specFromBindingSet(firstBindingSet(t, sets))

	store := usg.NewInMemStore()
	// The bare draw hands the count on as it arrived; the fixed draw is the same
	// body with `size -= 0` at the boundary, and a third function coercing a
	// different variable still counts as coerced.
	store.AddNode(jsPoolFunctionContextNode("bare", "index.js:20", "random"))
	store.AddNode(jsPoolFunctionContextNode("coerced", "index.js:26", "nanoid", "size-=0"))
	store.AddNode(jsPoolFunctionContextNode("coercedMember", "index.js:34", "draw", "bytes-=0"))

	got := spec.presenceApplicator().Apply(store)
	if len(got) != 1 || got[0].NodeID != "bare" || got[0].Concept != "custom.PoolCountUncoerced" {
		t.Fatalf("augmented assignment token did not separate the bare draw from the coerced ones: %+v", got)
	}
}

// jsAugAssignPoolSource is nanoid's own pool code, so the test asserts against
// the token layout the frontend produces for the real revisions rather than a
// layout hand-written to satisfy the matcher.
const jsAugAssignPoolPreamble = `let crypto = require('crypto')

const POOL_SIZE_MULTIPLIER = 128
let pool, poolOffset

let fillPool = bytes => {
  if (!pool || pool.length < bytes) {
    pool = Buffer.allocUnsafe(bytes * POOL_SIZE_MULTIPLIER)
    crypto.randomFillSync(pool)
    poolOffset = 0
  } else if (poolOffset + bytes > pool.length) {
    crypto.randomFillSync(pool)
    poolOffset = 0
  }
  poolOffset += bytes
}
`

const jsAugAssignBareDraw = `let random = bytes => {
  fillPool(bytes)
  return pool.subarray(poolOffset - bytes, poolOffset)
}

let nanoid = (size = 21) => {
  fillPool(size)
  let id = ''
  for (let i = poolOffset - size; i < poolOffset; i++) {
    id += urlAlphabet[pool[i] & 63]
  }
  return id
}
`

const jsAugAssignCoercedDraw = `let random = bytes => {
  fillPool((bytes -= 0))
  return pool.subarray(poolOffset - bytes, poolOffset)
}

let nanoid = (size = 21) => {
  fillPool((size -= 0))
  let id = ''
  for (let i = poolOffset - size; i < poolOffset; i++) {
    id += urlAlphabet[pool[i] & 63]
  }
  return id
}
`

func TestPresenceAugAssignSeparatesTheDrawnRevisions(t *testing.T) {
	sets, err := compileV2BindingsForTest(augAssignBindingSource)
	if err != nil {
		t.Fatalf("compile augmented assignment binding: %v", err)
	}
	spec := specFromBindingSet(firstBindingSet(t, sets))

	dir := t.TempDir()
	bare := filepath.Join(dir, "bare.js")
	coerced := filepath.Join(dir, "coerced.js")
	if err := os.WriteFile(bare, []byte(jsAugAssignPoolPreamble+jsAugAssignBareDraw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coerced, []byte(jsAugAssignPoolPreamble+jsAugAssignCoercedDraw), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{bare, coerced}, dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := store.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]usg.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}

	// The function each label landed on, and the file it came from.
	type hit struct{ fn, file string }
	var labelled []hit
	for _, m := range spec.presenceApplicator().Apply(store) {
		n := byID[m.NodeID]
		if n.Prop("callee_path") != "analysis.function.context" {
			t.Fatalf("label landed on %q, not a function context", n.Prop("callee_path"))
		}
		fn := ""
		for _, tok := range strings.Split(n.Prop("str_args"), "\x00") {
			if name, ok := strings.CutPrefix(tok, "name="); ok {
				fn = name
			}
		}
		labelled = append(labelled, hit{fn, n.Prop("loc")})
	}
	got := map[string]string{}
	for _, h := range labelled {
		file := "bare"
		if strings.Contains(h.file, "coerced.js") {
			file = "coerced"
		}
		got[file+":"+h.fn] = file
	}
	// The bare revision's two draws report; the fixed revision's do not, and
	// `fillPool` -- identical in both revisions, and the function that actually
	// touches the random source -- stays unlabelled either way.
	for _, want := range []string{"bare:random", "bare:nanoid"} {
		if got[want] != "bare" {
			t.Fatalf("the bare draw was not labelled: %v", got)
		}
	}
	for _, wrong := range []string{"coerced:random", "coerced:nanoid", "bare:fillPool", "coerced:fillPool"} {
		if _, ok := got[wrong]; ok {
			t.Fatalf("unexpected label: %v", got)
		}
	}
}
