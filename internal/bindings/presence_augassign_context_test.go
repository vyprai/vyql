package bindings

import (
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/usg"
)

// The two revisions of nanoid's draw are identical on the taint path: the fix's
// `fillPool((size -= 0))` still carries the caller's value to the pool. What
// separates them is only that the fix collapses the count to one numeric read,
// and the JavaScript frontend records that as an `augassign:` token in the
// function's own context -- so a binding that names the reduction separates
// the revisions, and one that cannot leaves both unlabelled or both flagged.

const augAssignBindingSource = `
module bindings.javascript.test;

binding uncoercedDraw {
  query pattern presenceNode where node.scope == "function" and node.context.language == "javascript" and node.context.callPath contains "crypto.randomFillSync" and not (node.context.augAssign contains "-=0")
  emit issue custom.PoolCountUncoerced at node
}
`

func jsPoolFunctionContextNode(id, loc, name string, augTokens ...string) usg.Node {
	tokens := []string{
		"lang=javascript\x00name=" + name,
		"call_path:crypto.randomFillSync",
		"call_path:Buffer.allocUnsafe",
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
	// The bare draw advances the pool offset but never coerces the count; the
	// fixed draw is the same body with `size -= 0` at the boundary, and a third
	// function coercing a different spelling still counts as coerced.
	store.AddNode(jsPoolFunctionContextNode("bare", "index.js:8", "fillPool", "poolOffset+=bytes"))
	store.AddNode(jsPoolFunctionContextNode("coerced", "index.js:26", "nanoid", "poolOffset+=bytes", "size-=0"))
	store.AddNode(jsPoolFunctionContextNode("coercedMember", "index.js:34", "draw", "poolOffset+=bytes", "bytes-=0"))

	got := spec.presenceApplicator().Apply(store)
	if len(got) != 1 || got[0].NodeID != "bare" || got[0].Concept != "custom.PoolCountUncoerced" {
		t.Fatalf("augmented assignment token did not separate the bare draw from the coerced ones: %+v", got)
	}
}
