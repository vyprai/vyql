package treesitter_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// swiftLower lowers one Swift file into a graph.
func swiftLower(t *testing.T, src string) usg.Store {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "Handler.swift")
	if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractSwift([]string{file}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

// swiftOneNode returns the id of the one node of typ carrying key=val, failing when there
// is none or several — several would make the question ambiguous.
func swiftOneNode(t *testing.T, g usg.Store, typ, key, val string) string {
	t.Helper()
	ids, err := g.NodesOfType(typ)
	if err != nil {
		t.Fatal(err)
	}
	var found string
	for _, id := range ids {
		n, ok, err := g.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		if ok && n.Prop(key) == val {
			if found != "" {
				t.Fatalf("more than one %s carries %s=%s", typ, key, val)
			}
			found = id
		}
	}
	if found == "" {
		t.Fatalf("no %s carries %s=%s", typ, key, val)
	}
	return found
}

// swiftCallArg returns the one argument-slot node of the call whose callee path is callee,
// failing when the call or its argument slot is missing.
func swiftCallArg(t *testing.T, g usg.Store, callee string) string {
	t.Helper()
	call := swiftOneNode(t, g, "code.Call", "callee_path", callee)
	ins, err := g.InEdges(call, "FLOWS")
	if err != nil {
		t.Fatal(err)
	}
	var arg string
	for _, ed := range ins {
		src, ok, err := g.GetNode(ed.Src)
		if err != nil || !ok {
			t.Fatalf("call %s has an edge from a missing node", callee)
		}
		if src.Type == "code.Arg" {
			if arg != "" {
				t.Fatalf("call %s has several argument slots", callee)
			}
			arg = src.ID
		}
	}
	if arg == "" {
		t.Fatalf("call %s has no argument slot", callee)
	}
	return arg
}

// swiftFlows reports whether BFS over FLOWS carries src to dst.
func swiftFlows(t *testing.T, g usg.Store, src, dst string) bool {
	t.Helper()
	reach, err := usg.BFS(g, src, "FLOWS", 40)
	if err != nil {
		t.Fatal(err)
	}
	return reach[dst]
}

// A guard's `let x = EXPR` condition is a binding, not a test: x receives EXPR when the
// guard is satisfied, which is the fall-through — the code after the else block. The
// frontend used to lower no part of a guard's condition list, so EXPR produced no node
// at all: a source read in the binding was invisible, and the fall-through read an
// unbound x. (Rank 2306, the Kitura static-file traversal, is blocked on exactly this.)
func TestSwiftGuardLetBindsTheSubjectTheFallThroughReads(t *testing.T) {
	g := swiftLower(t, `func handler(request: RouterRequest) {
    guard let path = request.parameter("file") else {
        respond(error)
        return
    }
    sendFile(path)
}`)
	// the else block was lowered before and must survive the change: it is the
	// one part of a guard the old code handled
	swiftOneNode(t, g, "code.Call", "callee_path", "respond")
	src := swiftOneNode(t, g, "code.Call", "callee_path", "request.parameter")
	if !swiftFlows(t, g, src, swiftCallArg(t, g, "sendFile")) {
		t.Fatalf("guard let path = request.parameter(…) did not carry the subject to the fall-through read of path")
	}
}

// A guard with a plain condition still has to lower that condition: the call in it is a
// source or sink like any other, and it is also what the branch's guard observations ride
// on. Before the fix the condition was dropped outright because only if_statement was
// allowed to produce one.
func TestSwiftGuardPlainConditionBecomesTheBranchCondition(t *testing.T) {
	g := swiftLower(t, `func handler(input: String) {
    guard validator.allows(input) else {
        throw Reject()
    }
    proceed(input)
}`)
	swiftOneNode(t, g, "code.Call", "callee_path", "validator.allows")
}

// A condition list mixes bindings and tests (`guard let u = e, check(u) != nil else`):
// every item is evaluated left to right before the else runs, so every item's expression
// must appear in the graph — the binding feeds the fall-through, the test joins onto the
// branch condition.
func TestSwiftGuardConditionListLowersEveryItem(t *testing.T) {
	g := swiftLower(t, `func fixup(webView: WKWebView) {
    guard let urlString = webView.url?.absoluteString,
          URIFixup.getURL(urlString) != nil else {
        stop()
        return
    }
    load(urlString)
}`)
	swiftOneNode(t, g, "code.Call", "callee_path", "URIFixup.getURL")
	src := swiftOneNode(t, g, "code.Attr", "callee_path", "webView.url")
	if !swiftFlows(t, g, src, swiftCallArg(t, g, "load")) {
		t.Fatalf("guard let urlString = webView.url?.absoluteString did not carry the subject to the fall-through read of urlString")
	}
}
