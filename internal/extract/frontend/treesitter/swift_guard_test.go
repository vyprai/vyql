package treesitter_test

import (
	"os"
	"path/filepath"
	"strings"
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

// swiftInArm reports whether the one call named by callee was lowered inside the arm of the
// nearest enclosing branch named arm ("t" or "e") — the region is what tells a rule which
// branch a check or a sink sat in, so it is the observable half of how a statement's arms
// were built.
func swiftInArm(t *testing.T, g usg.Store, callee, arm string) bool {
	t.Helper()
	id := swiftOneNode(t, g, "code.Call", "callee_path", callee)
	n, ok, err := g.GetNode(id)
	if err != nil || !ok {
		t.Fatalf("call %s vanished", callee)
	}
	seg := n.Region[strings.LastIndex(n.Region, "/")+1:]
	return strings.HasPrefix(seg, "if") && strings.HasSuffix(seg, "."+arm)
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

// A guard's only block is its else, and that block is the FAILURE arm — the arm that runs
// when the condition list does not hold. The bindings the fall-through reads are the taken
// arm instead, so the two sit in opposite regions from an if's bodies, and a rule that asks
// which branch a call sat in gets the truth rather than the mirror image.
func TestSwiftGuardElseBlockIsTheFailureArm(t *testing.T) {
	g := swiftLower(t, `func handler(request: RouterRequest) {
    guard let path = request.parameter("file") else {
        respond(error)
        return
    }
    sendFile(path)
}`)
	if !swiftInArm(t, g, "request.parameter", "t") {
		t.Fatalf("a guard binding's subject was lowered outside the taken arm")
	}
	if !swiftInArm(t, g, "respond", "e") {
		t.Fatalf("a guard's else block was lowered outside the failure arm")
	}
	// the fall-through is the guard's taken arm continuing: it stays in the
	// enclosing region, not inside either one
	if swiftInArm(t, g, "sendFile", "t") || swiftInArm(t, g, "sendFile", "e") {
		t.Fatalf("the code after a guard was lowered inside the guard's branches")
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

// Because the else block is the failure arm and the condition list is the branch's
// condition, an exit written in that block is an exit taken because the condition FAILED:
// the Exit marker carries the condition as its guard, in the failure arm's region. That is
// what lets a solver tell an early return that abandons the flow from one that ends the
// function outright, and it is lost both when the condition is dropped (no guard to carry)
// and when the block is lowered as the taken arm.
func TestSwiftGuardExitCarriesTheFailedCondition(t *testing.T) {
	g := swiftLower(t, `func handler(input: String) {
    guard validator.allows(input) else {
        throw Reject()
    }
    proceed(input)
}`)
	cond := swiftOneNode(t, g, "code.Call", "callee_path", "validator.allows")
	ids, err := g.NodesOfType("code.Exit")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		n, ok, err := g.GetNode(id)
		if err != nil || !ok {
			t.Fatal(err)
		}
		seg := n.Region[strings.LastIndex(n.Region, "/")+1:]
		if !strings.HasSuffix(seg, ".e") {
			t.Fatalf("a guard's else-block exit was recorded in %s, not the failure arm", n.Region)
		}
		if n.Prop(usg.ExitGuardProp) != cond {
			t.Fatalf("a guard's else-block exit carries guard %q, not the condition %s", n.Prop(usg.ExitGuardProp), cond)
		}
		return
	}
	t.Fatalf("no Exit marker was recorded for the guard's else block")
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
