package treesitter_test

import (
	"testing"
)

// TestJavaThrowLowersTheThrownCall: `throw new E(arg)` constructs the exception the
// statement throws, so the constructor call is a real graph node a binding can label.
// Without a throw_statement case the whole statement lowers to nothing — no call node,
// no argument slot, and nothing for taint to reach.
func TestJavaThrowLowersTheThrownCall(t *testing.T) {
	g := javaLower(t, `class Handler {
  void handler(String tainted) {
    throw new ServletException(tainted);
  }
}`)
	if !javaParamReachesCallArg(t, g, "tainted", "ServletException") {
		t.Fatalf("a constructor call inside a throw produced no node taint could reach")
	}
}

// TestJavaThrowLowersTheThrownMethodCall: the thrown value may come from a call that
// builds it (`throw errors.make(tainted)`), which is the shape a binding on that call
// has to reach — the callee is an arbitrary expression, not just a constructor.
func TestJavaThrowLowersTheThrownMethodCall(t *testing.T) {
	g := javaLower(t, `class Handler {
  void handler(String tainted) {
    throw errors.make(tainted);
  }
}`)
	if !javaParamReachesCallArg(t, g, "tainted", "errors.make") {
		t.Fatalf("a method call inside a throw produced no node taint could reach")
	}
}

// TestJavaThrowInBracelessIfMarksTheExit: a guard written as `if (bad) throw …` leaves
// the function, so the branch carries a top-level Exit marker — the fact a later
// `unless dominates coveredBy` needs before the guard can be said to cover what follows
// it. Lowering the throw as a plain ExprStmt would evaluate the call but record no exit.
func TestJavaThrowInBracelessIfMarksTheExit(t *testing.T) {
	g := javaLower(t, `class Handler {
  void handler(String bad) {
    if (bad.isEmpty()) throw new IllegalArgumentException(bad);
    release(bad);
  }
}`)
	exits, err := g.NodesOfType("code.Exit")
	if err != nil {
		t.Fatal(err)
	}
	if len(exits) == 0 {
		t.Fatalf("a throw that leaves an if-branch recorded no Exit marker")
	}
}
