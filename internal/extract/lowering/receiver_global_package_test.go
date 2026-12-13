package lowering

import (
	"fmt"
	"testing"

	"github.com/vyprai/vyql/internal/extract/nir"
	"github.com/vyprai/vyql/internal/usg"
)

// The modules these tests share: the imports the caller names, the top-level writes it lists,
// and a load(request) whose body calls fernet.decrypt(request). The question each case asks is
// what recv_package that call carries — the prop a package-gated binding reads to tell a call
// into its package from a call that only shares the method name.
func globalPkgProg(file string, imports []nir.Import, writes []nir.Stmt) nir.Program {
	callLoc := file + ":5"
	return nir.Program{Modules: []nir.Module{{
		Key:     file,
		File:    file,
		Imports: imports,
		Body: append(writes, nir.FuncDef{
			Name:   "load",
			Loc:    file + ":4",
			Params: []string{"request"},
			Body: []nir.Stmt{nir.ExprStmt{Value: nir.Call{
				Callee: nir.Attr{Base: nir.Name{ID: "fernet", Loc: callLoc}, Attr: "decrypt", Path: "fernet.decrypt", Loc: callLoc},
				Args:   []nir.Expr{nir.Name{ID: "request", Loc: callLoc}},
				Path:   "fernet.decrypt", Method: "decrypt", Loc: callLoc,
			}}},
		}),
	}}}
}

// globalPkgWrite is one top-level write, `name = Callee(arg)`, at line.
func globalPkgWrite(name, callee, file string, line int) nir.Stmt {
	loc := fmt.Sprintf("%s:%d", file, line)
	return nir.Assign{Targets: []string{name}, Value: nir.Call{
		Callee: nir.Name{ID: callee, Loc: loc}, Path: callee, Method: callee, Loc: loc,
	}}
}

// globalPkgRecvPackage is the recv_package of the one fernet.decrypt call, "" when the call
// carries none.
func globalPkgRecvPackage(t *testing.T, g usg.Store) string {
	t.Helper()
	id := findNodeID(t, g, "code.Call", "callee_path", "fernet.decrypt")
	n, ok, err := g.GetNode(id)
	if err != nil || !ok {
		t.Fatalf("the fernet.decrypt call disappeared from the graph")
	}
	return n.Prop("recv_package")
}

// A module-level variable built from a from-imported symbol carries that import's package on
// every call made through it. `fernet` is the module's own variable, bound by no import, so
// the import table has nothing at `fernet.decrypt`'s root — and a call of no package is the
// state a package-gated binding's scope check treats as possibly-its-own, which is how a
// binding gated on rsa came to label any `decrypt` a module happens to perform. The variable
// was built from `Fernet`, and Fernet is an import, so the call is on cryptography.
func TestPythonGlobalBuiltFromAnImportCarriesThatImportsPackage(t *testing.T) {
	const file = "app.py"
	g, err := Lower(globalPkgProg(file,
		[]nir.Import{{Local: "Fernet", Module: "cryptography.fernet", Symbol: "Fernet"}},
		[]nir.Stmt{globalPkgWrite("fernet", "Fernet", file, 2)},
	), true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if got := globalPkgRecvPackage(t, g); got != "cryptography" {
		t.Fatalf("fernet.decrypt carries recv_package=%q, want %q: the module's own variable was built from an import whose package its calls no longer speak for", got, "cryptography")
	}
}

// The all-writes-agree discipline: a variable written from two imports of different packages
// may hold either at the read, so it speaks for neither.
func TestPythonGlobalRebuiltFromAnotherPackageLosesItsPackage(t *testing.T) {
	const file = "app.py"
	g, err := Lower(globalPkgProg(file,
		[]nir.Import{
			{Local: "Fernet", Module: "cryptography.fernet", Symbol: "Fernet"},
			{Local: "SecretBox", Module: "nacl.secret", Symbol: "SecretBox"},
		},
		[]nir.Stmt{
			globalPkgWrite("fernet", "Fernet", file, 2),
			globalPkgWrite("fernet", "SecretBox", file, 3),
		},
	), true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if got := globalPkgRecvPackage(t, g); got != "" {
		t.Fatalf("fernet.decrypt carries recv_package=%q after a second write from another package, want none: at the read the variable may hold either", got)
	}
}

// A write rooted at nothing the import table names votes, and votes nothing: the variable is
// attributed only by what it was built from, not by existing.
func TestPythonGlobalBuiltFromNothingImportedStaysUnattributed(t *testing.T) {
	const file = "app.py"
	g, err := Lower(globalPkgProg(file,
		[]nir.Import{{Local: "Fernet", Module: "cryptography.fernet", Symbol: "Fernet"}},
		[]nir.Stmt{globalPkgWrite("fernet", "build", file, 2)},
	), true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if got := globalPkgRecvPackage(t, g); got != "" {
		t.Fatalf("fernet.decrypt carries recv_package=%q from a variable no import built, want none", got)
	}
}

// Python is the only technology collected (see receiver_global_package.go): the same shape in
// another language's module names nothing, even when its import table would answer.
func TestPythonGlobalPackageRootsIsPythonOnly(t *testing.T) {
	const file = "app.js"
	g, err := Lower(globalPkgProg(file,
		[]nir.Import{{Local: "Fernet", Module: "cryptography/fernet", Symbol: "Fernet"}},
		[]nir.Stmt{globalPkgWrite("fernet", "Fernet", file, 2)},
	), true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if got := globalPkgRecvPackage(t, g); got != "" {
		t.Fatalf("fernet.decrypt carries recv_package=%q in a non-Python module, want none", got)
	}
}
