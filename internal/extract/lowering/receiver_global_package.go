// Receiver packages read off a module-level variable. The lowerer stamps `recv_package` on a
// method call so a binding gated on a package can tell a call into that package from a call
// that only shares its method name, and receiver_package.go answers that question from the
// import table alone — which is the whole answer for `yaml.load(x)` and none of it for the
// receiver a module builds itself and then calls through.
//
// Python writes that receiver at module scope as a matter of course:
//
//	from cryptography.fernet import Fernet
//	fernet = Fernet(key)
//	…
//	def load(request):
//	    fernet.decrypt(cookie.encode(), ttl=ttl)
//
// `fernet` is this module's own variable, bound by no import, so the import table has nothing
// at `fernet.decrypt`'s root and the call read as a receiver of no package — the state
// receiverScopeSatisfied treats as "nothing says it is foreign", which is what let a binding
// gated on `rsa` label this `decrypt` as rsa's deserialization. The variable was built from
// `Fernet`, and `Fernet` IS an import, so the package that import belongs to is the package
// the call is on. collectGlobalPackageRoots records exactly that, under the all-writes-agree
// discipline the module-global type table applies: one top-level write not rooted at an
// import, or two rooted at different packages, leaves the variable unattributed, because at
// the read it may hold any of them.
//
// Python is the only technology collected. The table costs a walk of the module's own
// top-level statements, which is free here (the body is in hand before it lowers), but the
// answer moves which package-gated bindings fire in every language it was recorded for, and
// no other language's gap asked for it — the same line module_global_type.go draws around the
// constructor-type table.

package lowering

import (
	"strings"

	"github.com/vyprai/vyql/internal/extract/nir"
)

// collectGlobalPackageRoots records the package each of body's top-level variables was built
// from, keyed by this module's namespace: a module-level variable is file-scoped, so another
// file's same-named variable is not this one's. It runs from lowerModuleBody, before any of
// the module's own bodies lower, so a call ahead of the assignment in source order is
// attributed too.
func (l *lowerer) collectGlobalPackageRoots(body nir.Module) {
	if moduleTech(body.File) != "python" {
		return
	}
	table := l.importTables[l.curModule]
	if len(table) == 0 {
		return
	}
	for _, s := range body.Body {
		st, ok := s.(nir.Assign)
		if !ok || len(st.Targets) != 1 || st.Value == nil {
			continue
		}
		name := st.Targets[0]
		if name == "" || strings.ContainsAny(name, ".[") {
			continue
		}
		pkg := resolveReceiverPackage(importedRoot(st.Value), table)
		noteGlobalPkgVote(l.globalPkgRoots, globalCtorKey(l.curNS, name), pkg)
	}
}

// noteGlobalPkgVote folds one write's package into a variable's entry. The first write
// records what it was built from — "" when it was built from nothing the import table names —
// and a later write that disagrees, in either direction, leaves the variable unattributed.
func noteGlobalPkgVote(table map[string]string, key, pkg string) {
	cur, seen := table[key]
	if !seen {
		table[key] = pkg
		return
	}
	if cur != pkg {
		table[key] = ""
	}
}

// importedRoot is the dotted path a value's own construction is spelled under: the callee of
// a call, or the name itself when the assignment aliases one. Anything else — a literal, a
// parameter, a computation — names no import and yields "".
func importedRoot(e nir.Expr) string {
	switch v := e.(type) {
	case nir.Name:
		return v.ID
	case nir.Call:
		if v.Path != "" {
			return v.Path
		}
		if nm, ok := v.Callee.(nir.Name); ok {
			return nm.ID
		}
	}
	return ""
}

// receiverGlobalPackage answers resolveReceiverPackage's question for a receiver the import
// table does not name: the package the module-level variable it roots at was built from (see
// receiver_global_package.go). "" when the root is not one of this module's variables or was
// built from nothing imported.
func (l *lowerer) receiverGlobalPackage(calleePath string) string {
	if len(l.globalPkgRoots) == 0 || calleePath == "" {
		return ""
	}
	root := calleePath
	if i := strings.IndexByte(root, '.'); i > 0 {
		root = root[:i]
	}
	return l.globalPkgRoots[globalCtorKey(l.curNS, root)]
}
