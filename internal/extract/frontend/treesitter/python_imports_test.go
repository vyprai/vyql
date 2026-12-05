package treesitter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vyprai/vyql/internal/extract/nir"
)

// pyImportsOf extracts one Python file's module imports.
func pyImportsOf(t *testing.T, src string) []nir.Import {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "app.py")
	if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractPython([]string{file}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(prog.Modules) != 1 {
		t.Fatalf("extracted %d modules, want 1", len(prog.Modules))
	}
	return prog.Modules[0].Imports
}

// `from a.b import c` binds c and nothing else: neither a nor b becomes a name, so no
// local sharing a module segment's spelling can be read as a library import. The
// module_name node sits among the statement's named children, and the skip has to
// compare node identity — namedChildren and field mint distinct Go nodes for one CST
// node, so a pointer comparison never matched and the module itself was recorded as
// an imported symbol bound to its own last segment.
func TestPythonFromImportBindsOnlyTheImportedSymbols(t *testing.T) {
	imports := pyImportsOf(t, `
from services.user import Profile, Audit as Aud
from utils import helpers
import os.path
from . import sibling
from .models import User
`)
	want := []nir.Import{
		{Local: "Profile", Module: "services.user", Symbol: "Profile"},
		{Local: "Aud", Module: "services.user", Symbol: "Audit"},
		{Local: "helpers", Module: "utils", Symbol: "helpers"},
		{Local: "os", Module: "os.path", IsModule: true},
		{Local: "sibling", Module: ".", Symbol: "sibling"},
		{Local: "User", Module: ".models", Symbol: "User"},
	}
	if len(imports) != len(want) {
		t.Fatalf("got %d imports, want %d: %+v", len(imports), len(want), imports)
	}
	for i, imp := range imports {
		if imp != want[i] {
			t.Fatalf("import %d = %+v, want %+v", i, imp, want[i])
		}
	}
}

// The spelling the gap names: a from-import whose module's last segment is also a
// local's name. `from services.user import Profile` must not put `user` in the import
// table, or the local `user` reads as a library binding and the receiver it roots is
// no longer the project's own value.
func TestPythonFromImportModuleSegmentIsNotABoundName(t *testing.T) {
	for _, mod := range []string{"services.user", "user"} {
		imports := pyImportsOf(t, "from "+mod+" import Profile\n")
		for _, imp := range imports {
			if imp.Local != "Profile" {
				t.Fatalf("from %s import Profile bound %q as well as Profile", mod, imp.Local)
			}
		}
	}
}
