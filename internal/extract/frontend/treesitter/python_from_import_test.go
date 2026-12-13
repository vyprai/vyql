package treesitter_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// pyFilesLower extracts and lowers a Python target of several files.
func pyFilesLower(t *testing.T, files map[string]string) usg.Store {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for _, rel := range []string{"services/user.py", "services/helpers.py", "handler.py"} {
		src, ok := files[rel]
		if !ok {
			continue
		}
		file := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, file)
	}
	prog, err := treesitter.ExtractPython(paths, dir)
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

// pyParamReachesParam reports whether the parameter named from reaches the parameter
// named to over FLOWS edges — the handler-to-service hop a missed call resolution
// breaks.
func pyParamReachesParam(t *testing.T, g usg.Store, from, to string) bool {
	t.Helper()
	reach, err := usg.BFS(g, pyOneNode(t, g, "code.Param", "name", from), "FLOWS", 40)
	if err != nil {
		t.Fatal(err)
	}
	return reach[pyOneNode(t, g, "code.Param", "name", to)]
}

// The shape the gap names: a handler whose from-import shares a module segment's name
// with one of its own locals. `from services.user import Profile` must bind Profile
// alone — when it also bound `user`, the local `user` read as a library import, the
// receiver `user.profile` stopped being a project value, and the unique-method-name
// fallback never resolved `user.profile.update(...)`. Taint then died at the
// handler-to-service boundary and the sink inside the service was unreachable from
// the request.
func TestPythonFromImportSegmentNameDoesNotShadowAProjectLocal(t *testing.T) {
	g := pyFilesLower(t, map[string]string{
		"services/user.py": `
class Profile:
    def update(self, value):
        store(value)
`,
		"handler.py": `
from services.user import Profile

def handler(request):
    user = Profile()
    user.profile.update(request.GET["bio"])
`,
	})
	if !pyParamReachesParam(t, g, "request", "value") {
		t.Fatalf("the request did not reach Profile.update: the local `user` was read as the import of services.user")
	}
}

// The restriction that guard exists to keep: a receiver rooted at a name the module
// really does import names a library, and the project's own same-named method is not
// its body. `from services.helpers import audit` binds audit, so `audit.profile.log`
// does not resolve to the project's log even though the name is unique.
func TestPythonImportedSymbolReceiverStillNamesALibrary(t *testing.T) {
	g := pyFilesLower(t, map[string]string{
		"services/user.py": `
class Profile:
    def log(self, value):
        store(value)
`,
		"handler.py": `
from services.helpers import audit

def handler(request):
    audit.profile.log(request.GET["bio"])
`,
	})
	if pyParamReachesParam(t, g, "request", "value") {
		t.Fatalf("a receiver rooted at an imported symbol routed a library call through a project body")
	}
}

// The other spelling of the same shadowing: not the module's segment but the imported
// symbol itself, reused as a local's name. Python binds the function's assignment over
// the module-level import for the whole function, so `audit` below is a Profile this
// handler built. The import table was consulted ahead of the scope, so the shadowed
// spelling still named a library, `audit.profile.update` was refused as a project
// value, and the unique-method-name fallback left the call unresolved — the same
// handler-to-service boundary the module-segment form breaks.
func TestPythonLocalShadowingAnImportedSymbolIsAProjectValue(t *testing.T) {
	g := pyFilesLower(t, map[string]string{
		"services/user.py": `
class Profile:
    def update(self, value):
        store(value)
`,
		"handler.py": `
from services.helpers import audit

def handler(request):
    audit = Profile()
    audit.profile.update(request.GET["bio"])
`,
	})
	if !pyParamReachesParam(t, g, "request", "value") {
		t.Fatalf("the request did not reach Profile.update: the local `audit` was read as the import of services.helpers")
	}
}

// A from-import's symbol builds a module-level variable, and every call through that
// variable speaks for the symbol's package. `fernet` is the module's own variable, not
// an import — before the lowerer read what built it, `fernet.decrypt` carried no
// package at all, and a binding gated on a package treats a call of no package as one
// it cannot rule out, which is how `decrypt` came to be labelled as another package's
// deserialization.
func TestPythonFromImportedSymbolStampsItsGlobalsCallsPackage(t *testing.T) {
	g := pyFilesLower(t, map[string]string{
		"handler.py": `
from cryptography.fernet import Fernet

fernet = Fernet(key)

def handler(request):
    fernet.decrypt(request.body)
`,
	})
	call, ok, err := g.GetNode(pyOneNode(t, g, "code.Call", "callee_path", "fernet.decrypt"))
	if err != nil || !ok {
		t.Fatalf("the fernet.decrypt call disappeared from the graph")
	}
	if got := call.Prop("recv_package"); got != "cryptography" {
		t.Fatalf("fernet.decrypt carries recv_package=%q, want %q: a module-level variable built from a from-imported symbol does not speak for that import's package", got, "cryptography")
	}
}
