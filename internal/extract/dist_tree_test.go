package extract_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract"
)

// The walk tests pin that the tree walk lists source under a dist directory;
// this pins the scan itself — the counted walk under the scan's pruner, the
// language bucketing, the frontend routing — because that pipeline is what a
// whole-repository scan runs. The BSD checkouts vendor whole upstreams under
// external/<category>/<pkg>/dist, so a scan of one that cannot read a dist
// cannot read the upstream at all.
func TestAllAnalysesVendoredSourceUnderDist(t *testing.T) {
	root := t.TempDir()
	vendored := filepath.Join(root, "external", "bsd", "unbound", "dist", "validator", "val_sigcrypt.c")
	own := filepath.Join(root, "main.c")
	for _, path := range []string{vendored, own} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		src := "#include <stdlib.h>\n\nint canonical(void *k) { return k != NULL; }\n"
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	prog, _, _, st, err := extract.All([]string{root}, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	// Module.File is the path the frontend was given, relative to the scan
	// root, so the vendored module carries its dist path.
	var seen bool
	for _, m := range prog.Modules {
		if strings.HasSuffix(filepath.ToSlash(m.File), "external/bsd/unbound/dist/validator/val_sigcrypt.c") {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("scan lowered no module for the vendored source under dist: %d modules", len(prog.Modules))
	}
	if st.Files["c"] != 2 {
		t.Fatalf("scan routed %d c files, want the repository's own and the vendored one", st.Files["c"])
	}
}
