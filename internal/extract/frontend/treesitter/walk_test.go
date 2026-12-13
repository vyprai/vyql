package treesitter

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListFilesKeepsBuildPackageUnderSourceRoot(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "src", "main", "java", "com", "example", "build", "dag", "CopyBuildTask.java")
	pkgBuildPath := filepath.Join(dir, "pkg", "build", "types", "types.go")
	outputPath := filepath.Join(dir, "build", "generated", "Generated.java")
	for _, path := range []string{sourcePath, pkgBuildPath, outputPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("class C {}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	files, err := ListFiles(dir, map[string]bool{".java": true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasPathSuffix(files, "src/main/java/com/example/build/dag/CopyBuildTask.java") {
		t.Fatalf("ListFiles pruned source package directory named build: %v", files)
	}
	goFiles, err := ListFiles(dir, map[string]bool{".go": true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasPathSuffix(goFiles, "pkg/build/types/types.go") {
		t.Fatalf("ListFiles pruned Go source package directory named build: %v", goFiles)
	}
	if hasPathSuffix(files, "build/generated/Generated.java") {
		t.Fatalf("ListFiles included top-level build output: %v", files)
	}

	entries := ListAllFiles(dir)
	if !hasEntrySuffix(entries, "src/main/java/com/example/build/dag/CopyBuildTask.java") {
		t.Fatalf("ListAllFiles pruned source package directory named build: %v", entries)
	}
	if !hasEntrySuffix(entries, "pkg/build/types/types.go") {
		t.Fatalf("ListAllFiles pruned Go source package directory named build: %v", entries)
	}
	if hasEntrySuffix(entries, "build/generated/Generated.java") {
		t.Fatalf("ListAllFiles included top-level build output: %v", entries)
	}
}

func TestListFilesKeepsFirstPartyVendorAssets(t *testing.T) {
	dir := t.TempDir()
	assetPath := filepath.Join(dir, "vendor", "assets", "javascripts", "chartkick.js")
	criPath := filepath.Join(dir, "vendor", "github.com", "containerd", "cri", "pkg", "server", "container_create.go")
	depPath := filepath.Join(dir, "vendor", "bundle", "gems", "dep.js")
	unrelatedGoDepPath := filepath.Join(dir, "vendor", "github.com", "other", "dep", "dep.go")
	for _, path := range []string{assetPath, criPath, depPath, unrelatedGoDepPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("function f() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	files, err := ListFiles(dir, map[string]bool{".js": true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasPathSuffix(files, "vendor/assets/javascripts/chartkick.js") {
		t.Fatalf("ListFiles pruned first-party vendor asset: %v", files)
	}
	if hasPathSuffix(files, "vendor/bundle/gems/dep.js") {
		t.Fatalf("ListFiles included dependency vendor file: %v", files)
	}
	goFiles, err := ListFiles(dir, map[string]bool{".go": true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasPathSuffix(goFiles, "vendor/github.com/containerd/cri/pkg/server/container_create.go") {
		t.Fatalf("ListFiles pruned vendored containerd CRI source: %v", goFiles)
	}
	if hasPathSuffix(goFiles, "vendor/github.com/other/dep/dep.go") {
		t.Fatalf("ListFiles included unrelated vendored Go source: %v", goFiles)
	}

	entries := ListAllFiles(dir)
	if !hasEntrySuffix(entries, "vendor/assets/javascripts/chartkick.js") {
		t.Fatalf("ListAllFiles pruned first-party vendor asset: %v", entries)
	}
	if hasEntrySuffix(entries, "vendor/bundle/gems/dep.js") {
		t.Fatalf("ListAllFiles included dependency vendor file: %v", entries)
	}
	if !hasEntrySuffix(entries, "vendor/github.com/containerd/cri/pkg/server/container_create.go") {
		t.Fatalf("ListAllFiles pruned vendored containerd CRI source: %v", entries)
	}
	if hasEntrySuffix(entries, "vendor/github.com/other/dep/dep.go") {
		t.Fatalf("ListAllFiles included unrelated vendored Go source: %v", entries)
	}
}

func TestListFilesSkipsOnlyLargeTestResources(t *testing.T) {
	dir := t.TempDir()
	largeFixture := filepath.Join(dir, "src", "test", "resources", "huge.ts")
	smallFixture := filepath.Join(dir, "src", "test", "resources", "small.ts")
	largeSource := filepath.Join(dir, "src", "main", "resources", "large.ts")
	for path, size := range map[string]int{
		largeFixture: largeTestResourceMaxBytes + 1,
		smallFixture: 64,
		largeSource:  largeTestResourceMaxBytes + 1,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Repeat([]byte("x"), size), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	files, err := ListFiles(dir, map[string]bool{".ts": true})
	if err != nil {
		t.Fatal(err)
	}
	if hasPathSuffix(files, "src/test/resources/huge.ts") {
		t.Fatalf("ListFiles included large test resource: %v", files)
	}
	if !hasPathSuffix(files, "src/test/resources/small.ts") {
		t.Fatalf("ListFiles pruned small test resource: %v", files)
	}
	if !hasPathSuffix(files, "src/main/resources/large.ts") {
		t.Fatalf("ListFiles pruned large non-test resource: %v", files)
	}

	entries := ListAllFiles(dir)
	if hasEntrySuffix(entries, "src/test/resources/huge.ts") {
		t.Fatalf("ListAllFiles included large test resource: %v", entries)
	}
	if !hasEntrySuffix(entries, "src/test/resources/small.ts") {
		t.Fatalf("ListAllFiles pruned small test resource: %v", entries)
	}
	if !hasEntrySuffix(entries, "src/main/resources/large.ts") {
		t.Fatalf("ListAllFiles pruned large non-test resource: %v", entries)
	}
}

func TestListFilesWalksSkillSourceUnderDotClaude(t *testing.T) {
	dir := t.TempDir()
	skillPath := filepath.Join(dir, ".claude", "skills", "ui-styling", "scripts", "tailwind_config_gen.py")
	settingsPath := filepath.Join(dir, ".claude", "settings.local.json")
	cachePath := filepath.Join(dir, ".cache", "tool", "worker.py")
	for _, path := range []string{skillPath, settingsPath, cachePath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x = 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// A project ships executable source under .claude (skill scripts a fix can
	// land in), so a whole-repository scan must read it, not just the CI dirs.
	files, err := ListFiles(dir, map[string]bool{".py": true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasPathSuffix(files, ".claude/skills/ui-styling/scripts/tailwind_config_gen.py") {
		t.Fatalf("ListFiles pruned skill source under .claude: %v", files)
	}

	entries := ListAllFiles(dir)
	if !hasEntrySuffix(entries, ".claude/skills/ui-styling/scripts/tailwind_config_gen.py") {
		t.Fatalf("ListAllFiles pruned skill source under .claude: %v", entries)
	}
	if !hasEntrySuffix(entries, ".claude/settings.local.json") {
		t.Fatalf("ListAllFiles pruned settings under .claude: %v", entries)
	}
	// Only the named hidden dirs are walked; the rest stay skipped.
	if hasEntrySuffix(entries, ".cache/tool/worker.py") {
		t.Fatalf("ListAllFiles included hidden cache directory: %v", entries)
	}
}

// A dist directory holds one of two things: a project's own build output, or an
// imported upstream source tree — the BSD checkouts vendor whole upstreams
// under external/<category>/<pkg>/dist, so every unbound file a scan of
// netbsd/src has to read sits under one. The name cannot tell the two apart,
// so the walk reads both and the per-file gates (size ceiling, minified-bundle
// filter) sort out the build output by content. Both positions matter: nested
// in a larger tree, and as a direct child of the scan root, which is what a
// scan pointed at external/bsd/unbound itself sees.
func TestListFilesWalksVendoredSourceUnderDist(t *testing.T) {
	write := func(paths ...string) {
		for _, path := range paths {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	cExts := map[string]bool{".c": true, ".h": true}

	t.Run("nested in a larger tree", func(t *testing.T) {
		dir := t.TempDir()
		distSigcrypt := filepath.Join(dir, "external", "bsd", "unbound", "dist", "validator", "val_sigcrypt.c")
		distDaemon := filepath.Join(dir, "external", "bsd", "unbound", "dist", "daemon", "unbound.c")
		includeHeader := filepath.Join(dir, "external", "bsd", "unbound", "include", "unbound.h")
		rootSource := filepath.Join(dir, "main.c")
		dep := filepath.Join(dir, "node_modules", "left-pad", "index.js")
		write(distSigcrypt, distDaemon, includeHeader, rootSource, dep)

		files, err := ListFiles(dir, cExts)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"external/bsd/unbound/dist/validator/val_sigcrypt.c",
			"external/bsd/unbound/dist/daemon/unbound.c",
			"external/bsd/unbound/include/unbound.h",
			"main.c",
		} {
			if !hasPathSuffix(files, want) {
				t.Fatalf("ListFiles pruned source at %s: %v", want, files)
			}
		}
		entries := ListAllFiles(dir)
		for _, want := range []string{
			"external/bsd/unbound/dist/validator/val_sigcrypt.c",
			"external/bsd/unbound/dist/daemon/unbound.c",
		} {
			if !hasEntrySuffix(entries, want) {
				t.Fatalf("ListAllFiles pruned source at %s: %v", want, entries)
			}
		}
		// Walking dist is not walking everything: dependency caches stay pruned.
		if hasEntrySuffix(entries, "node_modules/left-pad/index.js") {
			t.Fatalf("ListAllFiles included node_modules: %v", entries)
		}
	})

	t.Run("direct child of the scan root", func(t *testing.T) {
		dir := t.TempDir()
		distSigcrypt := filepath.Join(dir, "dist", "validator", "val_sigcrypt.c")
		includeHeader := filepath.Join(dir, "include", "unbound.h")
		write(distSigcrypt, includeHeader)

		files, err := ListFiles(dir, cExts)
		if err != nil {
			t.Fatal(err)
		}
		if !hasPathSuffix(files, "dist/validator/val_sigcrypt.c") {
			t.Fatalf("ListFiles pruned source under the root dist: %v", files)
		}
		if !hasPathSuffix(files, "include/unbound.h") {
			t.Fatalf("ListFiles pruned the include header: %v", files)
		}

		// The counted walk is the one the scan pipeline buckets languages from.
		entries, excluded := ListAllFilesCounted(dir, nil)
		if !hasEntrySuffix(entries, "dist/validator/val_sigcrypt.c") {
			t.Fatalf("ListAllFilesCounted pruned source under the root dist: %v", entries)
		}
		if excluded != 0 {
			t.Fatalf("ListAllFilesCounted excluded %d files with no pruner", excluded)
		}
	})
}

// dropSettings is the -exclude shape a scan runs with: one file matched by
// path, nothing skipped by name. It exists to pin that a walked .claude is
// subject to the pruner like any other directory, not only that its files are
// listed when no exclusions apply.
type dropSettings struct{}

func (dropSettings) SkipDir(string) bool { return false }
func (dropSettings) Match(_, path string) bool {
	return strings.HasSuffix(filepath.ToSlash(path), ".claude/settings.local.json")
}

func TestListAllFilesCountedWalksDotClaudeUnderTheScanPruner(t *testing.T) {
	dir := t.TempDir()
	skillPath := filepath.Join(dir, ".claude", "skills", "ui-styling", "scripts", "tailwind_config_gen.py")
	settingsPath := filepath.Join(dir, ".claude", "settings.local.json")
	for _, path := range []string{skillPath, settingsPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x = 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// The scan pipeline buckets languages from the counted walk (extract.All),
	// so that walk — not just the bare helpers — has to reach .claude.
	entries, excluded := ListAllFilesCounted(dir, nil)
	if !hasEntrySuffix(entries, ".claude/skills/ui-styling/scripts/tailwind_config_gen.py") {
		t.Fatalf("ListAllFilesCounted pruned skill source under .claude: %v", entries)
	}
	if excluded != 0 {
		t.Fatalf("ListAllFilesCounted excluded files with no pruner: %d", excluded)
	}

	// A pruned walk keeps the skill script and drops the excluded file, so a
	// newly walked hidden directory cannot dodge -exclude.
	pruned, excluded := ListAllFilesCounted(dir, dropSettings{})
	if !hasEntrySuffix(pruned, ".claude/skills/ui-styling/scripts/tailwind_config_gen.py") {
		t.Fatalf("pruned walk lost skill source under .claude: %v", pruned)
	}
	if hasEntrySuffix(pruned, ".claude/settings.local.json") {
		t.Fatalf("pruner did not apply inside .claude: %v", pruned)
	}
	if excluded != 1 {
		t.Fatalf("pruned walk excluded %d files, want the one settings file", excluded)
	}
}

func hasPathSuffix(paths []string, suffix string) bool {
	for _, path := range paths {
		if strings.HasSuffix(filepath.ToSlash(path), suffix) {
			return true
		}
	}
	return false
}

func hasEntrySuffix(entries []Entry, suffix string) bool {
	for _, entry := range entries {
		if strings.HasSuffix(filepath.ToSlash(entry.Path), suffix) {
			return true
		}
	}
	return false
}
