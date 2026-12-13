package main

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// cacheHome points os.UserCacheDir at a directory the test owns, on both the
// XDG platforms and macOS, so a test that creates a graph store does not write
// into the developer's real cache.
func cacheHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	return dir
}

func TestApplyMaxRAMKeepsEveryPoolInsideTheBudget(t *testing.T) {
	cacheHome(t)
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	cleanup := applyMaxRAM("8GB")
	t.Cleanup(cleanup)
	n, err := parseBytes("8GB")
	if err != nil {
		t.Fatalf("parseBytes: %v", err)
	}

	limit := debug.SetMemoryLimit(-1)
	if limit > n {
		t.Errorf("heap limit = %d, above the budget %d", limit, n)
	}
	if stopAt := memoryStopThreshold(n); limit >= stopAt {
		t.Errorf("heap limit = %d, not below resident safety threshold %d", limit, stopAt)
	}
	if limit <= n/2 {
		t.Errorf("heap limit = %d, at or below half the budget %d: the resident graph has no room", limit, n)
	}
	// Badger's block cache is ordinary Go heap, so both pools are spent from the
	// same limit as the graph itself. Together they must leave most of it free.
	pools := lowering.DiskCacheBytes + lowering.DiskDetailBuf
	if pools >= limit/2 {
		t.Errorf("caches total %d, at least half the %d heap limit they share with the graph", pools, limit)
	}
	if lowering.DiskCacheBytes <= 0 || lowering.DiskDetailBuf <= 0 {
		t.Errorf("cache = %d, detail buffer = %d: both must be funded", lowering.DiskCacheBytes, lowering.DiskDetailBuf)
	}
}

func TestApplyMaxRAMRestoresTheLimitAndClearsTheBudgets(t *testing.T) {
	cacheHome(t)
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	cleanup := applyMaxRAM("8GB")
	dir := lowering.DiskStorePath
	if dir == "" {
		t.Fatal("DiskStorePath not set")
	}
	cleanup()

	if got := debug.SetMemoryLimit(-1); got != prev {
		t.Errorf("heap limit after cleanup = %d, want restored %d", got, prev)
	}
	if lowering.DiskStorePath != "" {
		t.Error("DiskStorePath not cleared by cleanup")
	}
	if lowering.DiskCacheBytes != 0 || lowering.DiskDetailBuf != 0 {
		t.Error("disk budgets not cleared by cleanup")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("graph store %s survived cleanup", dir)
	}
}

// The store must not land in $TMPDIR. On a systemd distribution /tmp is a tmpfs,
// so a graph put there is held in RAM, and the mode whose whole purpose is to
// keep the graph out of RAM would put it back.
func TestApplyMaxRAMPutsTheGraphOutsideTMPDIR(t *testing.T) {
	home := cacheHome(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	cleanup := applyMaxRAM("8GB")
	t.Cleanup(cleanup)

	dir := lowering.DiskStorePath
	if dir == "" {
		t.Fatal("DiskStorePath not set")
	}
	if strings.HasPrefix(dir, tmp) {
		t.Errorf("graph store %s is under TMPDIR %s", dir, tmp)
	}
	if !strings.HasPrefix(dir, home) {
		t.Errorf("graph store %s is not under the cache home %s", dir, home)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("graph store not created: %v", err)
	}
}

// A scan under a ceiling builds ONE resident graph for a target the ceiling holds, and that
// graph belongs in RAM: the disk-backed store the same ceiling arms costs more than the
// graph it spares. Its detail buffer, write path and caches sit resident alongside a
// structural core that never leaves RAM in either store, so a multi-package target that
// lowers to a million-odd nodes peaks several times its in-RAM footprint and the memory
// safety stop ends the scan before a finding is emitted — measured on such a repository,
// 4626MiB through the disk store against 1220MiB in RAM, under a 4GB ceiling whose safety
// threshold sits at 3.3GiB.
func TestBoundedOneGraphScanHoldsItsGraphInRAM(t *testing.T) {
	cacheHome(t)
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })
	t.Cleanup(applyMaxRAM("8GB"))

	dir := partitionFixture(t, 3)
	rules, err := loadRules("")
	if err != nil {
		t.Fatalf("loadRules: %v", err)
	}
	_, _, g, err := scanPathsWithProfileDemand([]string{dir}, rules, "", true, extract.Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if g == nil {
		t.Fatal("no graph was built from the fixture")
	}
	t.Cleanup(func() { _ = usg.Close(g) })
	if _, disk := g.(*usg.BadgerGraph); disk {
		t.Errorf("a target inside the one-graph limit was scanned on the disk-backed store;" +
			" its overhead crosses the safety threshold a target this size never touches")
	}
}

// Past the one-graph limit the store does not change: a plain scan is partitioned and each
// partition held in RAM, and the run that is not — one that must serialise a single graph,
// like -stats — has nothing to fall back on. Handing that run the disk-backed store hands it
// the read-back: binding matching reads every node's detail once through mmap'd tables, so a
// clone whose lowered detail lands just past the detail buffer pages the whole spill back
// into resident memory on top of the buffers that never left. Measured on a Python clone of
// 8.4MB weighed source against the 7.8MB one-graph limit a 4GB ceiling draws, that run was
// stopped at the safety threshold with no report, while holding the graph in RAM it peaked
// 2.8GiB and completed. The in-RAM store bounds the graph the only honest way left: the
// watchdog.
func TestBoundedOneGraphScanHoldsRAMPastTheOneGraphLimit(t *testing.T) {
	cacheHome(t)
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })
	t.Cleanup(applyMaxRAM("8GB"))

	prevLimit, prevBudget := scanSourceLimit, scanSourceBudget
	t.Cleanup(func() { scanSourceLimit, scanSourceBudget = prevLimit, prevBudget })
	scanSourceLimit, scanSourceBudget = 1, 1 // every target is over the limit

	dir := partitionFixture(t, 3)
	rules, err := loadRules("")
	if err != nil {
		t.Fatalf("loadRules: %v", err)
	}
	// pruneBindings=false is the must-serialise-one-graph demand (-stats, the flag reports):
	// the shape with no partitioning to fall back on.
	_, _, g, err := scanPathsWithProfileDemand([]string{dir}, rules, "", false, extract.Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if g == nil {
		t.Fatal("no graph was built from the fixture")
	}
	t.Cleanup(func() { _ = usg.Close(g) })
	if _, disk := g.(*usg.BadgerGraph); disk {
		t.Error("a run that must serialise one graph was handed the disk-backed store;" +
			" its read-back costs more resident memory than the graph it spares")
	}
}

func TestRAMBackedRecognisesAMemoryFilesystem(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the filesystem type check is Linux-only")
	}
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("no /dev/shm on this machine")
	}
	if !ramBacked("/dev/shm") {
		t.Error("ramBacked(/dev/shm) = false, want true")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if ramBacked(wd) {
		t.Errorf("ramBacked(%s) = true for the source tree, want false", wd)
	}
}
