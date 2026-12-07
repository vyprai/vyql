package main

// The whole-clone scan a fidelity check runs owes the ceiling a report. The gap this
// file pins sat just past the one-graph limit: a Python clone whose lowered node
// detail lands a little past the detail buffer its ceiling funds, scanned as one
// graph because the run must serialise one (-stats), spilled that detail to the
// disk-backed store — and binding matching reads every node's detail back through
// mmap'd tables, so the read-back paged the spill into resident memory on top of the
// buffers that never left, and the watchdog stopped the scan before the report was
// written: a zero-byte SARIF from a clone the same ceiling completes with headroom.
// Holding the one graph in RAM (holdOneGraphInRAM) is what retires the spill.
//
// Both roads to that report are pinned here, at the ceiling each can answer for:
//
//   - The must-serialise run (-stats) holds one graph in RAM, and is pinned at a
//     1.5GB ceiling over a clone the same distance past that ceiling's one-graph
//     limit. Every figure the boundary is drawn from is a fixed fraction of the
//     ceiling — the buffer an eighth, the limit the buffer over the per-source-byte
//     constant, the stop the ceiling less its reserve — so the smaller ceiling draws
//     the same boundary over a clone a quarter the size, and the pin fails on the
//     engine the decision fixed in the same words there (stopped at the safety
//     threshold below -max-ram 1.5GB, a zero-byte report). It is not pinned at the
//     mandated 4GB pair because a one-graph run at the limit peaks around 85% of its
//     own safety threshold — that nearness is what holding the graph in RAM costs,
//     and is the point of the change — so at 4GB the pin's child peaks near 2.9GiB.
//     Inside a parallel `go test ./...` on a bounded runner, a child that size is
//     the one the host's OOM killer selects (measured here: the cgroup's oom_kill
//     counter ticks over that scan under memory contention), and a GC starved of
//     CPU eats visibly into the remaining margin (measured: +4.7% peak on one CPU).
//     The first review of this tree was refused on a suite failure in this package
//     it did not name, and this is the only multi-gigabyte child the tree added to
//     it. At 1.5GB the same pin peaks just over 1GiB — less than the bounded scans
//     the suite already carried — with the same margins to its own threshold as the
//     4GB run has to its.
//
//   - The plain scan the fidelity check itself issues is pinned at the mandated pair
//     (--max-ram 4GB under a 180s wall clock), because that is the scan the blocked
//     rank runs and the road its report actually travels: partitioned, each
//     partition held in RAM, findings from every module. This leg peaks at a third
//     of its threshold, so the mandated pair costs it nothing.

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vyprai/vyql/internal/datadir"
)

// The fidelity leg's clone: 48 modules of 160 handlers, ~1.68MB of Python, weighed
// at Python's graph weight to ~8.4MB of JavaScript-equivalent source against the
// 7.8MB one-graph limit a 4GB ceiling draws — just past it, the gap's shape.
const fidelityModules, fidelityHandlers = 48, 160

// wholeCloneCeiling is the ceiling pair every bounded scan the campaign runs
// carries; the fidelity leg runs it because that leg is the campaign's own scan.
const wholeCloneCeiling = "4GB"

// The detail-buffer leg's clone: 18 modules of the same 160 handlers, ~0.61MB of
// Python, weighed to ~3.1MB against the 2.9MB one-graph limit a 1.5GB ceiling draws
// — the same six-odd percent past it. See the file comment for why this leg runs at
// a smaller ceiling than the mandated one.
const detailBufferModules, detailBufferHandlers = 18, 160

const detailBufferCeiling = "1.5GB"

// fidelityWallClock is the timeout the fidelity check's own harness runs the scan
// under. A scan that outlives it is killed with no report — the same empty SARIF the
// watchdog leaves — so the pin holds the clone to the clock the campaign enforces
// rather than to one of its own. It belongs to the fidelity leg alone: that leg is
// the campaign's actual scan, and a clock asserted of the smaller detail-buffer
// clone would be a number borrowed from a scan four times its size.
const fidelityWallClock = 180 * time.Second

// TestBoundedWholeCloneScanReportsPastTheDetailBuffer pins the far side of the detail
// buffer: a target heavier than the one-graph limit by less than the buffer's own
// slack, scanned as one graph under the ceiling that drew the limit. On the engine
// the blocked rank measured, this scan was stopped at the safety threshold with no
// report; the same invocation holding its graph in RAM peaks 1.04GiB under the
// 1.22GiB threshold a 1.5GB ceiling draws and reports from every module (the same
// run at the mandated 4GB peaks 2.8GiB under its 3.3GiB threshold).
func TestBoundedWholeCloneScanReportsPastTheDetailBuffer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the peak resident reading is Linux-only")
	}
	root, ok := datadir.Lookup()
	if !ok {
		t.Skip("no vyql data directory; the ceiling scan needs the shipped definitions")
	}

	repo := weighedWholeClone(t, detailBufferModules, detailBufferHandlers, detailBufferCeiling)
	stopAt := memoryStopThreshold(weighedCeiling(t, detailBufferCeiling))

	// -stats is the demand that must serialise one graph, which is what leaves a
	// too-heavy clone without the partitioning a plain scan falls back on.
	peak, output, err := runSamplingPeak(t, "scan",
		"-data", root,
		"-fail-on", "none",
		"--max-ram", detailBufferCeiling,
		"--cache", "off",
		"-format", "sarif",
		"-stats",
		repo)
	requireWholeCloneReport(t, peak, output, err, time.Time{}, 0, stopAt, detailBufferModules)
}

// TestBoundedWholeCloneFidelityScanReportsThroughPartitions pins the leg the fidelity
// check itself runs: the gap's clone scanned as a plain SARIF run, with no demand
// that forces one graph, under the mandated ceiling pair and inside the wall clock
// the check's harness allows. Such a scan owes its report to partitioning — each
// partition small enough to hold in RAM — and the report is worth comparing only
// if every module is heard from: a partition the ceiling could not afford, or a
// partitioner that quietly declined, leaves whole modules unreported exactly the way
// the missing graph did.
func TestBoundedWholeCloneFidelityScanReportsThroughPartitions(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the peak resident reading is Linux-only")
	}
	root, ok := datadir.Lookup()
	if !ok {
		t.Skip("no vyql data directory; the ceiling scan needs the shipped definitions")
	}

	repo := weighedWholeClone(t, fidelityModules, fidelityHandlers, wholeCloneCeiling)
	stopAt := memoryStopThreshold(weighedCeiling(t, wholeCloneCeiling))

	start := time.Now()
	peak, output, err := runSamplingPeak(t, "scan",
		"-data", root,
		"-fail-on", "none",
		"--max-ram", wholeCloneCeiling,
		"--cache", "off",
		"-format", "sarif",
		repo)
	if !strings.Contains(output, "scanning it as") {
		t.Fatalf("the plain scan of a target past the one-graph limit did not take the"+
			" partitioned path, so this pin no longer exercises the road the fidelity"+
			" check's report travels:\n%s", peakScanTail(output, 800))
	}
	requireWholeCloneReport(t, peak, output, err, start, fidelityWallClock, stopAt, fidelityModules)
}

// weighedWholeClone writes the clone's shape and returns its root, after checking the
// fixture still weighs past the one-graph limit the given ceiling draws. The guard
// fails loudly rather than skipping, because a clone back inside the limit would pass
// both pins without exercising the boundary either of them exists to hold: the
// one-graph run would never approach the detail buffer, and the plain scan would
// never partition.
func weighedWholeClone(t *testing.T, modules, handlers int, ceiling string) string {
	t.Helper()
	repo := manyModuleFixture(t, modules, handlers)
	n, err := parseBytes(ceiling)
	if err != nil {
		t.Fatal(err)
	}
	var source int64
	entries, err := os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if fi, err := e.Info(); err == nil {
			source += fi.Size() * pythonGraphWeight / 100
		}
	}
	if limit := oneGraphSourceBytes(n); source <= limit {
		t.Fatalf("the fixture weighs %s of source against %s's %s one-graph limit:"+
			" recalibrate modules/handlers against the ceiling",
			humanBytes(source), ceiling, humanBytes(limit))
	}
	return repo
}

// weighedCeiling parses a ceiling once, in the place the fixture's guard reads it.
func weighedCeiling(t *testing.T, ceiling string) int64 {
	t.Helper()
	n, err := parseBytes(ceiling)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// requireWholeCloneReport holds everything a whole-clone scan owes the fidelity check
// that reads it, whichever road the report arrived by: the scan completed, it was
// never stopped at the memory safety threshold, its peak stayed below the threshold
// the watch would have stopped it at, and it reported from every module in the clone.
//
// start and wallClock carry the fidelity leg's own deadline: a scan that outlives the
// harness's clock is killed with no report, exactly like one the watchdog stops. A
// zero wallClock means the leg has no clock of its own to answer to — the
// detail-buffer leg runs a clone a quarter of the fidelity clone's size, and the
// campaign's 180s is a number measured against the full clone, not this one.
func requireWholeCloneReport(t *testing.T, peak int64, output string, err error, start time.Time, wallClock time.Duration, stopAt int64, modules int) {
	t.Helper()
	if wallClock > 0 {
		if elapsed := time.Since(start); elapsed > wallClock {
			t.Fatalf("the whole-clone scan took %s, past the %s the fidelity check's harness"+
				" allows, so it would have been killed with no report:\n%s",
				elapsed.Round(time.Second), wallClock, peakScanTail(output, 800))
		}
	}
	if err != nil {
		var exit *exec.ExitError
		if ok := asExitError(err, &exit); ok {
			t.Fatalf("the bounded whole-clone scan ended with exit %d before reporting:\n%s",
				exit.ExitCode(), peakScanTail(output, 800))
		}
		t.Fatalf("run the bounded whole-clone scan: %v\n%s", err, peakScanTail(output, 800))
	}
	if strings.Contains(output, "safety threshold") {
		t.Fatalf("the scan reached the memory safety stop under its ceiling:\n%s",
			peakScanTail(output, 800))
	}
	if peak <= 0 {
		t.Fatalf("the scan's peak resident set was not read, so the ceiling is unpinned:\n%s",
			peakScanTail(output, 800))
	}
	if peak > stopAt {
		t.Fatalf("the scan peaked at %s of resident memory, above the %s safety threshold"+
			" the watch would have stopped it at:\n%s",
			humanBytes(peak), humanBytes(stopAt), peakScanTail(output, 800))
	}
	// One finding per module: a module the scan declined, or a graph it could not
	// hold, would leave its handlers unreported and the fidelity check with less
	// than the clone's own findings to compare.
	if n := strings.Count(output, "VYQL-INJ-"); n < modules {
		t.Fatalf("the completed scan reported %d injection mentions across %d modules:\n%s",
			n, modules, peakScanTail(output, 800))
	}
}

// pythonGraphWeight is frontend.GraphWeight("python"): how many JavaScript bytes of
// graph a byte of Python lowers to. Stated here rather than read, because the guard
// above is checking the fixture's weight against the limit and must notice the
// calibration move, not follow it.
const pythonGraphWeight = 500
