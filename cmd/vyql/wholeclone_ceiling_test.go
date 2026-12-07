package main

// The whole-clone scan a fidelity check runs owes the ceiling a report. The gap this
// file pins sat just past the one-graph limit: a Python clone whose lowered node
// detail lands a little past the detail buffer a 4GB ceiling funds, scanned as one
// graph because the run must serialise one (-stats), spilled that detail to the
// disk-backed store — and binding matching reads every node's detail back through
// mmap'd tables, so the read-back paged the spill into resident memory on top of the
// buffers that never left, and the watchdog stopped the scan before the report was
// written: a zero-byte SARIF from a clone the same ceiling completes with headroom.
// Holding the one graph in RAM (holdOneGraphInRAM) is what retires the spill.
//
// Both legs of the clone are pinned here, because they reach the report by different
// roads and a regression can close either: the must-serialise run holds one graph in
// RAM, and the plain scan the fidelity check actually issues falls back on
// partitioning. Each case runs the real binary under the mandated ceiling pair and
// checks the whole behaviour — completion, a peak under the safety threshold, and
// findings from every module to compare.

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vyprai/vyql/internal/datadir"
)

// The clone's shape: 48 modules of 160 handlers, ~1.68MB of Python, weighed at
// Python's graph weight that is ~8.4MB of JavaScript-equivalent source against the
// 7.8MB one-graph limit a 4GB ceiling draws — just past it, the gap's shape.
const wholeCloneModules, wholeCloneHandlers = 48, 160

// fidelityWallClock is the timeout the fidelity check's own harness runs the scan
// under. A scan that outlives it is killed with no report — the same empty SARIF the
// watchdog leaves — so the pin holds the clone to the clock the campaign enforces
// rather than to one of its own.
const fidelityWallClock = 180 * time.Second

// wholeCloneCeiling is the ceiling pair every bounded scan the campaign runs carries.
const wholeCloneCeiling = "4GB"

// TestBoundedWholeCloneScanReportsPastTheDetailBuffer pins the far side of the detail
// buffer: a target heavier than the one-graph limit by less than the buffer's own
// slack, scanned as one graph under the ceiling that drew the limit. On the engine the
// blocked rank measured, this scan was stopped at the safety threshold with no report;
// the same invocation holding its graph in RAM peaks 2.8GiB under the 3.3GiB threshold
// and reports from every module.
func TestBoundedWholeCloneScanReportsPastTheDetailBuffer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the peak resident reading is Linux-only")
	}
	root, ok := datadir.Lookup()
	if !ok {
		t.Skip("no vyql data directory; the ceiling scan needs the shipped definitions")
	}

	repo := weighedWholeClone(t, wholeCloneModules, wholeCloneHandlers)
	stopAt := memoryStopThreshold(weighedCeiling(t))

	// -stats is the demand that must serialise one graph, which is what leaves a
	// too-heavy clone without the partitioning a plain scan falls back on.
	start := time.Now()
	peak, output, err := runSamplingPeak(t, "scan",
		"-data", root,
		"-fail-on", "none",
		"--max-ram", wholeCloneCeiling,
		"--cache", "off",
		"-format", "sarif",
		"-stats",
		repo)
	requireWholeCloneReport(t, peak, output, err, start, stopAt, wholeCloneModules)
}

// TestBoundedWholeCloneFidelityScanReportsThroughPartitions pins the leg the fidelity
// check itself runs: the same just-past-the-limit clone scanned as a plain SARIF run,
// with no demand that forces one graph, under the mandated ceiling pair and inside the
// wall clock the check's harness allows. Such a scan owes its report to partitioning —
// each partition small enough to hold in RAM — and the report is worth comparing only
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

	repo := weighedWholeClone(t, wholeCloneModules, wholeCloneHandlers)
	stopAt := memoryStopThreshold(weighedCeiling(t))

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
	requireWholeCloneReport(t, peak, output, err, start, stopAt, wholeCloneModules)
}

// weighedWholeClone writes the clone's shape and returns its root, after checking the
// fixture still weighs past the one-graph limit for the mandated ceiling. The guard
// fails loudly rather than skipping, because a clone back inside the limit would pass
// both pins without exercising the boundary either of them exists to hold: the
// one-graph run would never approach the detail buffer, and the plain scan would never
// partition.
func weighedWholeClone(t *testing.T, modules, handlers int) string {
	t.Helper()
	repo := manyModuleFixture(t, modules, handlers)
	ceiling := weighedCeiling(t)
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
	if limit := oneGraphSourceBytes(ceiling); source <= limit {
		t.Fatalf("the fixture weighs %s of source, not past the %s one-graph limit:"+
			" recalibrate modules/handlers against the ceiling",
			humanBytes(source), humanBytes(limit))
	}
	return repo
}

// weighedCeiling parses the mandated ceiling once, in the place the fixture's guard
// reads it.
func weighedCeiling(t *testing.T) int64 {
	t.Helper()
	ceiling, err := parseBytes(wholeCloneCeiling)
	if err != nil {
		t.Fatal(err)
	}
	return ceiling
}

// requireWholeCloneReport holds everything a whole-clone scan owes the fidelity check
// that reads it, whichever road the report arrived by: the scan completed inside the
// wall clock the check allows, it was never stopped at the memory safety threshold,
// its peak stayed below the threshold the watch would have stopped it at, and it
// reported from every module in the clone.
func requireWholeCloneReport(t *testing.T, peak int64, output string, err error, start time.Time, stopAt int64, modules int) {
	t.Helper()
	if elapsed := time.Since(start); elapsed > fidelityWallClock {
		t.Fatalf("the whole-clone scan took %s, past the %s the fidelity check's harness"+
			" allows, so it would have been killed with no report:\n%s",
			elapsed.Round(time.Second), fidelityWallClock, peakScanTail(output, 800))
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
