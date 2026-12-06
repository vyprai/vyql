package main

// The whole-clone scan a fidelity check runs owes the ceiling a report. The gap this
// pins sat just past the one-graph limit: a Python clone whose lowered node detail
// lands a little past the detail buffer a 4GB ceiling funds, scanned as one graph
// because the run must serialise one (-stats), spilled that detail to the disk-backed
// store — and binding matching reads every node's detail back through mmap'd tables,
// so the read-back paged the spill into resident memory on top of the buffers that
// never left, and the watchdog stopped the scan before the report was written: a
// zero-byte SARIF from a clone the same ceiling completes with headroom. Holding the
// one graph in RAM (holdOneGraphInRAM) is what retires the spill, and this case runs
// the real binary under the mandated ceiling pair to check the whole behaviour —
// completion, a peak under the safety threshold, and findings to compare.

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/datadir"
)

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

	// 48 modules of 160 handlers: ~1.68MB of Python, weighed at Python's graph weight
	// that is ~8.4MB of JavaScript-equivalent source against the 7.8MB one-graph limit
	// a 4GB ceiling draws — just past it, the gap's shape. The guard below fails loudly
	// if the fixture or the constants drift apart, because a clone back inside the limit
	// would pass this test without exercising the spill boundary at all.
	const modules, handlers = 48, 160
	ceiling, err := parseBytes("4GB")
	if err != nil {
		t.Fatal(err)
	}
	repo := manyModuleFixture(t, modules, handlers)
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
	stopAt := memoryStopThreshold(ceiling)

	// -stats is the demand that must serialise one graph, which is what leaves a
	// too-heavy clone without the partitioning a plain scan falls back on.
	peak, output, err := runSamplingPeak(t, "scan",
		"-data", root,
		"-fail-on", "none",
		"--max-ram", "4GB",
		"--cache", "off",
		"-format", "sarif",
		"-stats",
		repo)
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
