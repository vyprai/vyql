package main

// A bounded scan owes its ceiling more than the memory watch's silence. The
// watch samples resident memory every memoryWatchInterval and stops the scan on
// the first reading above the safety threshold, so a peak that crosses the line
// between two samples and completes before the next one is indistinguishable
// from a scan that never approached it: no message, a clean exit, a report. The
// peak is the behaviour, and it is what this gap measured on its clone — 5.0GiB
// of resident against a 4GB ceiling while 0.2GiB was live at exit, stopped after
// the fact with a zero-byte report the fidelity leg had nothing to read.
//
// So this case reads the child's own high-water mark rather than trusting the
// watch, sampling an order of magnitude more finely than the watch does. The
// kernel maintains VmHWM for a live process at no cost to the scanned process,
// and it only ever grows, so the last reading before exit carries the peak.
//
// The target is the clone's shape rather than a dense single module: a package
// of many small modules, each of which scans alone and each half of which
// scans, so the scan is one graph over the whole package and the ceiling is
// paid once for all of it.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vyprai/vyql/internal/datadir"
)

// peakSampleInterval is how often the pin reads the child's high-water mark.
// The watch itself samples every memoryWatchInterval, so a peak that rises and
// falls inside one of the watch's intervals — the "stop after the fact" case —
// is still seen here.
const peakSampleInterval = 10 * time.Millisecond

// manyModuleFixture writes the shape this gap was calibrated on: one Python
// package of many small modules at the clone's scale (41 files, ~750KB), every
// module a handful of same-shaped handlers over caller-supplied fields, and
// every module carrying its own complete path from a request field into a shell
// command so a scan that survives has something to report from each of them.
func manyModuleFixture(t *testing.T, modules, handlers int) string {
	t.Helper()
	root := t.TempDir()
	for m := 0; m < modules; m++ {
		var b strings.Builder
		fmt.Fprintf(&b, "\"\"\"Service module %d: %d request handlers.\"\"\"\n\n", m, handlers)
		fmt.Fprintf(&b, "SERVICE_LABEL_%d = \"org.example.svc.%d\"\n\n\n", m, m)
		for i := 0; i < handlers; i++ {
			fmt.Fprintf(&b, "def handler_%d_%d(request):\n", m, i)
			fmt.Fprintf(&b, "    key_%d = \"setting.key.%d.%d\"\n", i, m, i)
			fmt.Fprintf(&b, "    message_%d = \"handler %d of module %d\"\n", i, i, m)
			fmt.Fprintf(&b, "    data = request.get('field_%d')\n", i)
			b.WriteString("    script = \"echo \" + data\n")
			fmt.Fprintf(&b, "    return run_script_%d(script, [message_%d])\n\n", m, i)
		}
		fmt.Fprintf(&b, "def run_script_%d(script, args):\n", m)
		b.WriteString("    import subprocess\n" +
			"    proc = subprocess.Popen(script + args[0], shell=True,\n" +
			"                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n" +
			"    proc.communicate()\n")
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("svc_%02d.py", m)), []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestBoundedScanPeaksUnderItsCeiling pins the whole behaviour a bounded scan
// owes its ceiling: the peak resident set of the scanning process stays below
// the safety threshold the watch would stop it at, and the scan completes and
// reports. On the engine the blocked rank measured, this target was stopped at
// 3.3 GiB of resident memory under the same mandated ceiling pair with no
// report; the same invocation now peaks at under a third of the threshold.
func TestBoundedScanPeaksUnderItsCeiling(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the peak resident reading is Linux-only")
	}
	root, ok := datadir.Lookup()
	if !ok {
		t.Skip("no vyql data directory; the ceiling scan needs the shipped definitions")
	}

	const modules, handlers = 41, 80
	ceiling, err := parseBytes("4GB")
	if err != nil {
		t.Fatal(err)
	}
	stopAt := memoryStopThreshold(ceiling)

	peak, output, err := runSamplingPeak(t, "scan",
		"-data", root,
		"-fail-on", "none",
		"--max-ram", "4GB",
		"--cache", "off",
		"-format", "sarif",
		manyModuleFixture(t, modules, handlers))
	if err != nil {
		var exit *exec.ExitError
		if ok := asExitError(err, &exit); ok {
			t.Fatalf("the bounded scan of a many-module package ended with exit %d before reporting:\n%s",
				exit.ExitCode(), peakScanTail(output, 800))
		}
		t.Fatalf("run the bounded scan: %v\n%s", err, peakScanTail(output, 800))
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
		t.Fatalf("the scan peaked at %s of resident memory, above the %s safety threshold the "+
			"watch would have stopped it at, and finished before the watch sampled it:\n%s",
			humanBytes(peak), humanBytes(stopAt), peakScanTail(output, 800))
	}
	// One finding per module: a module the scan declined or a partition boundary
	// drawn through the package would leave its handlers unreported.
	if n := strings.Count(output, "VYQL-INJ-"); n < modules {
		t.Fatalf("the completed scan reported %d injection mentions across %d modules:\n%s",
			n, modules, peakScanTail(output, 800))
	}
}

// runSamplingPeak runs the built binary with the ambient data directory unset
// and returns the largest resident high-water mark recorded for it while it
// lived, alongside everything the process wrote. The peak is read from
// /proc/<pid>/status rather than the process's own accounting because the
// question is what the kernel charged the machine, which is what the watch
// reads and what a cgroup limit is enforced against.
func runSamplingPeak(t *testing.T, args ...string) (peak int64, output string, err error) {
	t.Helper()
	cmd := exec.Command(vyqlBinary(t), args...)
	cmd.Env = append(os.Environ(), "VYQL_HOME=")
	cmd.Dir = t.TempDir()
	var combined bytes.Buffer
	cmd.Stdout, cmd.Stderr = &combined, &combined
	if err := cmd.Start(); err != nil {
		t.Fatalf("start vyql %v: %v", args, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(peakSampleInterval)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return peak, combined.String(), err
		case <-tick.C:
			if p := highWaterBytes(cmd.Process.Pid); p > peak {
				peak = p
			}
		}
	}
}

// highWaterBytes reports the resident high-water mark the kernel holds for a
// live process, or 0 when it cannot be read.
func highWaterBytes(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok || name != "VmHWM" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			return 0
		}
		kb, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

// peakScanTail returns the last cut bytes of a scan's output, for the failure
// message that has to carry what the scan said for itself.
func peakScanTail(s string, cut int) string {
	if len(s) <= cut {
		return s
	}
	return "..." + s[len(s)-cut:]
}
