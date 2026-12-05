package extract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The pairing has to be reached from the scan pipeline, not only from its own
// package: a Rust tree built the way a scan builds it carries the marker_schema
// node, which is what a binding downstream of BuildGraph gets to judge.
func TestBuildGraphRunsConfigMarkerPairing(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("src/schema.rs", `
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Config {
    filters: BTreeMap<String, String>,
}
`)
	write("src/summary.rs", `
fn print_risk_summary(content: &str) {
    let filter_count = content.matches("[filter.").count();
    println!("Filters: {}", filter_count);
}
`)
	g, _, err := BuildGraph([]string{dir}, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if g == nil {
		t.Fatal("no graph built")
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.rust.marker_schema" {
			found = strings.Contains(n.Prop("str_args"), "section_mismatch:filter")
		}
	}
	if !found {
		t.Fatal("BuildGraph produced no marker_schema pairing with the omission")
	}
}
