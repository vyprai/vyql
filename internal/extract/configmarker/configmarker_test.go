package configmarker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// The CVE shape, split the way the real program splits it: the config schema
// lives in one module and the summary that counts a marker in the file lives
// in another. Neither half can see the other through a per-file frontend.
const rustMarkerSchemaSrc = `
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct TomlFilterFile {
    schema_version: u32,
    #[serde(default)]
    filters: BTreeMap<String, TomlFilterDef>,
    #[serde(default)]
    tests: BTreeMap<String, Vec<TomlFilterTestDef>>,
}

#[derive(Deserialize)]
struct TomlFilterDef {
    match_command: String,
}

#[derive(Deserialize)]
struct TomlFilterTestDef {
    name: String,
}
`

const rustMarkerSearchSrc = `
fn print_risk_summary(content: &str) {
    let filter_count = content.matches("[filter.").count();
    let has_replace = content.contains("replace");
    println!("Filters: {}", filter_count);
}

fn unrelated(content: &str) {
    println!("{}", content.contains("replace"));
}
`

// lowerRust writes the sources out, extracts and lowers them, and runs the
// pairing pass, which is the unit under test here.
func lowerRust(t *testing.T, files map[string]string) usg.Store {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	prog, err := treesitter.ExtractRust(paths, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(g); err != nil {
		t.Fatal(err)
	}
	return g
}

// markerSchemaNodes returns the analysis.rust.marker_schema nodes of a graph.
func markerSchemaNodes(t *testing.T, g usg.Store) []usg.Node {
	t.Helper()
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var out []usg.Node
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.rust.marker_schema" {
			out = append(out, n)
		}
	}
	return out
}

// The pairing the gap names: a substring-search literal beside the section
// headers the config schema -- in another module of the same program --
// declares, with the searched name stated again when no declared section
// spells it. This is the fact that separates rtk's two revisions, whose whole
// delta is one character in one string literal.
func TestPairsSearchWithSchemaDeclaredSections(t *testing.T) {
	g := lowerRust(t, map[string]string{
		"src/toml_filter.rs": rustMarkerSchemaSrc,
		"src/trust.rs":       rustMarkerSearchSrc,
	})
	nodes := markerSchemaNodes(t, g)
	if len(nodes) != 1 {
		t.Fatalf("expected one marker_schema node, got %d", len(nodes))
	}
	tokens := strings.Split(nodes[0].Prop("str_args"), "\x00")
	for _, want := range []string{"marker:[filter.", "marker_word:filter", "section:filters", "section:tests", "section_mismatch:filter"} {
		if !hasStr(tokens, want) {
			t.Fatalf("token %q missing; tokens: %v", want, tokens)
		}
	}
	if !strings.HasPrefix(nodes[0].Prop("loc"), "src/trust.rs:") {
		t.Fatalf("pairing stated at %q, want the search site in src/trust.rs", nodes[0].Prop("loc"))
	}
}

// The fixed revision: the marker now spells a header the schema declares, so
// the pairing is stated and the omission is gone. What a rule judges, and what
// separates the revisions, is that one token.
func TestFixedRevisionDropsTheOmission(t *testing.T) {
	g := lowerRust(t, map[string]string{
		"src/toml_filter.rs": rustMarkerSchemaSrc,
		"src/trust.rs":       strings.Replace(rustMarkerSearchSrc, `"[filter."`, `"[filters."`, 1),
	})
	nodes := markerSchemaNodes(t, g)
	if len(nodes) != 1 {
		t.Fatalf("expected one marker_schema node, got %d", len(nodes))
	}
	tokens := strings.Split(nodes[0].Prop("str_args"), "\x00")
	for _, want := range []string{"marker:[filters.", "marker_word:filters", "section:filters"} {
		if !hasStr(tokens, want) {
			t.Fatalf("token %q missing; tokens: %v", want, tokens)
		}
	}
	if hasStr(tokens, "section_mismatch:filters") {
		t.Fatalf("fixed revision still reports the omission; tokens: %v", tokens)
	}
}

// The schema half is what makes the omission mean anything: with no
// deserializing schema in the program at all, a bracket-leading search literal
// states nothing, because there is no format to mismatch against.
func TestNeedsASchema(t *testing.T) {
	g := lowerRust(t, map[string]string{
		"src/trust.rs": rustMarkerSearchSrc,
	})
	if nodes := markerSchemaNodes(t, g); len(nodes) != 0 {
		t.Fatalf("pairing stated with no declared sections: %v", nodes)
	}
}

// A schema change in the module that declares it moves the pairing in the
// module that searches, which is exactly what a per-file frontend cannot do
// and the whole-graph join here is for.
func TestFollowsASchemaChangeInTheOtherModule(t *testing.T) {
	renamed := strings.Replace(rustMarkerSchemaSrc, "filters: BTreeMap<String, TomlFilterDef>,", "rules: BTreeMap<String, TomlFilterDef>,", 1)
	if !strings.Contains(renamed, "rules: BTreeMap") {
		t.Fatal("test source edit did not apply")
	}
	g := lowerRust(t, map[string]string{
		"src/toml_filter.rs": renamed,
		"src/trust.rs":       rustMarkerSearchSrc,
	})
	nodes := markerSchemaNodes(t, g)
	if len(nodes) != 1 {
		t.Fatalf("expected one marker_schema node, got %d", len(nodes))
	}
	tokens := strings.Split(nodes[0].Prop("str_args"), "\x00")
	if !hasStr(tokens, "section:rules") || !hasStr(tokens, "section_mismatch:filter") {
		t.Fatalf("pairing did not follow the schema edit; tokens: %v", tokens)
	}
	if hasStr(tokens, "section:filters") {
		t.Fatalf("stale section survived the schema edit; tokens: %v", tokens)
	}
}

func hasStr(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
