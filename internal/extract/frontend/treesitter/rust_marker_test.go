package treesitter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/nir"
)

// rustNirFor extracts one in-memory Rust source file and returns its NIR
// statements, flattened, so a test can assert on the analysis facts the
// frontend states without going through the lowering.
func rustNirFor(t *testing.T, src string) []nir.Stmt {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "main.rs")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(prog.Modules) != 1 {
		t.Fatalf("expected one module, got %d", len(prog.Modules))
	}
	var out []nir.Stmt
	var walk func(stmts []nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, s := range stmts {
			out = append(out, s)
			switch inner := s.(type) {
			case nir.FuncDef:
				walk(inner.Body)
			case nir.Block:
				walk(inner.Stmts)
			}
		}
	}
	walk(prog.Modules[0].Body)
	return out
}

// analysisCalls returns the const tokens of every synthetic analysis call of
// the given callee path.
func analysisCalls(stmts []nir.Stmt, path string) [][]string {
	var out [][]string
	for _, s := range stmts {
		es, ok := s.(nir.ExprStmt)
		if !ok {
			continue
		}
		call, ok := es.Value.(nir.Call)
		if !ok || call.Path != path {
			continue
		}
		var tokens []string
		for _, a := range call.Args {
			if c, ok := a.(nir.Const); ok {
				tokens = append(tokens, c.Value)
			}
		}
		out = append(out, tokens)
	}
	return out
}

func hasTokenValue(tokens []string, want string) bool {
	for _, tok := range tokens {
		if tok == want {
			return true
		}
	}
	return false
}

const rustMarkerVulnerableSrc = `
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct TomlFilterFile {
    schema_version: u32,
    #[serde(default)]
    filters: BTreeMap<String, TomlFilterDef>,
}

#[derive(Deserialize)]
struct TomlFilterDef {
    match_command: String,
}

fn print_risk_summary(content: &str) {
    let filter_count = content.matches("[filter.").count();
    let has_replace = content.contains("replace");
    println!("Filters: {}", filter_count);
}
`

func TestRustMarkerSearchStatedAtSearchSite(t *testing.T) {
	calls := analysisCalls(rustNirFor(t, rustMarkerVulnerableSrc), "analysis.rust.marker_search")
	if len(calls) != 1 {
		t.Fatalf("expected one marker_search fact, got %d", len(calls))
	}
	if got := calls[0]; !hasTokenValue(got, "marker:[filter.") || !hasTokenValue(got, "marker_word:filter") {
		t.Fatalf("marker tokens wrong: %v", got)
	}
	// The plain substring searches -- no bracket, no header shape -- state
	// nothing: `replace` is a word in the file, not a table header.
	for _, tok := range calls[0] {
		if strings.HasPrefix(tok, "marker_word:") && tok != "marker_word:filter" {
			t.Fatalf("unexpected marker_word token %q", tok)
		}
	}
}

func TestRustMarkerSearchCoversFixedRevision(t *testing.T) {
	fixed := strings.Replace(rustMarkerVulnerableSrc, `"[filter."`, `"[filters."`, 1)
	if !strings.Contains(fixed, `"[filters."`) {
		t.Fatal("test source edit did not apply")
	}
	calls := analysisCalls(rustNirFor(t, fixed), "analysis.rust.marker_search")
	if len(calls) != 1 {
		t.Fatalf("expected one marker_search fact, got %d", len(calls))
	}
	if !hasTokenValue(calls[0], "marker_word:filters") {
		t.Fatalf("fixed revision lost its marker fact: %v", calls[0])
	}
}

func TestRustSerdeSectionStatedForMapTypedDeserializeField(t *testing.T) {
	calls := analysisCalls(rustNirFor(t, rustMarkerVulnerableSrc), "analysis.rust.serde_section")
	if len(calls) != 1 {
		t.Fatalf("expected one serde_section fact (the map field), got %d", len(calls))
	}
	if !hasTokenValue(calls[0], "field:filters") {
		t.Fatalf("serde_section named the wrong field: %v", calls[0])
	}
}

func TestRustSerdeSectionNeedsMapTypedDeserializeField(t *testing.T) {
	src := `
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Plain {
    filters: String,
}

#[derive(Serialize)]
struct SerialisedOnly {
    filters: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct FullyQualified {
    filters: std::collections::BTreeMap<String, String>,
}
`
	calls := analysisCalls(rustNirFor(t, src), "analysis.rust.serde_section")
	if len(calls) != 1 {
		t.Fatalf("expected exactly the fully-qualified map field, got %d: %v", len(calls), calls)
	}
	if !hasTokenValue(calls[0], "field:filters") {
		t.Fatalf("serde_section named the wrong field: %v", calls[0])
	}
}

// A schema that does not import the trait spells the derive path-qualified,
// and its section headers are the same headers: the fact must not depend on
// how the program chose to write the derive.
func TestRustSerdeSectionAcceptsPathQualifiedDerive(t *testing.T) {
	src := `
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
struct Config {
    filters: BTreeMap<String, String>,
    plugin_map: BTreeMap<String, String>,
}
`
	calls := analysisCalls(rustNirFor(t, src), "analysis.rust.serde_section")
	if len(calls) != 2 {
		t.Fatalf("expected two serde_section facts for the qualified derive, got %d: %v", len(calls), calls)
	}
	if !hasTokenValue(calls[0], "field:filters") && !hasTokenValue(calls[1], "field:filters") {
		t.Fatalf("serde_section named the wrong fields: %v", calls)
	}
	// The dependency-map fact keeps the bare spelling it shipped with:
	// plugin_map is exactly the field shape it reads, and under the qualified
	// derive it stays quiet, so a shipped fact's recall did not move with
	// this one.
	dep := analysisCalls(rustNirFor(t, src), "analysis.rust.unvalidated_dependency_map_key_deserialization")
	if len(dep) != 0 {
		t.Fatalf("dependency-map fact fired without its own derive spelling: %v", dep)
	}
}

func TestRustSectionMarkerWord(t *testing.T) {
	cases := []struct {
		raw    string
		marker string
		word   string
		ok     bool
	}{
		{`"[filter."`, "[filter.", "filter", true},
		{`"[filters."`, "[filters.", "filters", true},
		{`"[filters.test]"`, "[filters.test]", "filters", true},
		{`"[[tests.a]]"`, "[[tests.a]]", "tests", true},
		{`"[filters"`, "[filters", "filters", true},
		{`"replace"`, "", "", false},
		{`"[a b]"`, "", "", false},
		{`"[filter\."`, "", "", false},
		{`""`, "", "", false},
		{`"["`, "", "", false},
	}
	for _, c := range cases {
		marker, word, ok := rsSectionMarkerWord(c.raw)
		if ok != c.ok || marker != c.marker || word != c.word {
			t.Fatalf("rsSectionMarkerWord(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.raw, marker, word, ok, c.marker, c.word, c.ok)
		}
	}
}
