package bindings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/configmarker"
	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// The trust-decision half of the rtk shape, reduced to the two modules that
// matter: the config schema the program deserializes, and the summary that
// counts a marker in the file the schema defines. The schema and the search are
// in different files, which is the whole reason the pairing needs the engine.
const rustConfigMarkerSchemaSrc = `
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

const rustConfigMarkerVulnerableSrc = `
fn print_risk_summary(content: &str) {
    let filter_count = content.matches("[filter.").count();
    let has_replace = content.contains("replace");
    println!("Filters: {}", filter_count);
}

fn unrelated(content: &str) {
    println!("{}", content.contains("replace"));
}
`

// The four families of the marker/schema pairing have to be nameable context
// fields, or no binding can read the fact the engine now states.
func TestV2PresenceNodeConfigMarkerContextFields(t *testing.T) {
	sets, err := compileV2BindingsForTest(`
module bindings.rust.native;
binding summaryCountsAMarkerTheFormatNeverSpells {
  query pattern presenceNode where node.analysis ~= "rust.marker_schema"
    and node.context.language == "rust"
    and node.context.marker contains "[filter."
    and node.context.markerWord == "filter"
    and node.context.sectionHeader contains "filters"
    and node.context.sectionMismatch contains "filter"
  emit issue code.UnqualifiedExecutableDiscovery at node
}
`)
	if err != nil {
		t.Fatalf("compile marker binding: %v", err)
	}
	flag := sets[0].Mappings[0].Flag
	want := []struct{ field, value string }{
		{"marker:", "marker:[filter."},
		{"marker_word:", "marker_word:filter"},
		{"section:", "section:filters"},
		{"section_mismatch:", "section_mismatch:filter"},
	}
	seen := map[string]string{}
	for _, pred := range flag.Predicates {
		if pred.Property != "tokens" || len(pred.Values) != 1 {
			continue
		}
		for _, w := range want {
			if pred.Values[0] == w.value {
				seen[w.field] = w.value
			}
		}
	}
	for _, w := range want {
		if seen[w.field] != w.value {
			t.Fatalf("%s predicate not compiled, got %+v", w.field, flag.Predicates)
		}
	}
}

// The whole path: the Rust frontend's two local facts, the whole-graph pairing
// that joins them across modules, and a presence binding agreeing on one node.
// The binding states the honest shape -- the search site whose marker spells no
// section the program's own schema declares -- and it flags exactly the
// vulnerable revision, because the fixed revision's marker spells a declared
// header and the omission is gone.
func TestPresenceConfigMarkerFlagsVulnerableSummaryOnly(t *testing.T) {
	sets, err := compileV2BindingsForTest(`
module bindings.rust.native;
binding summaryCountsAMarkerTheFormatNeverSpells {
  query pattern presenceNode where node.analysis ~= "rust.marker_schema"
    and node.context.language == "rust"
    and node.context.markerWord contains "filter"
    and node.context.sectionMismatch contains "filter"
  emit issue code.UnqualifiedExecutableDiscovery at node
}
`)
	if err != nil {
		t.Fatalf("compile marker binding: %v", err)
	}
	spec := specFromBindingSet(firstBindingSet(t, sets))

	run := func(t *testing.T, files map[string]string) []string {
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
		store, err := lowering.Lower(prog, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := configmarker.Apply(store); err != nil {
			t.Fatal(err)
		}
		nodes, err := store.AllNodes()
		if err != nil {
			t.Fatal(err)
		}
		byID := make(map[string]usg.Node, len(nodes))
		for _, n := range nodes {
			byID[n.ID] = n
		}
		var matched []string
		for _, m := range spec.presenceApplicator().Apply(store) {
			matched = append(matched, byID[m.NodeID].Prop("loc"))
		}
		return matched
	}

	schema := map[string]string{"src/toml_filter.rs": rustConfigMarkerSchemaSrc}
	vulnerable := map[string]string{"src/trust.rs": rustConfigMarkerVulnerableSrc}
	for k, v := range schema {
		vulnerable[k] = v
	}
	got := run(t, vulnerable)
	if len(got) != 1 || !strings.HasPrefix(got[0], "src/trust.rs:") {
		t.Fatalf("vulnerable revision matched %v, want exactly the search site in src/trust.rs", got)
	}

	fixed := map[string]string{
		"src/toml_filter.rs": rustConfigMarkerSchemaSrc,
		"src/trust.rs":       strings.Replace(rustConfigMarkerVulnerableSrc, `"[filter."`, `"[filters."`, 1),
	}
	if got := run(t, fixed); len(got) != 0 {
		t.Fatalf("fixed revision still matched %v", got)
	}
}
