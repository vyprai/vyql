// Package configmarker pairs a substring-search literal with the section
// headers the program's deserializing schema declares.
//
// A risk summary that counts a marker in a config file -- `how many filters
// does this file declare?` -- is only as good as the marker's spelling, and
// the spelling that counts is the one the format actually writes, which is
// derived from the schema the same program deserializes: a map-typed field of
// a Deserialize struct is a keyed table, so `filters: BTreeMap<String, _>` is
// `[filters.<key>]` in the file. The search and the schema are usually in
// different modules, and neither fact can see the other: the frontends are
// content-addressed per file, and the incremental lowerer caches a module's
// nodes against that module's own content, so a fact derived from another
// file's schema would go stale with nothing to invalidate it.
//
// So the two halves are stated where each is visible (marker_search at the
// search site, serde_section at the declaration) and joined here, over the
// merged graph, where both are in view no matter which file each came from.
// This pass runs after lowering on every build and is cached nowhere, so a
// schema change is picked up by the next scan whatever the module caches hold.
// Its nodes carry no module namespace, which keeps the incremental binding
// pass relabelling them rather than replaying a label recorded against a
// module that never changed.
//
// The omission is stated, not judged: whether a marker the format never spells
// is a defect is a rule's decision, exactly as with the command-gate pairing
// (gate_omission) and analysis.recursion.cycle.
package configmarker

import (
	"sort"
	"strings"

	"github.com/vyprai/vyql/internal/usg"
)

const (
	analysisRustMarkerSearchPath = "analysis.rust.marker_search"
	analysisRustSerdeSectionPath = "analysis.rust.serde_section"
	analysisRustMarkerSchemaPath = "analysis.rust.marker_schema"
)

// Bounds on the pairing. A program declaring more sections than
// configMarkerSectionLimit keeps the first ones alphabetically, and a marker
// node past configMarkerTokenLimit states its own half and stops, so one giant
// schema cannot swell every marker node's context.
const (
	configMarkerSectionLimit = 64
	configMarkerTokenLimit   = 256
)

// Apply joins the marker-search facts with the serde-section facts over the
// whole graph and states, at each search site, what the program's schema spells
// beside the marker searched for -- and the marker's own name when no declared
// section spells it.
func Apply(g usg.Store) error {
	nodes, err := g.AllNodes()
	if err != nil {
		return err
	}
	var sections []string
	declared := map[string]bool{}
	var markers []usg.Node
	for _, n := range nodes {
		if n.Type != "code.Call" {
			continue
		}
		switch n.Prop("callee_path") {
		case analysisRustSerdeSectionPath:
			for _, tok := range strings.Split(n.Prop("str_args"), "\x00") {
				name, ok := strings.CutPrefix(tok, "field:")
				if !ok || name == "" || declared[name] || len(sections) >= configMarkerSectionLimit {
					continue
				}
				declared[name] = true
				sections = append(sections, name)
			}
		case analysisRustMarkerSearchPath:
			markers = append(markers, n)
		}
	}
	if len(sections) == 0 || len(markers) == 0 {
		return nil
	}
	sort.Strings(sections)
	for _, m := range markers {
		marker, word := "", ""
		for _, tok := range strings.Split(m.Prop("str_args"), "\x00") {
			if v, ok := strings.CutPrefix(tok, "marker:"); ok {
				marker = v
			}
			if v, ok := strings.CutPrefix(tok, "marker_word:"); ok {
				word = v
			}
		}
		if word == "" {
			continue
		}
		tokens := make([]string, 0, len(sections)+4)
		tokens = append(tokens, "lang=rust", "marker:"+marker, "marker_word:"+word)
		for _, name := range sections {
			if len(tokens) >= configMarkerTokenLimit {
				break
			}
			tokens = append(tokens, "section:"+name)
		}
		if !declared[word] {
			tokens = append(tokens, "section_mismatch:"+word)
		}
		// The id is the search node's own with a prefix no module namespace
		// starts with, so the pairing is stable across scans (a rebuild of the
		// same program produces the same id) yet never attributed to a module.
		if err := g.AddNode(usg.Node{
			ID:         "cfgmarker:" + m.ID,
			Type:       "code.Call",
			Loc:        m.Prop("loc"),
			Method:     "marker_schema",
			CalleePath: analysisRustMarkerSchemaPath,
			StrArgs:    strings.Join(tokens, "\x00"),
		}); err != nil {
			return err
		}
	}
	return nil
}
