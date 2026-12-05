package definitions

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/datadir"
)

// A rule reads "taint flows from A to B, unless control C protects it". The unless
// clause is the escape hatch: it is how correct code stops being reported. When a
// language binds a sink but binds no check able to neutralise that sink's threats,
// the clause cannot be satisfied by anything the user writes, so every match is a
// false positive by construction and no code change can clear it.

func sinkAndGuard(sinkLang, checkLang string) Catalog {
	cat := Catalog{
		Concepts: []ConceptSummary{
			{Name: "code.Sink", Kind: "sink", VulnerableTo: []string{"threat.Bad"}},
			{Name: "core.Guard", Kind: "check", Neutralizes: []string{"threat.Bad"}},
		},
		Bindings: []MappingSummary{
			{Language: sinkLang, Kind: "sink_method", Concept: "code.Sink"},
		},
	}
	if checkLang != "" {
		cat.Bindings = append(cat.Bindings, MappingSummary{
			Language: checkLang, Kind: "check_method", Concept: "core.Guard",
		})
	}
	return cat
}

func TestOrphanedSinksReportsASinkWithNoNeutralisingCheck(t *testing.T) {
	got := OrphanedSinks(sinkAndGuard("go", ""))

	if len(got) != 1 {
		t.Fatalf("want 1 orphan, got %d: %+v", len(got), got)
	}
	want := Orphan{Language: "go", Sink: "code.Sink", Threat: "threat.Bad"}
	if got[0] != want {
		t.Fatalf("orphan = %+v, want %+v", got[0], want)
	}
}

func TestOrphanedSinksAcceptsACheckInTheSameLanguage(t *testing.T) {
	if got := OrphanedSinks(sinkAndGuard("go", "go")); len(got) != 0 {
		t.Fatalf("want no orphans when the language binds the control, got %+v", got)
	}
}

// A control bound in another language does not help: the rule is evaluated against
// this language's graph, so a Python sanitiser cannot clear a Go flow.
func TestOrphanedSinksRejectsACheckInAnotherLanguage(t *testing.T) {
	if got := OrphanedSinks(sinkAndGuard("go", "python")); len(got) != 1 {
		t.Fatalf("want 1 orphan when the control is bound elsewhere, got %+v", got)
	}
}

// The library, config, textpattern, sca, pii, auditreview and cryptoreview packs
// bind against every language rather than one, so a check they bind counts for all.
func TestOrphanedSinksAcceptsACheckInACrossLanguagePack(t *testing.T) {
	if got := OrphanedSinks(sinkAndGuard("go", "library")); len(got) != 0 {
		t.Fatalf("want no orphans when a cross-language pack binds the control, got %+v", got)
	}
}

// A sink that declares no threat has nothing to neutralise, so it cannot be
// orphaned. Counting it would report every sink in the corpus.
func TestOrphanedSinksIgnoresASinkWithNoDeclaredThreat(t *testing.T) {
	cat := Catalog{
		Concepts: []ConceptSummary{{Name: "code.Sink", Kind: "sink"}},
		Bindings: []MappingSummary{{Language: "go", Kind: "sink_method", Concept: "code.Sink"}},
	}
	if got := OrphanedSinks(cat); len(got) != 0 {
		t.Fatalf("want no orphans for a sink with no declared threat, got %+v", got)
	}
}

// A sink declaring several threats is orphaned once per threat left uncovered, so
// closing one does not hide the rest.
func TestOrphanedSinksReportsEachUncoveredThreatSeparately(t *testing.T) {
	cat := Catalog{
		Concepts: []ConceptSummary{
			{Name: "code.Sink", Kind: "sink", VulnerableTo: []string{"threat.One", "threat.Two"}},
			{Name: "core.Guard", Kind: "check", Neutralizes: []string{"threat.One"}},
		},
		Bindings: []MappingSummary{
			{Language: "go", Kind: "sink_method", Concept: "code.Sink"},
			{Language: "go", Kind: "check_method", Concept: "core.Guard"},
		},
	}

	got := OrphanedSinks(cat)

	if len(got) != 1 || got[0].Threat != "threat.Two" {
		t.Fatalf("want only threat.Two reported, got %+v", got)
	}
}

// Binding kinds are prefixed -- sink_method, sink_path, check_method, check_arg and
// so on. Matching the exact word would see almost none of the corpus.
func TestOrphanedSinksMatchesEveryBindingKindPrefix(t *testing.T) {
	cat := Catalog{
		Concepts: []ConceptSummary{
			{Name: "code.Sink", Kind: "sink", VulnerableTo: []string{"threat.Bad"}},
			{Name: "core.Guard", Kind: "check", Neutralizes: []string{"threat.Bad"}},
		},
		Bindings: []MappingSummary{
			{Language: "go", Kind: "sink_path", Concept: "code.Sink"},
			{Language: "go", Kind: "check_arg", Concept: "core.Guard"},
		},
	}
	if got := OrphanedSinks(cat); len(got) != 0 {
		t.Fatalf("want no orphans when both bindings use other kind prefixes, got %+v", got)
	}
}

// ── the shipped corpus ──────────────────────────────────────────────────────

func readFixtureLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	return sortedCommentFreeLines(t, f, path)
}

// readDataRootLines reads a fixture the corpus ships inside its own data root,
// reporting whether the corpus ships one at all.
func readDataRootLines(t *testing.T, rel string) ([]string, bool) {
	t.Helper()
	root, ok := datadir.Lookup()
	if !ok {
		return nil, false
	}
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if os.IsNotExist(err) {
		return nil, false
	}
	if err != nil {
		t.Fatalf("open %s: %v", rel, err)
	}
	defer f.Close()
	return sortedCommentFreeLines(t, f, rel), true
}

func sortedCommentFreeLines(t *testing.T, f *os.File, name string) []string {
	t.Helper()
	var out []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := s.Err(); err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	sort.Strings(out)
	return out
}

// corpusWorkList is the orphan work list a corpus carries for itself, relative to
// its data root. A tree that ships one owns it: the change that binds a language's
// first check for a threat retires the pair in the same commit, so the pair leaves
// the list when it is resolved rather than when the engine's snapshot catches up.
const corpusWorkList = "exports/orphaned_sinks.tsv"

// workList is the set of open pairs the corpus under test is held to, and where it
// came from. A corpus that ships its own list is held to that and to nothing else;
// the snapshot versioned beside the engine is the fallback for every corpus that
// ships none, and so has to describe them all.
func workList(t *testing.T) ([]string, string) {
	t.Helper()
	if lines, ok := readDataRootLines(t, corpusWorkList); ok {
		return lines, corpusWorkList
	}
	return readFixtureLines(t, "testdata/orphaned_sinks.txt"), "testdata/orphaned_sinks.txt"
}

// workListFailures names every way a corpus falls short of the work list it is held
// to: a pair it still cannot clear and has not listed, and a pair it has cleared but
// not retired.
func workListFailures(cat Catalog, excluded map[string]bool, listed []string, source string) []string {
	seen := map[string]bool{}
	var got []string
	for _, o := range OrphanedSinks(cat) {
		if excluded[o.Threat] {
			continue
		}
		line := o.Threat + "\t" + o.Language
		if seen[line] {
			continue
		}
		seen[line] = true
		got = append(got, line)
	}
	sort.Strings(got)

	var failures []string
	for _, line := range missingFrom(listed, got) {
		failures = append(failures, fmt.Sprintf("resolved but still listed in %s: %s", source, line))
	}
	for _, line := range missingFrom(got, listed) {
		failures = append(failures, fmt.Sprintf("new orphaned sink, and no check in that language can clear it: %s", line))
	}
	return failures
}

// Every sink bound in a language must have some check bound in that same language
// able to neutralise each threat the sink declares. Otherwise the rule over it can
// only ever report, and a user with correct code has no way to silence it.
//
// Whichever file holds it, the work list is not an exemption list: it holds the
// pairs that are open today and must reach empty. Removing a line without binding
// the control fails here, and binding one without removing the line fails here too.
func TestShippedCorpusHasNoOrphanedSinks(t *testing.T) {
	if definitionsArePublished() {
		t.Skip("the definitions are fetched, and a published bundle is cut against a scanner chosen elsewhere")
	}
	cat, err := Inspect(InspectOptions{Kind: "all", Max: 1 << 30})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}

	excluded := map[string]bool{}
	for _, threat := range readFixtureLines(t, "testdata/threats_without_controls.txt") {
		excluded[threat] = true
	}

	listed, source := workList(t)
	for _, failure := range workListFailures(cat, excluded, listed, source) {
		t.Error(failure)
	}
}

// ── who owns the work list ──────────────────────────────────────────────────

// writeTinyCorpus lays down a data root holding one sink concept vulnerable to
// request_forgery.Ssrf and one binding for it in the given language. With screen
// set, that same language also binds a check which neutralises the threat, so the
// pair is orphaned exactly when screen is clear -- the shape of a definitions change
// that binds a language's first check for a threat.
func writeTinyCorpus(t *testing.T, language string, screen bool) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{
		filepath.Join("ontology", "concepts"),
		filepath.Join("ontology", "threatkinds", "request_forgery"),
		filepath.Join("bindings", language),
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join("ontology", "concepts", "TinySink.vyql"): `
module code;

concept TinySink : sink {
  vulnerableTo: [request_forgery.Ssrf]
}

concept TinyScreen : check {
  applies: path
  covers: [path]
  neutralizes: [request_forgery.Ssrf]
}
`,
		filepath.Join("ontology", "threatkinds", "request_forgery", "Ssrf.vyql"): `
module request_forgery;

threat Ssrf {
  cwe: [CWE_918]
  desc: "Server-side request forgery"
}
`,
		filepath.Join("bindings", language, "tiny_sink.vyql"): fmt.Sprintf(`
module bindings.%s.tinysink;

binding tinySink {
  query pattern callExpr where callee.path == "tiny_fetch"
  emit sink code.TinySink at args[0]
}
`, language),
	}
	if screen {
		files[filepath.Join("bindings", language, "tiny_screen.vyql")] = fmt.Sprintf(`
module bindings.%s.tinyscreen;

binding tinyScreen {
  query pattern callExpr where callee.path == "tiny_screen"
  emit check code.TinyScreen at call {
    covers path {
      from: call
      to: call
    }
  }
}
`, language)
	}
	for rel, src := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// pinDataRoot points the package's data directory at root for the duration of the
// test, restoring whatever it was before.
func pinDataRoot(t *testing.T, root string) {
	t.Helper()
	old, _ := datadir.Lookup()
	datadir.Set(root)
	t.Cleanup(func() { datadir.Set(old) })
}

// shipCorpusWorkList writes the corpus's own work list, one pair per line.
func shipCorpusWorkList(t *testing.T, root string, pairs ...string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(corpusWorkList))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "# the corpus's own orphan work list\n"
	for _, pair := range pairs {
		body += pair + "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// corpusFailures inspects the corpus pinned at root and returns the ways it falls
// short of the work list it is held to.
func corpusFailures(t *testing.T) []string {
	t.Helper()
	cat, err := Inspect(InspectOptions{Kind: "all", Max: 1 << 30})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	excluded := map[string]bool{}
	for _, threat := range readFixtureLines(t, "testdata/threats_without_controls.txt") {
		excluded[threat] = true
	}
	listed, source := workList(t)
	return workListFailures(cat, excluded, listed, source)
}

// A corpus that ships its own work list is held to that list and to nothing else.
// This is the leg that used to need an engine change to land beside the binding: a
// language's first check for a threat resolves the pair, and the pair leaves the
// list in the same tree that binds it, while the snapshot versioned beside the
// engine still describes the corpora that ship no list of their own.
func TestACorpusOwnsTheWorkListItShips(t *testing.T) {
	for _, test := range []struct {
		name     string
		language string
		screen   bool
		listed   []string
	}{
		// The pair is resolved in this corpus, so it is off the list here however
		// many other corpora still list it -- ruby is on the engine's snapshot.
		{name: "resolved", language: "ruby", screen: true},
		// The pair is open in this corpus, so it is on the list here even though no
		// snapshot beside the engine has ever heard of it -- go is not on the one
		// this repository versions.
		{name: "open", language: "go", listed: []string{"request_forgery.Ssrf\tgo"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := writeTinyCorpus(t, test.language, test.screen)
			shipCorpusWorkList(t, root, test.listed...)
			pinDataRoot(t, root)

			if failures := corpusFailures(t); len(failures) != 0 {
				t.Errorf("want the corpus held to its own list, got:\n\t%s", strings.Join(failures, "\n\t"))
			}
		})
	}
}

// Shipping a list is not an exemption. A corpus that lists a pair it has already
// resolved, or omits one it has not, fails exactly as it would against the engine's
// snapshot -- so a tree cannot use its own list to retire work it never did.
func TestACorpusCannotExemptItselfWithTheWorkListItShips(t *testing.T) {
	for _, test := range []struct {
		name     string
		language string
		screen   bool
		listed   []string
		want     string
	}{
		{
			name:     "a resolved pair still listed",
			language: "ruby",
			screen:   true,
			listed:   []string{"request_forgery.Ssrf\truby"},
			want:     "resolved but still listed in exports/orphaned_sinks.tsv: request_forgery.Ssrf\truby",
		},
		{
			name:     "an open pair left off the list",
			language: "go",
			listed:   nil,
			want:     "new orphaned sink, and no check in that language can clear it: request_forgery.Ssrf\tgo",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := writeTinyCorpus(t, test.language, test.screen)
			shipCorpusWorkList(t, root, test.listed...)
			pinDataRoot(t, root)

			failures := corpusFailures(t)
			if len(failures) != 1 || failures[0] != test.want {
				t.Errorf("want exactly %q, got:\n\t%s", test.want, strings.Join(failures, "\n\t"))
			}
		})
	}
}

// missingFrom returns the entries of a that do not appear in b.
func missingFrom(a, b []string) []string {
	have := make(map[string]bool, len(b))
	for _, s := range b {
		have[s] = true
	}
	var out []string
	for _, s := range a {
		if !have[s] {
			out = append(out, s)
		}
	}
	return out
}
