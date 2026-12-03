package bindings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// The two revisions of the CopyArtifact permission consult, reduced to the
// method the vulnerable/fixed delta lives in. Everything a scope-level
// predicate can see is identical between them: both consult canReadFrom, both
// name expandedProject and project, both compare them with equals. The guard is
// the only fact that separates them, and before the call_guard family it was
// not expressible at all -- a binding could say the consult happens, never that
// it is skipped when the two naming forms of the target agree.
const copyArtifactConsultVulnerable = `class CopyArtifact {
  private String project;

  public void perform(Run build) throws Exception {
    EnvVars env = build.getEnvironment(listener);
    String expandedProject = project;
    expandedProject = env.expand(project);
    Job job = jenkins.getItem(expandedProject, getItemGroup(build), Job.class);
    if (job != null && !expandedProject.equals(project)
        // If projectName is parameterized, need to do permission check on source project.
        && !canReadFrom(job, build)) {
      job = null; // Disallow access
    }
  }

  private boolean canReadFrom(Job job, Run build) {
    return job.getACL().hasPermission(Item.READ);
  }
}`

const copyArtifactConsultFixed = `class CopyArtifact {
  private String project;

  public void perform(Run build) throws Exception {
    EnvVars env = build.getEnvironment(listener);
    String expandedProject = project;
    expandedProject = env.expand(project);
    Job job = jenkins.getItem(expandedProject, getItemGroup(build), Job.class);
    if (job != null && !canReadFrom(job, build)) {
      if (CopyArtifactConfiguration.isMigrationMode()) {
        if (!expandedProject.equals(project)) {
          job = null; // Disallow access
        } else {
          console.println(Messages.CopyArtifact_MigrationOnMissingProject(expandedProject));
        }
      } else {
        job = null; // Disallow access
      }
    }
  }

  private boolean canReadFrom(Job job, Run build) {
    return job.getACL().hasPermission(Item.READ);
  }
}`

// A binding states the honest detection the pairing makes expressible: a
// permission consult whose guard compares two naming forms of the target, so
// the consult is skipped when they agree. The whole path is exercised here --
// the Java frontend's guard tokens, the compiled presence predicate and the
// applicator agreeing on one node -- because the vulnerable/fixed delta is
// where one conjunct sits, nothing a scope-level predicate could ever see.
func TestPresenceCallGuardSeparatesGuardedFromUnconditionalConsult(t *testing.T) {
	sets, err := compileV2BindingsForTest(`
module bindings.java.native;
binding guardedPermissionConsult {
  query pattern presenceNode where node.scope == "function"
    and node.context.callPath contains "getItem"
    and node.context.callGuard contains "canReadFrom=!expandedProject.equals"
  emit issue code.AuthzReview at node
}
`)
	if err != nil {
		t.Fatalf("compile guarded-consult binding: %v", err)
	}
	spec := specFromBindingSet(firstBindingSet(t, sets))

	run := func(t *testing.T, src string) []string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "CopyArtifact.java")
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		prog, err := treesitter.ExtractJava([]string{path}, dir)
		if err != nil {
			t.Fatal(err)
		}
		store, err := lowering.Lower(prog, true)
		if err != nil {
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
			for _, tok := range strings.Split(byID[m.NodeID].Prop("str_args"), "\x00") {
				if strings.HasPrefix(tok, "function_name:") {
					matched = append(matched, strings.TrimPrefix(tok, "function_name:"))
				}
			}
		}
		return matched
	}

	if got := run(t, copyArtifactConsultVulnerable); len(got) != 1 || got[0] != "perform" {
		t.Fatalf("vulnerable revision matched %v, want exactly perform", got)
	}
	if got := run(t, copyArtifactConsultFixed); len(got) != 0 {
		t.Fatalf("fixed revision still matched %v", got)
	}
}

// node.context.callGuard reads its own token family, and the callee rides
// inside the value with the guard, so a predicate about a call the function
// makes unconditionally cannot be answered by a guarded one: `call_path:` is
// not a substring of `call_guard:`, and a guarded consult of one callee does
// not answer for another.
func TestPresenceCallGuardFieldKeepsCalleeAndGuardInOneToken(t *testing.T) {
	sets, err := compileV2BindingsForTest(`
module bindings.java.test;
binding guardedConsult {
  query pattern presenceNode where node.scope == "function" and node.context.callGuard contains "canReadFrom=!expandedProject.equals(project)"
  emit issue code.AuthzReview at node
}
`)
	if err != nil {
		t.Fatalf("parse call-guard context field: %v", err)
	}
	flag := firstBindingSet(t, sets).Mappings[0].Flag
	if flag.Scope != "function" || len(flag.Predicates) != 1 {
		t.Fatalf("flag predicates wrong: %+v", flag)
	}
	pred := flag.Predicates[0]
	if pred.Property != "tokens" || pred.Op != "contains" || pred.Values[0] != "call_guard:canReadFrom=!expandedProject.equals(project)" {
		t.Fatalf("call-guard predicate wrong: %+v", pred)
	}

	shared := []string{"function_name:perform", "call_path:canReadFrom", "call_path:expandedProject.equals"}
	cases := []struct {
		name   string
		tokens []string
		want   int
	}{
		{"guarded consult", append(append([]string{}, shared...), "call_guard:canReadFrom=!expandedProject.equals(project)"), 1},
		{"unconditional consult", append(append([]string{}, shared...), "expr:!expandedProject.equals(project)"), 0},
		{"guard on another callee", append(append([]string{}, shared...), "call_guard:canReadFromLater=!expandedProject.equals(project)"), 0},
		{"guard naming another form", append(append([]string{}, shared...), "call_guard:canReadFrom=!source.equals(dest)"), 0},
	}
	for _, tc := range cases {
		store := usg.NewInMemStore()
		store.AddNode(usg.Node{ID: "ctx", Type: "code.Call", Loc: "CopyArtifact.java:4", Scope: "CopyArtifact.java/perform", Props: map[string]string{
			"callee_path": "analysis.function.context",
			"method":      "context",
			"str_args":    strings.Join(tc.tokens, "\x00"),
		}})
		if got := specFromBindingSet(firstBindingSet(t, sets)).presenceApplicator().Apply(store); len(got) != tc.want {
			t.Fatalf("%s: call-guard flag matches = %d, want %d: %+v", tc.name, len(got), tc.want, got)
		}
	}
}
