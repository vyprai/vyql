package treesitter_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
)

// The CopyArtifact permission consult of CVE-2020-2183 as the vulnerable
// revision spelled it and as 1.44 repaired it. The whole vulnerable/fixed delta
// is where `canReadFrom` sits in the guard: both revisions call it, both mention
// `expandedProject.equals(project)` somewhere in the method, and only the
// guarding says the consult is skipped when the two naming forms of the target
// agree.
const javaCopyArtifactVulnerableSrc = `class CopyArtifact {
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
    if (job == null) {
      throw new AbortException(Messages.CopyArtifact_MissingProject(expandedProject));
    }
  }

  private boolean canReadFrom(Job job, Run build) {
    return job.getACL().hasPermission(Item.READ);
  }
}`

const javaCopyArtifactFixedSrc = `class CopyArtifact {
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
    if (job == null) {
      throw new AbortException(Messages.CopyArtifact_MissingProject(expandedProject));
    }
  }

  private boolean canReadFrom(Job job, Run build) {
    return job.getACL().hasPermission(Item.READ);
  }
}`

// javaContextOf extracts src and returns the named function's context tokens.
func javaContextOf(t *testing.T, src, fn string) []string {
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
	tokens := javaFunctionContextTokens(prog.Modules[0].Body, fn)
	if tokens == nil {
		t.Fatalf("no function context for %s", fn)
	}
	return tokens
}

func javaCallGuards(tokens []string) []string {
	var out []string
	for _, tok := range tokens {
		if strings.HasPrefix(tok, "call_guard:") {
			out = append(out, strings.TrimPrefix(tok, "call_guard:"))
		}
	}
	return out
}

// The consult is guarded by the naming-form comparison only in the vulnerable
// revision. Everything else about the two methods is scope-level text both
// share: the consult, the comparison, the getItem resolution.
func TestJavaCallGuardPairsConsultWithTheNamingFormComparison(t *testing.T) {
	vulnerable := javaCallGuards(javaContextOf(t, javaCopyArtifactVulnerableSrc, "perform"))
	if !javaTokenListContains2(vulnerable, "canReadFrom=!expandedProject.equals(project)") {
		t.Fatalf("vulnerable perform missing the naming-form guard: %v", vulnerable)
	}
	if !javaTokenListContains2(vulnerable, "canReadFrom=job!=null") {
		t.Fatalf("vulnerable perform missing the null guard: %v", vulnerable)
	}

	fixed := javaCallGuards(javaContextOf(t, javaCopyArtifactFixedSrc, "perform"))
	for _, got := range fixed {
		if strings.Contains(got, "canReadFrom=") && strings.Contains(got, "expandedProject.equals") {
			t.Fatalf("fixed perform still guards the consult with the naming form: %v", fixed)
		}
	}
	if !javaTokenListContains2(fixed, "canReadFrom=job!=null") {
		t.Fatalf("fixed perform lost the null guard on the consult: %v", fixed)
	}
	// the fixed revision still consults, still compares, and still carries both
	// as scope-level text -- the guard is the only thing that moved
	tokens := javaContextOf(t, javaCopyArtifactFixedSrc, "perform")
	if !javaTokenListContains(tokens, "call:canReadFrom") || !javaTokenListContains(tokens, "call:equals") {
		t.Fatalf("fixed perform lost the scope-level calls the guard rides on")
	}
}

// The consequence arm of an if is guarded by the condition that held to enter
// it; the alternative arm is entered when that condition failed, so it states
// no guard at all rather than misreport one.
func TestJavaCallGuardCoversIfConsequenceAndNotAlternative(t *testing.T) {
	src := `class Gate {
  void consult(String name) {}

  void vulnerable(String expanded, String raw) {
    if (expanded.equals(raw)) {
      return;
    }
    consult(expanded);
  }

  void shaped(String expanded, String raw) {
    if (!expanded.equals(raw)) {
      consult(expanded);
    } else {
      consult(raw);
    }
  }
}`
	guards := javaCallGuards(javaContextOf(t, src, "shaped"))
	if !javaTokenListContains2(guards, "consult=(!expanded.equals(raw))") {
		t.Fatalf("consequence arm missing its condition as guard: %v", guards)
	}
	for _, got := range guards {
		if strings.HasPrefix(got, "consult=") && !strings.Contains(got, "equals") {
			t.Fatalf("alternative arm reported a guard it cannot state: %v", guards)
		}
	}
	// an unguarded consult states no guard: `consult(expanded)` above runs
	// under the method's own control flow, after the if has returned
	if got := javaCallGuards(javaContextOf(t, src, "vulnerable")); len(got) != 0 {
		t.Fatalf("unguarded consult reported guards: %v", got)
	}
}

// A parenthesised `||` inside an `&&` chain stays one operand, and the operands
// of an `||` chain state nothing: they are reached when their condition failed,
// which this token does not say.
func TestJavaCallGuardStopsAtDisjunctionAndBodiesOfTheirOwn(t *testing.T) {
	src := `class Mixed {
  boolean shortCircuit(String a, String b) {
    return a != null && (a.isEmpty() || matches(b)) && consult(a);
  }
  boolean orOnly(String a, String b) {
    return a.isEmpty() || consult(b);
  }
  boolean lambdaGuard(String a) {
    return a != null && java.util.Arrays.asList(a).stream().anyMatch(x -> consult(x));
  }
  boolean anonGuard(String a) {
    return a != null && new Callable<Boolean>() {
      public Boolean call() { return consult(a); }
    }.call();
  }
  boolean matches(String b) { return true; }
  boolean consult(String a) { return true; }
}`
	guards := javaCallGuards(javaContextOf(t, src, "shortCircuit"))
	if !javaTokenListContains2(guards, "consult=a!=null") {
		t.Fatalf("consult missing the operand ahead of it: %v", guards)
	}
	if !javaTokenListContains2(guards, "consult=(a.isEmpty()||matches(b))") {
		t.Fatalf("consult missing the parenthesised disjunction as one operand: %v", guards)
	}
	if !javaTokenListContains2(guards, "matches=a!=null") {
		t.Fatalf("a call inside a disjunction operand still carries the conjuncts ahead of it: %v", guards)
	}

	if got := javaCallGuards(javaContextOf(t, src, "orOnly")); len(got) != 0 {
		t.Fatalf("an || operand reported a guard: %v", got)
	}
	// the calls that make up the lambda's receiver chain run where the chain
	// sits, so they carry its guard; the body's own call does not
	for _, got := range javaCallGuards(javaContextOf(t, src, "lambdaGuard")) {
		if strings.HasPrefix(got, "consult=") {
			t.Fatalf("a lambda body's call reported the enclosing chain's guard: %v", got)
		}
	}
	// the constructor call itself runs where the chain sits, so it carries the
	// guard; the body's member does not
	for _, got := range javaCallGuards(javaContextOf(t, src, "anonGuard")) {
		if strings.HasPrefix(got, "consult=") {
			t.Fatalf("an anonymous class body's call reported the enclosing chain's guard: %v", got)
		}
	}
}

func javaTokenListContains2(list []string, want string) bool {
	for _, got := range list {
		if got == want {
			return true
		}
	}
	return false
}
