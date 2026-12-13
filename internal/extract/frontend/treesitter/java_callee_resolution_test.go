package treesitter_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// javaLowered lowers one Java source and reports the graph.
func javaLowered(t *testing.T, name, src string) usg.Store {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// javaFlows reports whether taint can travel from one node to the other.
func javaFlows(t *testing.T, g usg.Store, from, to usg.Node) bool {
	t.Helper()
	reached, err := usg.BFS(g, from.ID, "FLOWS", 40)
	if err != nil {
		t.Fatal(err)
	}
	return reached[to.ID]
}

// A receiver that is another call's result (`factory().fetch(u)`) is typed by the callee's
// DECLARED return type — the declaration states what the call evaluates to, so the chained
// method dispatches into that class's body. The flink session-job shape: a fetcher obtained
// from a factory, then asked to fetch a job-supplied jar URI.
func TestJavaChainedReceiverDispatchesOnDeclaredReturnType(t *testing.T) {
	g := javaLowered(t, "Fetcher.java", `class HttpArtifactFetcher {
  public static HttpArtifactFetcher getFetcher() {
    return null;
  }

  public Path fetch(String uri) {
    return download(uri);
  }

  Path download(String uri) {
    return null;
  }
}

class JobClient {
  void run(String jarUri) {
    HttpArtifactFetcher.getFetcher().fetch(jarUri);
  }
}`)
	param := javaNode(t, g, "code.Param", "name", "jarUri", "loc", "Fetcher.java:16")
	sinkArg := javaNode(t, g, "code.Arg", "loc", "Fetcher.java:7")
	if !javaFlows(t, g, param, sinkArg) {
		t.Fatalf("jarUri did not reach the fetch body through the factory call's declared return type")
	}
}

// A receiver rooted at a CLASS NAME (`HttpArtifactFetcher.INSTANCE.fetch(u)`) reads one of
// the class's own declared fields — the singleton idiom — and the field's declared type is
// what the receiver holds, so the call dispatches into that class's body.
func TestJavaClassFieldReceiverResolvesTheSingleton(t *testing.T) {
	g := javaLowered(t, "Fetcher.java", `class HttpArtifactFetcher {
  public static final HttpArtifactFetcher INSTANCE = new HttpArtifactFetcher();

  public Path fetch(String uri) {
    return download(uri);
  }

  Path download(String uri) {
    return null;
  }
}

class JobClient {
  void run(String jarUri) {
    HttpArtifactFetcher.INSTANCE.fetch(jarUri);
  }
}`)
	param := javaNode(t, g, "code.Param", "name", "jarUri", "loc", "Fetcher.java:14")
	sinkArg := javaNode(t, g, "code.Arg", "loc", "Fetcher.java:5")
	if !javaFlows(t, g, param, sinkArg) {
		t.Fatalf("jarUri did not reach the fetch body through the class-named singleton field receiver")
	}
}

// A receiver rooted at a class name may read a field the class INHERITS rather than declares:
// Java resolves `Derived.FIELD` through the hierarchy, so the singleton a fetcher base
// declares is the subclass's to name. The declaring class's field declaration is still what
// states what the receiver holds — it is one base further up than the class spelled at the
// call site.
func TestJavaClassFieldReceiverResolvesAnInheritedSingleton(t *testing.T) {
	g := javaLowered(t, "Fetcher.java", `class ArtifactFetcherBase {
  public static final ArtifactFetcherBase INSTANCE = new HttpArtifactFetcher();

  public Path fetch(String uri) {
    return download(uri);
  }

  Path download(String uri) {
    return null;
  }
}

class HttpArtifactFetcher extends ArtifactFetcherBase {
}

class JobClient {
  void run(String jarUri) {
    HttpArtifactFetcher.INSTANCE.fetch(jarUri);
  }
}`)
	param := javaNode(t, g, "code.Param", "name", "jarUri", "loc", "Fetcher.java:17")
	sinkArg := javaNode(t, g, "code.Arg", "loc", "Fetcher.java:5")
	if !javaFlows(t, g, param, sinkArg) {
		t.Fatalf("jarUri did not reach the fetch body through the singleton field the named class inherits")
	}
}

// A bare call to a method the enclosing class declares ABSTRACT runs one of the overriding
// bodies, not the bodyless declaration: the arguments must reach the override's parameters,
// or taint terminates at a declaration that holds no code. The dispatch is reach-only, so
// the call site also keeps the unresolved call's own arg→result edge — the resolution adds
// the route through the body and takes nothing away.
func TestJavaBareAbstractCallReachesTheOverridingBody(t *testing.T) {
	g := javaLowered(t, "JobClient.java", `abstract class JobClient {
  abstract Path fetchArtifact(String jarUri);

  void run(String jarUri) {
    fetchArtifact(jarUri);
  }
}

class SessionJobClient extends JobClient {
  Path fetchArtifact(String jarUri) {
    return download(jarUri);
  }

  Path download(String jarUri) {
    return null;
  }
}`)
	param := javaNode(t, g, "code.Param", "name", "jarUri", "loc", "JobClient.java:4")
	overrideArg := javaNode(t, g, "code.Arg", "loc", "JobClient.java:11")
	if !javaFlows(t, g, param, overrideArg) {
		t.Fatalf("jarUri did not reach the overriding body the abstract call dispatches to")
	}
	call := javaNode(t, g, "code.Call", "callee_path", "fetchArtifact", "loc", "JobClient.java:5")
	if !javaFlows(t, g, param, call) {
		t.Fatalf("the abstract call lost the unresolved call's own arg→result edge")
	}
}

// The three shapes above are one chain in the repository the gap came from: the
// Flink session-job operator reads the jar URI a principal wrote into the custom
// resource at the controller, hands it to an abstract deploy the reconciler base
// calls on its implicit this, whose override calls through a factory result's
// context, whose service path ends at the artifact package's singleton fetcher —
// the body that opens the URL. Each hop above is one of the receiver shapes a
// call frame could not name, so taint surviving the whole chain is what flips the
// rank's split shape from invisible to reported.
func TestJavaSplitReconcilerChainCarriesTaintToTheArtifactFetch(t *testing.T) {
	g := javaLowered(t, "FlinkSessionJobController.java", `package org.apache.flink.kubernetes.operator.controller;

import java.net.HttpURLConnection;
import java.net.URL;

@ControllerConfiguration()
public class FlinkSessionJobController {

    private final AbstractFlinkResourceReconciler reconciler = new SessionJobReconciler();

    public void reconcile(FlinkSessionJob flinkSessionJob, Object josdkContext) throws Exception {
        reconciler.reconcile(flinkSessionJob);
    }
}

abstract class AbstractFlinkResourceReconciler {

    void reconcile(FlinkSessionJob resource) throws Exception {
        deploy(resource);
    }

    abstract void deploy(FlinkSessionJob resource) throws Exception;
}

class SessionJobReconciler extends AbstractFlinkResourceReconciler {

    private final FlinkResourceContextFactory ctxFactory = new FlinkResourceContextFactory();

    @Override
    public void deploy(FlinkSessionJob resource) throws Exception {
        String jarURI = resource.getSpec().getJob().getJarURI();
        ctxFactory.getResourceContext(resource).submitJobToSessionCluster(jarURI);
    }
}

class FlinkResourceContextFactory {

    FlinkResourceContext getResourceContext(FlinkSessionJob resource) {
        return new FlinkResourceContext();
    }
}

class FlinkResourceContext {

    private final ArtifactManager artifactManager = new ArtifactManager();

    void submitJobToSessionCluster(String jarURI) throws Exception {
        artifactManager.fetch(jarURI);
    }
}

class ArtifactManager {

    void fetch(String uri) throws Exception {
        HttpArtifactFetcher.INSTANCE.fetch(uri, null);
    }
}

class HttpArtifactFetcher {

    static final HttpArtifactFetcher INSTANCE = new HttpArtifactFetcher();

    void fetch(String uri, Object destination) throws Exception {
        URL url = new URL(uri);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.connect();
    }
}

class FlinkSessionJob {

    private final FlinkSessionJobSpec spec = new FlinkSessionJobSpec();

    FlinkSessionJobSpec getSpec() {
        return spec;
    }
}

class FlinkSessionJobSpec {

    private final JobSpec job = new JobSpec();

    JobSpec getJob() {
        return job;
    }
}

class JobSpec {

    private String jarURI;

    String getJarURI() {
        return jarURI;
    }
}`)
	cr := javaNode(t, g, "code.Param", "name", "flinkSessionJob", "loc", "FlinkSessionJobController.java:11")
	// The abstract deploy's overriding body: the hop a bodyless declaration cannot carry.
	override := javaNode(t, g, "code.Param", "name", "resource", "loc", "FlinkSessionJobController.java:29")
	if !javaFlows(t, g, cr, override) {
		t.Fatalf("the CR did not reach the deploy override the abstract call dispatches to")
	}
	// The chained receiver's body: submitJobToSessionCluster on the factory result.
	context := javaNode(t, g, "code.Param", "name", "jarURI", "loc", "FlinkSessionJobController.java:47")
	if !javaFlows(t, g, cr, context) {
		t.Fatalf("the CR did not reach the body behind the factory result's chained call")
	}
	// The singleton field receiver's body: the artifact package's own fetcher.
	fetcher := javaNode(t, g, "code.Param", "name", "uri", "loc", "FlinkSessionJobController.java:63")
	if !javaFlows(t, g, cr, fetcher) {
		t.Fatalf("the CR did not reach the fetcher body the class-named singleton receiver holds")
	}
	// And that body spends it on the URL the fetch binding labels.
	fetchArg := javaNode(t, g, "code.Arg", "loc", "FlinkSessionJobController.java:64")
	if !javaFlows(t, g, cr, fetchArg) {
		t.Fatalf("the CR did not reach the URL the fetcher body builds from it")
	}
}
