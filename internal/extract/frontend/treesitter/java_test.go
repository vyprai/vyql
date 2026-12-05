package treesitter_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/extract/nir"
	"github.com/vyprai/vyql/internal/usg"
)

func TestJavaExtractsClassBases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "BroadcastRestService.java")
	src := []byte(`class BroadcastRestService extends RestServiceBase implements AutoCloseable {
  public void close() {}
}
class RestServiceBase {}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var walk func([]nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, st := range stmts {
			if c, ok := st.(nir.ClassDef); ok {
				if c.Name == "BroadcastRestService" {
					got = c.Bases
					return
				}
				walk(c.Body)
			}
		}
	}
	for _, mod := range prog.Modules {
		walk(mod.Body)
	}
	want := map[string]bool{"RestServiceBase": true, "AutoCloseable": true}
	if len(got) != len(want) {
		t.Fatalf("bases = %v, want RestServiceBase and AutoCloseable", got)
	}
	for _, base := range got {
		if !want[base] {
			t.Fatalf("unexpected base %q in %v", base, got)
		}
	}
}

func TestJavaFunctionContextIncludesClassBases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "YamlCtor.java")
	src := []byte(`class YamlCtor extends Constructor {
  public Object construct(Node node) {
    return constructMapping(node);
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.function.context" {
			args := n.Prop("str_args")
			if strings.Contains(args, "function_name:construct") &&
				strings.Contains(args, "class_name:YamlCtor") &&
				strings.Contains(args, "class_base:Constructor") {
				return
			}
		}
	}
	t.Fatalf("function context did not include enclosing class base; nodes=%#v", nodes)
}

func TestJavaFunctionContextIncludesModifierTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ChecksumCalculator.java")
	src := []byte(`public final class ChecksumCalculator {
  public static void digest() {
    MessageDigest.getInstance("SHA-1");
  }
}
class PackagePrivateChecksum {
  void digest() {
    MessageDigest.getInstance("SHA-1");
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var sawPublicDigest bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		if strings.Contains(args, "class_name:ChecksumCalculator") &&
			strings.Contains(args, "function_name:digest") &&
			strings.Contains(args, "class_modifier:public") &&
			strings.Contains(args, "class_modifier:final") &&
			strings.Contains(args, "function_modifier:public") &&
			strings.Contains(args, "function_modifier:static") {
			sawPublicDigest = true
		}
		if strings.Contains(args, "class_name:PackagePrivateChecksum") &&
			(strings.Contains(args, "class_modifier:public") || strings.Contains(args, "function_modifier:public")) {
			t.Fatalf("package-private context unexpectedly had public modifier token: %s", args)
		}
	}
	if !sawPublicDigest {
		t.Fatalf("public digest context did not include expected modifier tokens; nodes=%#v", nodes)
	}
}

func TestJavaFunctionContextIncludesReturnTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ResultName.java")
	src := []byte(`public class ResultName {
  private String name;
  public String getName() {
    return hudson.Util.escape(name);
  }
}
class RawResultName {
  private String name;
  public String getName() {
    return name;
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var sawEscaped, sawRaw bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		if strings.Contains(args, "class_name:ResultName") &&
			strings.Contains(args, "function_name:getName") &&
			strings.Contains(args, "return_call_path:hudson.Util.escape") &&
			strings.Contains(args, "return_identifier:name") {
			sawEscaped = true
		}
		if strings.Contains(args, "class_name:RawResultName") &&
			strings.Contains(args, "function_name:getName") &&
			strings.Contains(args, "return_identifier:name") &&
			!strings.Contains(args, "return_call_path:hudson.Util.escape") {
			sawRaw = true
		}
	}
	if !sawEscaped || !sawRaw {
		t.Fatalf("function context did not include return tokens; escaped=%v raw=%v nodes=%#v", sawEscaped, sawRaw, nodes)
	}
}

func TestJavaFunctionContextIncludesChartUrlBuilderTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "AbstractBuildStatChartDimension.java")
	src := []byte(`class AbstractBuildStatChartDimension {
  private BuildStatConfiguration config;

  public Object getRenderer() {
    return new StackedAreaRenderer2() {
      @Override
      public String generateURL(CategoryDataset dataset, int row, int column) {
        DateRange range = (DateRange) dataset.getColumnKey(column);
        StringBuilder sb = new StringBuilder()
          .append("buildHistory?jobFilter=").append(config.getBuildFilters().getJobFilter())
          .append("&start=").append(range.getStart().getTimeInMillis());
        if (config.getBuildFilters().getNodeFilter() != null) {
          sb.append("&nodeFilter=").append(config.getBuildFilters().getNodeFilter());
        }
        return sb.toString();
      }
    };
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		if strings.Contains(args, "function_name:getRenderer") && strings.Contains(args, "identifier:generateURL") {
			for _, want := range []string{
				"call_path:StringBuilder",
				"call_path:config.getBuildFilters.getJobFilter",
				"literal:buildHistory?jobFilter=",
				"literal:&nodeFilter=",
			} {
				if !strings.Contains(args, want) {
					t.Fatalf("generateURL context missing %q; context=%q", want, args)
				}
			}
			return
		}
	}
	t.Fatalf("generateURL context not found; nodes=%#v", nodes)
}

func TestJavaThreadLocalLifecycleContextTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "RequestScopedCache.java")
	src := []byte(`import java.util.LinkedList;
import java.util.List;
class RequestScopedCache {
  private static final ThreadLocal<List<RequestScopedItem>> CACHE = new ThreadLocal<List<RequestScopedItem>>();
  public static void beginRequest() {
    CACHE.set(new LinkedList<RequestScopedItem>());
  }
  public static void endRequest() {
    CACHE.remove();
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var contexts []string
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		contexts = append(contexts, args)
		if strings.Contains(args, "class_name:RequestScopedCache") &&
			strings.Contains(args, "function_name:beginRequest") &&
			strings.Contains(args, "call_path:CACHE.set") {
			return
		}
	}
	t.Fatalf("beginRequest context did not include expected tokens: %#v", contexts)
}

func TestJavaFunctionContextIncludesCallOrderTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Push.java")
	src := []byte(`class Push {
  void doFilter(Request req, Response resp) {
    Meteor.build(req);
    String id = req.getParameter("pushSessionId");
    Session session = manager.getPushSession(id);
    if (session == null) {
      resp.sendError(400);
      return;
    }
    new RequestImpl(session).suspend();
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var contexts []string
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		contexts = append(contexts, args)
		if strings.Contains(args, "function_name:doFilter") &&
			strings.Contains(args, "call_order:Meteor.build>req.getParameter") &&
			strings.Contains(args, "call_order:manager.getPushSession>resp.sendError") &&
			strings.Contains(args, "call_order:resp.sendError>RequestImpl") {
			return
		}
	}
	t.Fatalf("doFilter context did not include expected call order tokens: %#v", contexts)
}

func TestJavaFunctionContextIncludesLdapCrlCredentialReuseTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "LdaptiveResourceCRLFetcher.java")
	src := []byte(`import org.ldaptive.ConnectionConfig;
import org.ldaptive.ConnectionFactory;
import org.ldaptive.DefaultConnectionFactory;

class LdaptiveResourceCRLFetcher {
  private final ConnectionConfig connectionConfig = new ConnectionConfig();

  protected ConnectionFactory prepareConnectionFactory(final String ldapURL) {
    val copiedConfig = ConnectionConfig.copy(this.connectionConfig);
    copiedConfig.setLdapUrl(ldapURL);
    return new DefaultConnectionFactory(copiedConfig);
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	tokens := javaFunctionContextTokens(prog.Modules[0].Body, "prepareConnectionFactory")
	for _, want := range []string{
		"function_name:prepareConnectionFactory",
		"call_path:ConnectionConfig.copy",
		"call:setLdapUrl",
		"call:DefaultConnectionFactory",
	} {
		if !javaTokenListContains(tokens, want) {
			t.Fatalf("prepareConnectionFactory context missing %q: %#v", want, tokens)
		}
	}
	if javaTokenListContains(tokens, "call:setConnectionInitializers") {
		t.Fatalf("vulnerable context unexpectedly had initializer clearing token: %#v", tokens)
	}
}

func TestJavaFunctionContextIncludesNumericLiteralTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "WorldGuard.java")
	src := []byte(`class WorldGuard {
  void testCoords(int x, int z) {
    if (x > 30000000 || z < -30000000) {
      throw new RuntimeException();
    }
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		if strings.Contains(args, "function_name:testCoords") && strings.Contains(args, "literal:30000000") {
			return
		}
	}
	t.Fatalf("testCoords context did not include numeric literal token; nodes=%#v", nodes)
}

func TestJavaSensitiveMetadataExportContextTokens(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "Publisher.java")
	src := []byte(`
class Publisher {
  String repoSource;
  String gh() { return repoSource; }
  void vulnerable(JsonObject data, DBBuilder db) {
    data.add("repoSource", gh());
    for (JsonProperty p : data.getProperties()) {
      db.metadata(p.getName(), p.getValue().asString());
    }
  }
  void fixed(JsonObject data, DBBuilder db) {
    for (JsonProperty p : data.getProperties()) {
      db.metadata(p.getName(), p.getValue().asString());
    }
    data.add("repoSource", gh());
  }
}
class JsonObject { Iterable<JsonProperty> getProperties(){return null;} void add(String k, String v){} }
class JsonProperty { String getName(){return "";} JsonValue getValue(){return null;} }
class JsonValue { String asString(){return "";} }
class DBBuilder { void metadata(String k, String v){} }
`)
	if err := os.WriteFile(file, src, 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{file}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "vulnerable", "metadata_export_after_sensitive_key:repoSource") {
		t.Fatalf("vulnerable context missing sensitive metadata export token: %#v", prog.Modules[0].Body)
	}
	if javaFunctionContextContains(prog.Modules[0].Body, "fixed", "metadata_export_after_sensitive_key:repoSource") {
		t.Fatalf("fixed context should not contain sensitive metadata export token: %#v", prog.Modules[0].Body)
	}
}

func TestJavaSensitiveMetadataExportContextTokensSurviveLargeFunction(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "Publisher.java")
	var filler strings.Builder
	for i := 0; i < 700; i++ {
		filler.WriteString("\n    data.add(\"field")
		filler.WriteString(strconv.Itoa(i))
		filler.WriteString("\", \"value\");")
	}
	src := []byte(`
class Publisher {
  String repoSource;
  String gh() { return repoSource; }
  void vulnerable(JsonObject data, DBBuilder db) {` + filler.String() + `
    data.add("repoSource", gh());
    for (JsonProperty p : data.getProperties()) {
      db.metadata(p.getName(), p.getValue().asString());
    }
  }
}
class JsonObject { Iterable<JsonProperty> getProperties(){return null;} void add(String k, String v){} }
class JsonProperty { String getName(){return "";} JsonValue getValue(){return null;} }
class JsonValue { String asString(){return "";} }
class DBBuilder { void metadata(String k, String v){} }
`)
	if err := os.WriteFile(file, src, 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{file}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.function.context" &&
			strings.Contains(n.Prop("str_args"), "metadata_export_after_sensitive_key:repoSource") {
			return
		}
	}
	t.Fatalf("large function context lost sensitive metadata export token")
}

func TestJavaFunctionContextIncludesCatchTypes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "HandlerHelper.java")
	src := []byte(`import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

class HandlerHelper {
  static boolean isPathUnsafe(String path) {
    try {
      path = URLDecoder.decode(path, StandardCharsets.UTF_8.name());
    } catch (UnsupportedEncodingException e) {
      throw new RuntimeException(e);
    } catch (IllegalArgumentException ex) {
      // Check the decoded path as-is.
    }
    return path.contains("..");
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "isPathUnsafe", "catch_type:UnsupportedEncodingException") {
		t.Fatalf("function context did not include UnsupportedEncodingException catch type")
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "isPathUnsafe", "catch_type:IllegalArgumentException") {
		t.Fatalf("function context did not include IllegalArgumentException catch type")
	}
}

func javaFunctionContextContains(stmts []nir.Stmt, name, token string) bool {
	for _, st := range stmts {
		switch x := st.(type) {
		case nir.ClassDef:
			if javaFunctionContextContains(x.Body, name, token) {
				return true
			}
		case nir.FuncDef:
			if x.Name != name {
				continue
			}
			for _, got := range x.ContextTokens {
				if got == token {
					return true
				}
			}
		}
	}
	return false
}

func javaFunctionContextTokens(stmts []nir.Stmt, name string) []string {
	for _, st := range stmts {
		switch x := st.(type) {
		case nir.ClassDef:
			if got := javaFunctionContextTokens(x.Body, name); got != nil {
				return got
			}
		case nir.FuncDef:
			if x.Name == name {
				return x.ContextTokens
			}
		}
	}
	return nil
}

func javaTokenListContains(tokens []string, want string) bool {
	for _, got := range tokens {
		if got == want {
			return true
		}
	}
	return false
}

func TestJavaFunctionContextExpressionShapeTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "BCrypt.java")
	src := []byte(`class BCrypt {
  int vulnerable(int cost) {
    return 1 << cost;
  }
  long fixed(int cost) {
    return 1L << cost;
  }
  Object safeDecryptPreMasterSecret(byte[] input) throws Exception {
    byte[] secret = input;
    if (secret.length == 48) {
      return createSecret(secret);
    }
    return createSecret(secret[0]);
  }
  Object createSecret(Object m) { return m; }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "vulnerable", "binary_shape:INT<<ID") {
		t.Fatalf("vulnerable context missing INT shift shape: %#v", javaFunctionContextTokens(prog.Modules[0].Body, "vulnerable"))
	}
	if !javaHasAnalysisCall(prog.Modules[0].Body, "analysis.integer_size.int_shift") {
		t.Fatalf("vulnerable int shift did not emit analysis observation")
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "fixed", "binary_shape:LONG<<ID") {
		t.Fatalf("fixed context missing LONG shift shape: %#v", javaFunctionContextTokens(prog.Modules[0].Body, "fixed"))
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "safeDecryptPreMasterSecret", "index_shape:ID[INT]") {
		t.Fatalf("premaster context missing index shape: %#v", javaFunctionContextTokens(prog.Modules[0].Body, "safeDecryptPreMasterSecret"))
	}
	if !javaFunctionContextContains(prog.Modules[0].Body, "safeDecryptPreMasterSecret", "length_check:length_==_48") {
		t.Fatalf("premaster context missing length check: %#v", javaFunctionContextTokens(prog.Modules[0].Body, "safeDecryptPreMasterSecret"))
	}
}

func TestJavaUnverifiedKeyIdPathResolveObservation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "MasterkeyFileLoadingStrategy.java")
	src := []byte(`import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;

class Vault {
  Path getPath() { return Path.of("/vault"); }
}
class MasterkeyFileAccess {
  Object load(Path path, Object passphrase) { return null; }
}
class Constants {
  static final String MASTERKEY_FILENAME = "masterkey.cryptomator";
}
class MasterkeyFileLoadingStrategy {
  private final Vault vault = new Vault();
  private final MasterkeyFileAccess masterkeyFileAccess = new MasterkeyFileAccess();
  private Object passphrase;

  Object vulnerable(URI keyId) throws Exception {
    Path filePath = vault.getPath().resolve(keyId.getSchemeSpecificPart());
    if (!Files.exists(filePath)) {
      filePath = Path.of("/chosen/masterkey.cryptomator");
    }
    Object masterkey = masterkeyFileAccess.load(filePath, passphrase);
    if (filePath.startsWith(vault.getPath())) {
      System.out.println(filePath);
    }
    return masterkey;
  }

  Object fixed(URI keyId) throws Exception {
    if (!Constants.MASTERKEY_FILENAME.equals(keyId.getSchemeSpecificPart())) {
      System.out.println(keyId.getSchemeSpecificPart());
    }
    Path filePath = vault.getPath().resolve(Constants.MASTERKEY_FILENAME);
    if (!Files.exists(filePath)) {
      filePath = Path.of("/chosen/masterkey.cryptomator");
    }
    return masterkeyFileAccess.load(filePath, passphrase);
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !javaFuncHasAnalysisCall(prog.Modules[0].Body, "vulnerable", "analysis.java.unverified_keyid_path_resolve") {
		t.Fatalf("vulnerable keyId path resolution did not emit observation: %#v", javaFunctionContextTokens(prog.Modules[0].Body, "vulnerable"))
	}
	if javaFuncHasAnalysisCall(prog.Modules[0].Body, "fixed", "analysis.java.unverified_keyid_path_resolve") {
		t.Fatalf("fixed keyId path resolution should not emit observation: %#v", javaFunctionContextTokens(prog.Modules[0].Body, "fixed"))
	}
}

func javaHasAnalysisCall(stmts []nir.Stmt, path string) bool {
	for _, st := range stmts {
		switch x := st.(type) {
		case nir.ClassDef:
			if javaHasAnalysisCall(x.Body, path) {
				return true
			}
		case nir.FuncDef:
			if javaHasAnalysisCall(x.Body, path) {
				return true
			}
		case nir.Block:
			if javaHasAnalysisCall(x.Stmts, path) {
				return true
			}
		case nir.ExprStmt:
			if c, ok := x.Value.(nir.Call); ok && c.Path == path {
				return true
			}
		}
	}
	return false
}

func javaFuncHasAnalysisCall(stmts []nir.Stmt, funcName, path string) bool {
	for _, st := range stmts {
		switch x := st.(type) {
		case nir.ClassDef:
			if javaFuncHasAnalysisCall(x.Body, funcName, path) {
				return true
			}
		case nir.FuncDef:
			if x.Name == funcName {
				return javaHasAnalysisCall(x.Body, path)
			}
		}
	}
	return false
}

func TestJavaEnhancedForBindsElementToIterable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "C.java")
	src := []byte(`class C {
  void h(String[] streamIds) {
    for (String id : streamIds) {
      logger.warn("x", id);
    }
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasEnhancedForBinding(prog.Modules, "id", "streamIds") {
		t.Fatalf("enhanced for did not bind id to streamIds")
	}
}

func hasEnhancedForBinding(mods []nir.Module, target, source string) bool {
	var walkStmts func([]nir.Stmt) bool
	exprName := func(e nir.Expr) string {
		if n, ok := e.(nir.Name); ok {
			return n.ID
		}
		return ""
	}
	walkStmts = func(stmts []nir.Stmt) bool {
		for _, st := range stmts {
			switch x := st.(type) {
			case nir.ClassDef:
				if walkStmts(x.Body) {
					return true
				}
			case nir.FuncDef:
				if walkStmts(x.Body) {
					return true
				}
			case nir.Loop:
				if len(x.Body) > 0 {
					if a, ok := x.Body[0].(nir.Assign); ok && len(a.Targets) == 1 &&
						a.Targets[0] == target && exprName(a.Value) == source {
						return true
					}
				}
				if walkStmts(x.Body) {
					return true
				}
			case nir.Block:
				if walkStmts(x.Stmts) {
					return true
				}
			}
		}
		return false
	}
	for _, mod := range mods {
		if walkStmts(mod.Body) {
			return true
		}
	}
	return false
}

func TestJavaExtractsAnonymousClassBody(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ExecuteKatalonStudioHelper.java")
	src := []byte(`package com.katalon.jenkins.plugin.helper;

import hudson.remoting.Callable;
import org.jenkinsci.remoting.RoleChecker;

public class ExecuteKatalonStudioHelper {
    public static boolean executeKatalon(Launcher launcher) {
        return launcher.getChannel().call(new Callable<Boolean, Exception>() {
            @Override
            public Boolean call() throws Exception {
                return KatalonUtils.executeKatalon();
            }
            @Override
            public void checkRoles(RoleChecker roleChecker) throws SecurityException {
            }
        });
    }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	var methods []string
	var anonClass *nir.ClassDef
	var walk func([]nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, st := range stmts {
			switch x := st.(type) {
			case nir.ClassDef:
				if x.Name == "" && anonClass == nil {
					cp := x
					anonClass = &cp
				}
				walk(x.Body)
			case nir.FuncDef:
				methods = append(methods, x.Name)
				walk(x.Body)
			}
		}
	}
	for _, mod := range prog.Modules {
		walk(mod.Body)
	}
	if anonClass == nil {
		t.Fatalf("no anonymous ClassDef extracted; methods = %v", methods)
	}
	if len(anonClass.Bases) != 1 || anonClass.Bases[0] != "Callable" {
		t.Fatalf("anonymous class bases = %v, want [Callable]", anonClass.Bases)
	}
	want := map[string]bool{"call": false, "checkRoles": false}
	for _, m := range methods {
		if _, ok := want[m]; ok {
			want[m] = true
		}
	}
	for m, seen := range want {
		if !seen {
			t.Fatalf("anonymous class member %q not extracted; methods = %v", m, methods)
		}
	}
}

func TestJavaExtractsEnumConstantBody(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ConfigSetsHandler.java")
	src := []byte(`package org.apache.solr.handler.admin;

import java.util.Map;

public class ConfigSetsHandler {
    enum ConfigSetOperation {
        CREATE_OP("create") {
            @Override
            Map<String, Object> call(SolrQueryRequest req) throws Exception {
                String base = req.getParams().get("baseConfigSet");
                return copy(base);
            }
        },
        PLAIN_OP("plain");

        String action;
        ConfigSetOperation(String action) { this.action = action; }
        abstract Map<String, Object> call(SolrQueryRequest req) throws Exception;
    }

    static Map<String, Object> copy(String s) { return null; }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	var constantClass *nir.ClassDef
	var callDef *nir.FuncDef
	var walk func([]nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, st := range stmts {
			switch x := st.(type) {
			case nir.ClassDef:
				if x.Name == "CREATE_OP" && constantClass == nil {
					cp := x
					constantClass = &cp
				}
				walk(x.Body)
			case nir.FuncDef:
				if x.Name == "call" && callDef == nil {
					cp := x
					callDef = &cp
				}
				walk(x.Body)
			}
		}
	}
	for _, mod := range prog.Modules {
		walk(mod.Body)
	}
	if constantClass == nil {
		t.Fatal("no ClassDef extracted for the constant-specific body")
	}
	if len(constantClass.Bases) != 1 || constantClass.Bases[0] != "ConfigSetOperation" {
		t.Fatalf("constant class bases = %v, want [ConfigSetOperation]", constantClass.Bases)
	}
	if callDef == nil {
		t.Fatal("the constant body's call method was not extracted")
	}
	found := false
	for _, tok := range callDef.ContextTokens {
		if tok == "class_name:CREATE_OP" {
			found = true
		}
	}
	if !found {
		t.Fatalf("constant body method carries no class_name:CREATE_OP context; tokens = %v", callDef.ContextTokens)
	}
}

func TestJavaFieldInitTokensCarryStaticNess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Pools.java")
	src := []byte(`package io.example;

import io.netty.util.concurrent.FastThreadLocal;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.HashMap;

public class Pools {
  private final FastThreadLocal<InProgressTail> current = new FastThreadLocal<>();
  private static final FastThreadLocal<Cached> shared = new FastThreadLocal<>();
  private final AtomicInteger count = new AtomicInteger();
  private final HashMap<String, String> map = new HashMap<>();
  private final HashMap<String, String> again = new HashMap<>();
  private final FastThreadLocal<Other> named = otherFactory.build();

  protected static final class Nested {
    private final FastThreadLocal<NestedTail> own = new FastThreadLocal<>();
    public void run() {}
  }

  interface Holder {
    FastThreadLocal<Holder> GLOBAL = new FastThreadLocal<>();
  }

  public void submit() {}
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string][]string{}
	var walk func([]nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, st := range stmts {
			switch x := st.(type) {
			case nir.ClassDef:
				walk(x.Body)
			case nir.FuncDef:
				if _, ok := methods[x.Name]; !ok {
					methods[x.Name] = x.ContextTokens
				}
				walk(x.Body)
			}
		}
	}
	for _, mod := range prog.Modules {
		walk(mod.Body)
	}
	submit, ok := methods["submit"]
	if !ok {
		t.Fatal("submit method not extracted")
	}
	has := func(tok string) bool {
		for _, t := range submit {
			if t == tok {
				return true
			}
		}
		return false
	}
	for _, tok := range []string{
		"instance_field_init:FastThreadLocal",
		"static_field_init:FastThreadLocal",
		"instance_field_init:AtomicInteger",
		"instance_field_init:HashMap",
	} {
		if !has(tok) {
			t.Fatalf("submit context lacks %s; tokens = %v", tok, submit)
		}
	}
	if count := strings.Count(strings.Join(submit, "\n"), "instance_field_init:HashMap"); count != 1 {
		t.Fatalf("instance_field_init:HashMap appears %d times, want the deduped 1", count)
	}
	if strings.Contains(strings.Join(submit, "\n"), "instance_field_init:Other") {
		t.Fatal("a field initialized by a call, not a construction, carries an init token")
	}
	run, ok := methods["run"]
	if !ok {
		t.Fatal("nested class run method not extracted")
	}
	joined := strings.Join(run, "\n")
	if !strings.Contains(joined, "instance_field_init:FastThreadLocal") {
		t.Fatalf("nested class method lacks its own field token; tokens = %v", run)
	}
	if strings.Contains(joined, "instance_field_init:HashMap") {
		t.Fatal("the enclosing class's field tokens smear onto the nested class")
	}
}

func TestJavaFieldInitTokensInterfaceAndAnonymousClass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Registries.java")
	src := []byte(`package io.example;

import io.netty.util.concurrent.FastThreadLocal;

public class Registries {
  interface Holder {
    FastThreadLocal<Holder> GLOBAL = new FastThreadLocal<>();
    void use();
  }

  Object watcher = new Object() {
    final FastThreadLocal<Watcher> perBody = new FastThreadLocal<>();
    void keep() {}
  };

  enum Op {
    CREATE() {
      final FastThreadLocal<Op> perConstant = new FastThreadLocal<>();
      void act() {}
    };

    abstract void act();
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJava([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	var walk func([]nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, st := range stmts {
			switch x := st.(type) {
			case nir.ClassDef:
				walk(x.Body)
			case nir.FuncDef:
				if _, ok := tokens[x.Name]; !ok {
					tokens[x.Name] = strings.Join(x.ContextTokens, "\n")
				}
				walk(x.Body)
			}
		}
	}
	for _, mod := range prog.Modules {
		walk(mod.Body)
	}
	for name, want := range map[string]string{
		"use":  "static_field_init:FastThreadLocal",
		"keep": "instance_field_init:FastThreadLocal",
		"act":  "instance_field_init:FastThreadLocal",
	} {
		got, ok := tokens[name]
		if !ok {
			t.Fatalf("%s method not extracted", name)
		}
		if !strings.Contains(got, want) {
			t.Fatalf("%s context lacks %s; tokens = %q", name, want, got)
		}
		if strings.Contains(got, "instance_field_init:FastThreadLocal") && want == "static_field_init:FastThreadLocal" {
			t.Fatalf("interface field reads as per-instance; tokens = %q", got)
		}
	}
}

// Every Jenkins extension point is two classes: the class that does the work, and a
// nested Descriptor whose @Extension/@Symbol registers it. hashicorp-vault-plugin's
// CVE-2022-23109 fix deletes @Symbol("withVault") from VaultBuildWrapper.DescriptorImpl
// and leaves the masking method in the enclosing class untouched, so the two facts have
// to meet on one event. The enclosing class's context is where they meet.
func TestJavaClassContextCarriesNestedDescriptorAnnotations(t *testing.T) {
	classContextArgs := func(t *testing.T, src, className string) string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "VaultBuildWrapper.java")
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
		nodes, err := g.AllNodes()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.class.context" &&
				strings.Contains(n.Prop("str_args"), "class_name:"+className) {
				return n.Prop("str_args")
			}
		}
		t.Fatalf("no class-context event for %s", className)
		return ""
	}

	const vulnerable = `package com.datapipe.jenkins.vault;

public class VaultBuildWrapper extends SimpleBuildWrapper {
  protected void provideEnvironmentVariablesFromVault(Context context, Run build, EnvVars envVars) {
    valuesToMask.add(secret);
    context.env(envVar.getKey(), envVar.getValue());
  }

  @Extension
  @Symbol("withVault")
  public static class DescriptorImpl extends BuildWrapperDescriptor {
    public boolean isApplicable(AbstractProject<?, ?> item) {
      return true;
    }
  }
}`
	args := classContextArgs(t, vulnerable, "VaultBuildWrapper")
	for _, want := range []string{
		"nested_class_annotation:Extension",
		"nested_class_annotation:Symbol",
		"call_path:context.env", // the sibling behaviour, on the same event
	} {
		if !strings.Contains(args, want) {
			t.Errorf("VaultBuildWrapper class context is missing %q: %q", want, args)
		}
	}
	if strings.Contains(args, "function_name:isApplicable") {
		t.Errorf("the nested Descriptor's members leaked onto the enclosing class: %q", args)
	}
	// the Descriptor's own event still carries the Descriptor's own evidence
	if nested := classContextArgs(t, vulnerable, "DescriptorImpl"); !strings.Contains(nested, "function_name:isApplicable") {
		t.Errorf("DescriptorImpl class context lost its own members: %q", nested)
	}

	const fixed = `package com.datapipe.jenkins.vault;

public class VaultBuildWrapper extends SimpleBuildWrapper {
  protected void provideEnvironmentVariablesFromVault(Context context, Run build, EnvVars envVars) {
    valuesToMask.add(secret);
    context.env(envVar.getKey(), envVar.getValue());
  }

  @Extension
  public static class DescriptorImpl extends BuildWrapperDescriptor {
    public boolean isApplicable(AbstractProject<?, ?> item) {
      return true;
    }
  }
}`
	fixedArgs := classContextArgs(t, fixed, "VaultBuildWrapper")
	if !strings.Contains(fixedArgs, "nested_class_annotation:Extension") {
		t.Errorf("fixed revision lost the annotation it still carries: %q", fixedArgs)
	}
	if strings.Contains(fixedArgs, "nested_class_annotation:Symbol") {
		t.Errorf("deleting @Symbol from the nested class did not remove the token: %q", fixedArgs)
	}
}

// A real-sized class spends the class-context token budget on its first methods'
// evidence (each method contributes its text, params and returns as tokens), so the
// declared name of a method at the bottom of the class is the one fact a class-scope
// binding cannot lose: a serialized-form replacement declared against its readObject
// rejection has to pair two member declarations of the SAME class, and nothing else
// in the data layer carries a declaration name. The names must ride the event past
// the token cap, together.
func TestJavaClassContextCarriesLateMemberNamesOnRealSizedClass(t *testing.T) {
	const fillers = 60
	var src strings.Builder
	src.WriteString("package com.example;\n\nclass GiantSerialForm implements java.io.Serializable {\n")
	for i := 0; i < fillers; i++ {
		src.WriteString("  public void helper" + strconv.Itoa(i) +
			"(int left" + strconv.Itoa(i) + ", String right" + strconv.Itoa(i) + ")" +
			" { helper" + strconv.Itoa(i) + "(0, null); }\n")
	}
	src.WriteString("  public void readObject(java.io.ObjectInputStream in) { throw new java.io.NotSerializableException(); }\n")
	src.WriteString("  private Object writeReplace() { return this; }\n")
	src.WriteString("}\n")

	dir := t.TempDir()
	path := filepath.Join(dir, "GiantSerialForm.java")
	if err := os.WriteFile(path, []byte(src.String()), 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	args := ""
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.class.context" &&
			strings.Contains(n.Prop("str_args"), "class_name:GiantSerialForm") {
			args = n.Prop("str_args")
		}
	}
	if args == "" {
		t.Fatal("no class-context event for GiantSerialForm")
	}
	for _, want := range []string{
		"function_name:helper0",      // below the cap: unchanged
		"function_name:readObject",   // late member: past the cap
		"function_name:writeReplace", // last member: past the cap
	} {
		if !strings.Contains(args, want) {
			t.Errorf("GiantSerialForm class context lost the declaration name %q: %q", want, args)
		}
	}
}

// A value parked on an object by a setter and handed back by a getter has to survive the two
// call boundaries between them: the write is in one method body, the read in another, and only
// the receiver at the call sites ties them together. Java also has to MODEL the write at all —
// `this.v = x` is an assignment whose left side is a field access, and the model has to carry
// that write for the whole stored-value shape to be in the graph.
func TestJavaStoredFieldSurvivesGetterCallBoundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "App.java")
	src := []byte(`class Holder {
  private String v;
  private String safe;
  void setV(String v) { this.v = v; }
  String getV() { return this.v; }
  String getSafe() { return this.safe; }
}
class App {
  void handle(String taint) {
    Holder h = new Holder();
    h.setV(taint);
    sink(h.getV());
    other(h.getSafe());
  }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var source, storedArg, siblingArg string
	for _, n := range nodes {
		switch {
		case n.Type == "code.Param" && n.Prop("name") == "taint":
			source = n.ID
		case n.Prop("callee_path") == "sink":
			storedArg = n.Prop("arg0")
		case n.Prop("callee_path") == "other":
			siblingArg = n.Prop("arg0")
		}
	}
	if source == "" || storedArg == "" || siblingArg == "" {
		t.Fatalf("missing nodes: source=%q sink arg=%q sibling arg=%q", source, storedArg, siblingArg)
	}
	reachable, err := usg.BFS(g, source, "FLOWS", 40)
	if err != nil {
		t.Fatal(err)
	}
	if !reachable[storedArg] {
		t.Fatalf("value stored by setV did not reach the getV read at the sink")
	}
	if reachable[siblingArg] {
		t.Fatalf("taint on field v leaked into the sibling field safe")
	}
}

// The shape rank 2289 is blocked on, with the session store taken out: a constructor stores a
// request value on a field spelled without `this.` -- Java's usual form -- and a getter hands it
// back to a consumer that renders it. Java declares no `this.`, so the write is a bare
// assignment and the read a bare identifier; both have to resolve to the field.
func TestJavaConstructorStoredBareFieldReachesGetter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "App.java")
	src := []byte(`class SessionInformations {
    private final String remoteAddr;
    private final String safe;

    SessionInformations(HttpServletRequest httpRequest) {
        remoteAddr = httpRequest.getHeader("X-Forwarded-For");
    }

    String getRemoteAddr() {
        return remoteAddr;
    }

    String getSafe() {
        return safe;
    }
}

class Report {
    void writeSession(SessionInformations session) {
        sink(session.getRemoteAddr());
        other(session.getSafe());
    }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var source, storedArg, siblingArg string
	for _, n := range nodes {
		switch {
		case n.Prop("callee_path") == "httpRequest.getHeader":
			source = n.ID
		case n.Prop("callee_path") == "sink":
			storedArg = n.Prop("arg0")
		case n.Prop("callee_path") == "other":
			siblingArg = n.Prop("arg0")
		}
	}
	if source == "" || storedArg == "" || siblingArg == "" {
		t.Fatalf("missing nodes: source=%q sink arg=%q sibling arg=%q", source, storedArg, siblingArg)
	}
	reachable, err := usg.BFS(g, source, "FLOWS", 40)
	if err != nil {
		t.Fatal(err)
	}
	if !reachable[storedArg] {
		t.Fatalf("the header the constructor stored on the field did not reach the getter that returns it")
	}
	if reachable[siblingArg] {
		t.Fatalf("taint on field remoteAddr leaked into the sibling field safe")
	}
}

// A Java lambda is a lambda: its parameter is a parameter and its body is a body, so the
// value `apply(v -> { sink(v); }, input)` is handed reaches the sink inside the lambda.
// A lambda lowered as a generic Seq leaves the name `v` resolving to whatever the enclosing
// scope binds, so nothing the call was handed reaches the sink — the shape CVE-2024-4536's
// own credential flow is written in.
func TestJavaHigherOrderCallCarriesArgumentIntoLambdaBody(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "TransferCallback.java")
	src := []byte(`import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class TransferCallback {
  private final Applier applier = new Applier();
  private final Statement statement;

  public void record(HttpServletRequest request) {
    String input = request.getParameter("name");
    applier.apply(value -> {
      try {
        statement.execute("SELECT * FROM users WHERE name = '" + value + "'");
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }, input);
  }

  static class Applier {
    interface Fn { void apply(String value); }
    void apply(Fn fn, String value) { fn.apply(value); }
  }
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var source, sink string
	for _, n := range nodes {
		switch n.Prop("callee_path") {
		case "request.getParameter":
			source = n.ID
		case "statement.execute":
			sink = n.Prop("arg0")
		}
	}
	if source == "" || sink == "" {
		t.Fatalf("missing source or sink arg; source=%q sink=%q", source, sink)
	}
	reachable, err := usg.BFS(g, source, "FLOWS", 20)
	if err != nil {
		t.Fatal(err)
	}
	if !reachable[sink] {
		t.Fatal("the request parameter did not reach the sink inside the lambda's body")
	}
}

// A field lowers to a bare assignment, so the modifiers that carry its annotations
// reached no node and no context token: a validation constraint added to an entity
// field -- the whole of a fix that says "this column now matches a pattern" -- was
// invisible to every binding, and nothing could separate the two revisions of it.
// The constraint has to be readable from both scopes a binding writes: the class the
// field belongs to, and the methods of that class that do the updating.
func TestJavaFieldAnnotationTokensReachClassAndFunctionContext(t *testing.T) {
	const vulnerable = `package com.example.profile;

import jakarta.persistence.Entity;

@Entity
public class UserProfile {
  @Id
  private Long id;

  private String nickname;

  public void update(String candidate) {
    this.nickname = candidate;
  }
}`
	const fixed = `package com.example.profile;

import jakarta.persistence.Entity;
import jakarta.validation.constraints.Pattern;

@Entity
public class UserProfile {
  @Id
  private Long id;

  @Pattern(regexp = "^[A-Za-z0-9_]+$", groups = UpdateGroup.class)
  private String nickname;

  public void update(String candidate) {
    this.nickname = candidate;
  }
}`

	// methodTokens lowers src and returns the ContextTokens of the named method.
	methodTokens := func(t *testing.T, src, method string) []string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "UserProfile.java")
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		prog, err := treesitter.ExtractJava([]string{path}, dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		var collect func([]nir.Stmt)
		collect = func(stmts []nir.Stmt) {
			for _, st := range stmts {
				switch x := st.(type) {
				case nir.ClassDef:
					collect(x.Body)
				case nir.FuncDef:
					if x.Name == method && out == nil {
						out = x.ContextTokens
					}
					collect(x.Body)
				}
			}
		}
		for _, mod := range prog.Modules {
			collect(mod.Body)
		}
		if out == nil {
			t.Fatalf("%s method not extracted", method)
		}
		return out
	}

	// classContextTokens lowers src and returns the tokens of the named class's own
	// class-context event. The event's first token is the class's own name: a nested
	// class's methods carry the enclosing names too, so a substring match on
	// `class_name:X` cannot tell one event from another.
	classContextTokens := func(t *testing.T, src, className string) []string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "UserProfile.java")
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
		nodes, err := g.AllNodes()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.class.context" {
				continue
			}
			toks := strings.Split(n.Prop("str_args"), "\x00")
			if len(toks) > 0 && toks[0] == "class_name:"+className {
				return toks
			}
		}
		t.Fatalf("no class-context event for %s", className)
		return nil
	}

	has := func(toks []string, want string) bool {
		for _, tok := range toks {
			if tok == want {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct{ name, src string }{
		{"vulnerable", vulnerable},
		{"fixed", fixed},
	} {
		for _, scope := range []struct {
			what string
			toks []string
		}{
			{"method", methodTokens(t, tc.src, "update")},
			{"class", classContextTokens(t, tc.src, "UserProfile")},
		} {
			// what the fix leaves alone is still reported at both scopes
			if !has(scope.toks, "field_annotation:Id") {
				t.Errorf("%s %s context lacks the field's @Id: %q", tc.name, scope.what, scope.toks)
			}
			// the fix is one annotation on one field; that is all that may differ
			for _, want := range []string{
				"field_annotation:Pattern",
				`field_annotation_arg:regexp="^[A-Za-z0-9_]+$"`,
				`field_annotation_arg:Pattern:regexp="^[A-Za-z0-9_]+$"`,
				"field_annotation_arg:Pattern:groups=UpdateGroup.class",
			} {
				if got := has(scope.toks, want); got != (tc.name == "fixed") {
					t.Errorf("%s %s context: %q present=%v, want %v", tc.name, scope.what, want, got, tc.name == "fixed")
				}
			}
		}
	}

	// the channels stay distinct: a field's annotation is not also reported as one of the
	// method's own, so a binding over `annotation` keeps meaning the declaration it sits on.
	fixedMethod := methodTokens(t, fixed, "update")
	for _, leaked := range []string{"annotation:Pattern", "annotation:Id", "annotation_arg:"} {
		if has(fixedMethod, leaked) {
			t.Errorf("a field's annotation reached the method's own annotation channel %q: %q", leaked, fixedMethod)
		}
	}
}

// The per-class save/restore that fieldInitTokens already has: a nested class does not
// hold its enclosing class's fields, so the enclosing body's annotation facts must not
// reach the nested class's members -- and the nested class's own must not smear onto the
// enclosing class's context event.
func TestJavaFieldAnnotationTokensStayPerClass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Outer.java")
	src := []byte(`public class Outer {
  @Pattern(regexp = "outer")
  private String outerField;

  public static class Inner {
    @Size(max = 4)
    private String innerField;

    public void keep() {}
  }

  public void run() {}
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	byClass := map[string][]string{}
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.class.context" {
			continue
		}
		toks := strings.Split(n.Prop("str_args"), "\x00")
		if len(toks) > 0 && strings.HasPrefix(toks[0], "class_name:") {
			byClass[strings.TrimPrefix(toks[0], "class_name:")] = toks
		}
	}
	outer, inner := byClass["Outer"], byClass["Inner"]
	if outer == nil || inner == nil {
		t.Fatalf("missing class-context event; events = %q", byClass)
	}
	has := func(toks []string, want string) bool {
		for _, tok := range toks {
			if tok == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"field_annotation:Pattern", `field_annotation_arg:Pattern:regexp="outer"`} {
		if !has(outer, want) {
			t.Errorf("Outer class context lacks %q: %q", want, outer)
		}
		if has(inner, want) {
			t.Errorf("Inner class context inherited the enclosing field's %q: %q", want, inner)
		}
	}
	if !has(inner, "field_annotation:Size") {
		t.Errorf("Inner class context lacks its own field's annotation: %q", inner)
	}
	if has(outer, "field_annotation:Size") {
		t.Errorf("the nested class's field annotation smeared onto Outer: %q", outer)
	}
}

// An entity whose fields carry the constraints often declares no methods at all: the
// accessors are generated, or nothing in the file reads the field. There is then no
// FuncDef whose context tokens the class-context walk could collect, so the constraint
// has to ride the class's own declaration or it reaches nothing.
func TestJavaFieldAnnotationTokensOnMethodlessClass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Group.java")
	src := []byte(`package com.example.group;

import jakarta.persistence.Entity;
import jakarta.validation.constraints.Pattern;

@Entity
public class Group {
  @jakarta.persistence.Id
  private Long id;

  @Pattern(regexp = "^[a-z][a-z0-9-]{2,31}$", groups = UpdateGroup.class)
  private String nickname;
}`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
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
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var toks []string
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.class.context" {
			continue
		}
		parts := strings.Split(n.Prop("str_args"), "\x00")
		if len(parts) > 0 && parts[0] == "class_name:Group" {
			toks = parts
		}
	}
	if toks == nil {
		t.Fatal("no class-context event for Group")
	}
	has := func(want string) bool {
		for _, tok := range toks {
			if tok == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"field_annotation:Id", // the scoped spelling, recorded under its last segment too
		"field_annotation:jakarta.persistence.Id",
		"field_annotation:Pattern",
		`field_annotation_arg:Pattern:regexp="^[a-z][a-z0-9-]{2,31}$"`,
		"field_annotation_arg:Pattern:groups=UpdateGroup.class",
	} {
		if !has(want) {
			t.Errorf("Group class context lacks %q: %q", want, toks)
		}
	}
}

// The shape rank 3788's fix takes: the two revisions of novel-plus's User
// entity differ ONLY in field annotations -- the fix adds
// `@Pattern(groups = {UpdateGroup.class}, regexp = "...")` to nickName -- so
// the pair separates through the field-annotation channel or not at all. The
// subtlety this pins: the vulnerable revision is NOT annotation-free. Its
// username already carries a @Pattern (for AddGroup), and id's @Null lists
// UpdateGroup among its groups, so neither the annotation's name nor "some arg
// mentions UpdateGroup" separates the revisions. What does is a @Pattern whose
// own groups name UpdateGroup -- the token a binding that judges the
// update-bound field is written against.
func TestJavaFieldAnnotationSeparatesUpdateGroupPatternRevisions(t *testing.T) {
	const vulnerable = `package com.java2nb.novel.entity;

import javax.annotation.Generated;
import javax.validation.constraints.*;

public class User {

    @Null(groups = {AddGroup.class, UpdateGroup.class})
    @Generated("MyBatisGenerator")
    private Long id;

    @NotBlank(groups = {AddGroup.class}, message = "phone required")
    @Pattern(groups = {AddGroup.class}, regexp = "^1[3-9][0-9]{9}$", message = "bad phone")
    @Generated("MyBatisGenerator")
    private String username;

    @Null(groups = {AddGroup.class})
    @Generated("MyBatisGenerator")
    private String nickName;

    @Generated("MyBatisGenerator")
    public String getNickName() {
        return nickName;
    }

    @Generated("MyBatisGenerator")
    public void setNickName(String nickName) {
        this.nickName = nickName;
    }
}`
	// the fix's own constraint, braces, line break and all: the fix commit
	// writes `@Pattern(groups = {\n UpdateGroup.class}, regexp = ...)`.
	const fixed = `package com.java2nb.novel.entity;

import javax.annotation.Generated;
import javax.validation.constraints.*;

public class User {

    @Null(groups = {AddGroup.class, UpdateGroup.class})
    @Generated("MyBatisGenerator")
    private Long id;

    @NotBlank(groups = {AddGroup.class}, message = "phone required")
    @Pattern(groups = {AddGroup.class}, regexp = "^1[3-9][0-9]{9}$", message = "bad phone")
    @Generated("MyBatisGenerator")
    private String username;

    @Null(groups = {AddGroup.class})
    @Pattern(groups = {
        UpdateGroup.class}, regexp = "[一-龥A-Za-z0-9_]{1,20}", message = "bad nickname")
    @Generated("MyBatisGenerator")
    private String nickName;

    @Generated("MyBatisGenerator")
    public String getNickName() {
        return nickName;
    }

    @Generated("MyBatisGenerator")
    public void setNickName(String nickName) {
        this.nickName = nickName;
    }
}`

	has := func(toks []string, want string) bool {
		for _, tok := range toks {
			if tok == want {
				return true
			}
		}
		return false
	}

	// contexts lowers src and returns the User class-context event's tokens and
	// the setNickName function context's tokens: the two scopes a binding
	// judges the entity from.
	contexts := func(t *testing.T, src string) (class, setter []string) {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "User.java")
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
		nodes, err := g.AllNodes()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			if n.Type != "code.Call" {
				continue
			}
			toks := strings.Split(n.Prop("str_args"), "\x00")
			switch {
			case n.Prop("callee_path") == "analysis.class.context" && len(toks) > 0 && toks[0] == "class_name:User":
				class = toks
			case n.Prop("callee_path") == "analysis.function.context" && has(toks, "function_name:setNickName"):
				setter = toks
			}
		}
		if class == nil {
			t.Fatal("no class-context event for User")
		}
		if setter == nil {
			t.Fatal("no function-context event for setNickName")
		}
		return class, setter
	}

	hasPatternArgNamingUpdateGroup := func(toks []string) bool {
		for _, tok := range toks {
			if strings.HasPrefix(tok, "field_annotation_arg:Pattern:") &&
				strings.Contains(tok, "UpdateGroup.class") {
				return true
			}
		}
		return false
	}

	vulnClass, vulnSetter := contexts(t, vulnerable)
	fixClass, fixSetter := contexts(t, fixed)

	// the discriminator: only the fix constrains a field with a Pattern for
	// the update group, and both scopes can read it
	for _, tc := range []struct {
		what string
		vuln []string
		fix  []string
	}{
		{"class context", vulnClass, fixClass},
		{"setNickName context", vulnSetter, fixSetter},
	} {
		if hasPatternArgNamingUpdateGroup(tc.vuln) {
			t.Errorf("%s: the vulnerable revision already carries an UpdateGroup @Pattern arg: %q",
				tc.what, tc.vuln)
		}
		if !hasPatternArgNamingUpdateGroup(tc.fix) {
			t.Errorf("%s: the fixed revision lacks the UpdateGroup @Pattern arg: %q", tc.what, tc.fix)
		}
	}
	// the fix's own spelling, recorded compactly: braces and the line break
	// inside the groups initializer collapse to the one token
	if !has(fixClass, "field_annotation_arg:Pattern:groups={UpdateGroup.class}") {
		t.Errorf("the fixed class context lacks the fix's own groups token: %q", fixClass)
	}

	// what the fix leaves alone reads identically on both revisions, so the
	// annotations the entity already had do not silently change meaning
	for _, want := range []string{
		"field_annotation:Pattern", // username's, AddGroup-only
		"field_annotation:Null",
		"field_annotation:NotBlank",
		"field_annotation:Generated",
		`field_annotation_arg:Pattern:groups={AddGroup.class}`,
	} {
		if !has(vulnClass, want) || !has(fixClass, want) {
			t.Errorf("annotation the fix leaves alone (%q) is not on both revisions: vuln %q fix %q",
				want, vulnClass, fixClass)
		}
	}

	// and nothing BUT the field-annotation evidence differs between the two
	// revisions' class contexts -- the channel is the whole of the separation
	vulnSet := map[string]bool{}
	for _, tok := range vulnClass {
		vulnSet[tok] = true
	}
	for _, tok := range fixClass {
		if vulnSet[tok] {
			continue
		}
		if !strings.HasPrefix(tok, "field_annotation") {
			t.Errorf("the revisions differ beyond field annotations (%q), so something else moved", tok)
		}
	}
}
