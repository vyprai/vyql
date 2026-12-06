package treesitter_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

func TestCSharpExtractsCallsInsidePreprocessorBranches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Sample.cs")
	src := `using System;
using System.Runtime.Loader;

class T {
  public static Type GetType(string typeName, bool throwOnError, bool ignoreCase) {
    try {
      return Type.GetType(typeName, throwOnError, ignoreCase);
    } catch {
#if NET5_0_OR_GREATER
      string[] splitName = typeName.Split(',');
      var asm = AssemblyLoadContext.Default.LoadFromAssemblyPath(AppContext.BaseDirectory + splitName[1].Trim() + ".dll");
      return asm.GetType(splitName[0].Trim());
#else
      throw;
#endif
    }
  }
}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractCSharp([]string{path}, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	calls, _ := g.NodesOfType("code.Call")
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		if strings.Contains(n.Prop("callee_path"), "LoadFromAssemblyPath") {
			return
		}
	}
	t.Fatal("expected LoadFromAssemblyPath call inside #if branch to be extracted")
}

func TestCSharpFunctionContextIncludesStructuredTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Sample.cs")
	src := `using System.IO;

class FileService {
  public async Task<File> Create(File file, Stream fileContent, CancellationToken cancellationToken = default) {
    file.NormalizedName = file.Name.Trim().ToLower();
    await fileStorageProvider.Upload(file.Id.ToString(), fileContent, cancellationToken);
    if (file.Extension == ".svg") {
      return file;
    }
    return file;
  }
}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractCSharp([]string{path}, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	calls, _ := g.NodesOfType("code.Call")
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		if n.Prop("callee_path") != "analysis.function.context" || !strings.Contains(n.Prop("str_args"), "name=Create") {
			continue
		}
		tokens := n.Prop("str_args")
		for _, want := range []string{
			"lang=csharp",
			"function_name:Create",
			"param_name:fileContent",
			"param_type:Stream",
			"call_path:fileStorageProvider.Upload",
			"call:Upload",
			"selector:file.NormalizedName",
			"identifier:fileContent",
			"literal:.svg",
		} {
			if !strings.Contains(tokens, want) {
				t.Fatalf("analysis.function.context missing %q in %q", want, tokens)
			}
		}
		return
	}
	t.Fatal("analysis.function.context for Create not found")
}

func TestCSharpFunctionContextExpressionShapeTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Sample.cs")
	src := `class Encoded {
  int Decode(Input input, int count) {
    var a = (int)input.ReadVarUInt32();
    var b = input.ReadVarUInt32() << 8;
    input.SkipBytes(count * sizeof(int));
    count += b;
    checked((int)input.ReadVarUInt32());
    checked(count * sizeof(int));
    checked(count + b);
    return count;
  }
}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractCSharp([]string{path}, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	calls, _ := g.NodesOfType("code.Call")
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		if n.Prop("callee_path") != "analysis.function.context" || !strings.Contains(n.Prop("str_args"), "name=Decode") {
			continue
		}
		tokens := n.Prop("str_args")
		for _, want := range []string{
			"cast_shape:CAST(int,CALL)",
			"binary_shape:CALL<<INT",
			"call_arg_shape:input.SkipBytes:ID*SIZEOF",
			"assign_op_shape:ID+=ID",
			"checked_shape:CAST(int,CALL)",
			"checked_shape:ID*SIZEOF",
			"checked_shape:ID+ID",
		} {
			if !strings.Contains(tokens, want) {
				t.Fatalf("analysis.function.context missing %q in %q", want, tokens)
			}
		}
		return
	}
	t.Fatal("analysis.function.context for Decode not found")
}

// A `ref` written before `partial` is the spelling `ref partial struct`/`ref partial
// class` declarations use, and the grammar cannot read it: the declaration recovered as
// an ERROR node plus a global_statement block, and neither was lowered, so the type's
// methods reached the graph with no function node, no context tokens and no calls.
func TestCSharpExtractsRefPartialTypeMembers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Tokens.cs")
	src := `using System;

namespace Clients
{
    public ref partial struct TokenBuffer
    {
        private string buffer;

        public string Render(string input)
        {
            return input.Trim();
        }
    }

    public ref partial class TokenValidator
    {
        public bool Check(string token)
        {
            return token.Length > 0;
        }
    }
}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractCSharp([]string{path}, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	// The calls the frontend plants in and around each method prove the member reached the
	// graph as a function of its type: the context call names the function, its parameter
	// and the body's own calls, and the parameter-entry call carries the enclosing type's
	// context tokens.
	for _, m := range []struct{ class, method, param, bodyToken string }{
		{"TokenBuffer", "Render", "input", "call:Trim"},
		{"TokenValidator", "Check", "token", "selector:token.Length"},
	} {
		calls, _ := g.NodesOfType("code.Call")
		var context, entry bool
		for _, id := range calls {
			n, _, _ := g.GetNode(id)
			tokens := n.Prop("str_args")
			if !strings.Contains(tokens, "function_name:"+m.method) {
				continue
			}
			switch n.Prop("callee_path") {
			case "analysis.function.context":
				context = strings.Contains(tokens, "name="+m.method) &&
					strings.Contains(tokens, "param_name:"+m.param) &&
					strings.Contains(tokens, m.bodyToken)
			case "analysis.parameter.entry":
				entry = strings.Contains(tokens, "class_name:"+m.class) &&
					strings.Contains(tokens, "param_name:"+m.param)
			}
		}
		if !context || !entry {
			t.Fatalf("%s.%s: function context = %v, typed parameter entry = %v — the %s declaration was not lowered", m.class, m.method, context, entry, m.class)
		}
	}
	// and the body of a member is analysed, not just its signature
	calls, _ := g.NodesOfType("code.Call")
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		if n.Prop("callee_path") == "input.Trim" {
			return
		}
	}
	t.Fatal("call inside TokenBuffer.Render was not extracted")
}

func TestCSharpJwtTokenValidationParametersObservations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Sample.cs")
	src := `class C {
  void A() {
    var first = new TokenValidationParameters {
      ValidateIssuerSigningKey = false,
      RequireSignedTokens = true
    };
    var second = new TokenValidationParameters {
      RequireSignedTokens = false
    };
  }
}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractCSharp([]string{path}, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	calls, _ := g.NodesOfType("code.Call")
	var requireSignedFalse, validateIssuerFalse int
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		switch n.Prop("callee_path") {
		case "analysis.csharp.jwt_require_signed_tokens_false":
			requireSignedFalse++
		case "analysis.csharp.jwt_validate_issuer_signing_key_false":
			validateIssuerFalse++
		}
	}
	if requireSignedFalse != 1 || validateIssuerFalse != 1 {
		t.Fatalf("JWT observations = requireSigned:%d validateIssuer:%d, want 1/1", requireSignedFalse, validateIssuerFalse)
	}
}

func TestCSharpDetectsUnencodedCASTicketQueryParameter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "UrlUtil.cs")
	src := `using System.Web;

class UrlUtil {
  public static string Vulnerable(string ticket, bool gateway) {
    var ub = new EnhancedUriBuilder("https://cas.example/serviceValidate");
    ub.QueryItems.Add(CasAuthentication.TicketValidator.ServiceParameterName, HttpUtility.UrlEncode(BuildService(gateway)));
    ub.QueryItems.Add(CasAuthentication.TicketValidator.ArtifactParameterName, ticket);
    return ub.Uri.AbsoluteUri;
  }

  public static string Fixed(string ticket, bool gateway) {
    var ub = new EnhancedUriBuilder("https://cas.example/serviceValidate");
    ub.QueryItems.Add(CasAuthentication.TicketValidator.ServiceParameterName, HttpUtility.UrlEncode(BuildService(gateway)));
    ub.QueryItems.Add(CasAuthentication.TicketValidator.ArtifactParameterName, HttpUtility.UrlEncode(ticket));
    return ub.Uri.AbsoluteUri;
  }
}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractCSharp([]string{path}, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	calls, _ := g.NodesOfType("code.Call")
	var vulnerable, fixed bool
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		if n.Prop("callee_path") != "analysis.csharp.cas_unencoded_ticket_query_parameter" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "function_name:Vulnerable") {
			vulnerable = true
		}
		if strings.Contains(tokens, "function_name:Fixed") {
			fixed = true
		}
	}
	if !vulnerable {
		t.Fatalf("unencoded CAS ticket query parameter observation was not emitted")
	}
	if fixed {
		t.Fatalf("encoded CAS ticket query parameter was marked vulnerable")
	}
}

// csLowerFiles extracts and lowers one C# program from the given files, in the scanner's own
// resolution mode (imports resolved), so a test can ask about the flows the tracer built.
func csLowerFiles(t *testing.T, files map[string]string) usg.Store {
	t.Helper()
	dir := t.TempDir()
	paths := make([]string, 0, len(files))
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	prog, err := treesitter.ExtractCSharp(paths, dir)
	if err != nil {
		t.Fatalf("ExtractCSharp: %v", err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatalf("Lower: %v", err)
	}
	return g
}

// A generic invocation spells its type arguments inside the callee —
// `_apiClient.GetAsync<MandateDetailUnion>(id)` — and the callee predicates match whole dotted
// segments, so a segment carrying `<…>` matches nothing: not the method's declaration (whose
// name is the bare identifier), not a binding, not a resolution key. No binding could name the
// call site at all, not even to label the sink where it stands. The type arguments are dropped
// from the callee name only; the function-scope context tokens keep the spelling as written,
// which is where a definition asks what a generic argument names
// (`session.Query<ContentItem, ContentItemIndex>`).
func TestCSharpGenericInvocationCalleeNameDropsTypeArguments(t *testing.T) {
	g := csLowerFiles(t, map[string]string{"MandateService.cs": `public class MandateService {
  private readonly IApiClient _apiClient;
  public MandateDetailUnion Fetch(string id) {
    return _apiClient.GetAsync<MandateDetailUnion>(id);
  }
}`})
	calls, _ := g.NodesOfType("code.Call")
	named, contextSpelled := false, false
	for _, id := range calls {
		n, _, _ := g.GetNode(id)
		if path := n.Prop("callee_path"); strings.Contains(path, "<") || strings.Contains(n.Prop("method"), "<") {
			t.Fatalf("callee %q / method %q carries its type arguments into the name a binding must match", path, n.Prop("method"))
		}
		if n.Prop("callee_path") == "_apiClient.GetAsync" {
			if m := n.Prop("method"); m != "GetAsync" {
				t.Fatalf("call %q has method %q", n.Prop("callee_path"), m)
			}
			named = true // the call site is named, so a binding can label it
		}
		if n.Prop("callee_path") == "analysis.function.context" &&
			strings.Contains(n.Prop("str_args"), "call_path:_apiClient.GetAsync<MandateDetailUnion>") {
			contextSpelled = true
		}
	}
	if !named {
		t.Fatal("the generic invocation was not lowered as a call at all")
	}
	if !contextSpelled {
		t.Fatal("the function context token lost the type arguments the call was spelled with")
	}
}
