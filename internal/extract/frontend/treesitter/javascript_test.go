package treesitter_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/extract/nir"
	"github.com/vyprai/vyql/internal/usg"
)

func TestTypeScriptAbstractClassMethodsAreExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "asset.ts")
	src := []byte(`
export abstract class AssetGroup {
  private newRequestWithMetadata(url: string, options: RequestInit): Request {
    return this.adapter.newRequest(url, {headers: options.headers});
  }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "newRequestWithMetadata")
	if !ok {
		t.Fatalf("abstract class method newRequestWithMetadata was not extracted; program=%#v", prog)
	}
	if !funcBodyHasCall(fn.Body, "newRequest") {
		t.Fatalf("abstract class method body did not include adapter.newRequest call; body=%#v", fn.Body)
	}
}

func TestJavaScriptCommandRegexRejectGuardObservation(t *testing.T) {
	dir := t.TempDir()
	guarded := filepath.Join(dir, "guarded.js")
	unguarded := filepath.Join(dir, "unguarded.js")
	if err := os.WriteFile(guarded, []byte("module.exports = function (packageName, registry = '') {\n"+
		"  if (/[`$&{}[;|]/g.test(packageName) || /[`$&{}[;|]/g.test(registry)) {\n"+
		"    return null;\n"+
		"  }\n"+
		"  return require('child_process').execSync(`npm view ${packageName} --registry ${registry}`);\n"+
		"};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unguarded, []byte("module.exports = function (packageName) {\n"+
		"  if (/[`$&{}[;|]/g.test(packageName)) {\n"+
		"    console.warn('bad package name');\n"+
		"  }\n"+
		"  return require('child_process').execSync(`npm view ${packageName}`);\n"+
		"};\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{guarded, unguarded}, dir)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := graph.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	seenGuarded := false
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.javascript.command_argument_regex_guard" {
			continue
		}
		if strings.Contains(n.Prop("loc"), "unguarded.js") {
			t.Fatalf("non-terminating regex check emitted command guard at %s", n.Prop("loc"))
		}
		if strings.Contains(n.Prop("loc"), "guarded.js") {
			seenGuarded = true
		}
	}
	if !seenGuarded {
		t.Fatalf("terminating command regex reject guard was not emitted; nodes=%#v", nodes)
	}
}

// A try statement lowers to an analysis.exception node whose loc is the statement's.
// The loc is not decoration: the presence matcher's same-file guard drops a loc-less
// node from a flow_to walk, so without it no binding could pair a call inside the try
// with the try's exception-containment fact. The one walker serves .js and .ts alike.
func TestJavaScriptTryStatementExceptionNodeCarriesLocation(t *testing.T) {
	for _, file := range []string{"app.js", "app.ts"} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, file)
			src := []byte("function run(cmd) {\n" +
				"  try {\n" +
				"    doWork(cmd);\n" +
				"  } catch (e) {\n" +
				"    cleanup(e);\n" +
				"  }\n" +
				"  unrelated(cmd);\n" +
				"}\n")
			if err := os.WriteFile(path, src, 0o600); err != nil {
				t.Fatal(err)
			}

			prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
			if err != nil {
				t.Fatal(err)
			}
			graph, err := lowering.Lower(prog, true)
			if err != nil {
				t.Fatal(err)
			}
			nodes, err := graph.AllNodes()
			if err != nil {
				t.Fatal(err)
			}
			var exceptions []string
			for _, n := range nodes {
				if n.Type == "code.Exception" && n.Prop("callee_path") == "analysis.exception" {
					exceptions = append(exceptions, n.Prop("loc"))
				}
			}
			if len(exceptions) != 1 {
				t.Fatalf("expected exactly one exception node from the try, got %d (%v)", len(exceptions), exceptions)
			}
			if want := file + ":2"; exceptions[0] != want {
				t.Fatalf("exception node loc = %q, want the try statement's %q", exceptions[0], want)
			}
		})
	}
}

func TestTypeScriptObjectGeneratorMethodsAreExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "login.ts")
	src := []byte(`
const Model = {
  effects: {
    *login() {
      window.location.href = redirect;
    },
  },
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "login")
	if !ok {
		t.Fatalf("object generator method login was not extracted; program=%#v", prog)
	}
	if !funcBodyHasPath(fn.Body, "window.location.href") {
		t.Fatalf("object generator method body did not include location assignment; body=%#v", fn.Body)
	}
}

func TestTypeScriptNestedScalarReassignmentIsExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "table.ts")
	src := []byte(`
export function createTablePopper(popperContent: string) {
  function renderContent() {
    popperContent = escapeHtml(popperContent)
    content.innerHTML = popperContent
  }
  return renderContent()
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "renderContent")
	if !ok {
		t.Fatalf("nested function renderContent was not extracted; program=%#v", prog)
	}
	if !funcBodyHasAssignTarget(fn.Body, "popperContent") {
		t.Fatalf("nested function body did not include popperContent reassignment; body=%#v", fn.Body)
	}
}

func TestJavaScriptDangerouslySetInnerHTMLLowersHtmlValueAsCallArg(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ChatMessage.jsx")
	src := []byte(`
export function ChatMessage({ item }) {
  return <div dangerouslySetInnerHTML={{ __html: item.data }} />
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "ChatMessage")
	if !ok {
		t.Fatalf("ChatMessage was not extracted; program=%#v", prog)
	}
	if !funcBodyHasCall(fn.Body, "dangerouslySetInnerHTML") {
		t.Fatalf("JSX dangerous HTML attribute did not lower to a call; body=%#v", fn.Body)
	}
	if !funcBodyHasCallArgPath(fn.Body, "dangerouslySetInnerHTML", "item.data") {
		t.Fatalf("JSX dangerous HTML call did not carry __html value item.data; body=%#v", fn.Body)
	}
}

func TestJavaScriptAnonymousDefaultExportFunctionIsExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "index.js")
	src := []byte(`
export default function (obj, keys, val) {
  keys.split && (keys = keys.split('.'));
  obj[keys[0]] = val;
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "__default_export__")
	if !ok {
		t.Fatalf("anonymous default export function was not extracted; program=%#v", prog)
	}
	if !fn.Exported {
		t.Fatalf("anonymous default export should be marked exported; fn=%#v", fn)
	}
	if len(fn.Params) != 3 || fn.Params[0] != "obj" || fn.Params[1] != "keys" || fn.Params[2] != "val" {
		t.Fatalf("anonymous default export params not preserved; params=%#v", fn.Params)
	}
	if !funcBodyHasPath(fn.Body, "__js_dynamic_property_write") {
		t.Fatalf("anonymous default export body did not include dynamic property write; body=%#v", fn.Body)
	}
}

func TestJavaScriptCommonJSArgumentsExportAddsSyntheticPublicParam(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "index.js")
	src := []byte(`
module.exports = function () {
  const commands = Array.isArray(arguments[0]) ? arguments[0] : Array.prototype.slice.apply(arguments);
  return commands[0];
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "__default_export__")
	if !ok {
		t.Fatalf("CommonJS default export function was not extracted; program=%#v", prog)
	}
	if !fn.Exported {
		t.Fatalf("CommonJS default export should be marked exported; fn=%#v", fn)
	}
	if len(fn.Params) != 1 || fn.Params[0] != nir.JSArgumentsParam {
		t.Fatalf("exported arguments-using function should get synthetic param; params=%#v", fn.Params)
	}
}

func TestJavaScriptExportedClassThisAssignedHelperIsPublicEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "parser.js")
	src := []byte(`
export default class Parser {
  constructor() {
    this.addExternalEntities = addExternalEntities;
  }
}

function addExternalEntities(externalEntities) {
  return new RegExp("&" + Object.keys(externalEntities)[0] + ";", "g");
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "addExternalEntities")
	if !ok {
		t.Fatalf("this-assigned helper function was not extracted; program=%#v", prog)
	}
	if !fn.Exported {
		t.Fatalf("this-assigned helper on exported class should be marked exported; fn=%#v", fn)
	}
}

// A library whose whole public API is one const arrow function — execa's
// `const execa = (cmd, opts) => …; export default execa;` — publishes the entry
// point under the default export, not under `export function`. The exported-name
// walk has to name the identifier the default export points at, or the function's
// parameters are never library entry points.
func TestJavaScriptDefaultExportedConstArrowIsPublicEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "execa.js")
	src := []byte(`
const execa = (command, options) => {
  return childProcess.spawn(command, options);
};

export default execa;
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "execa")
	if !ok {
		t.Fatalf("default-exported const arrow was not extracted; program=%#v", prog)
	}
	if !fn.Exported {
		t.Fatalf("default-exported const arrow should be marked exported; fn=%#v", fn)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatal(err)
	}
	if !paramIsPublicEntry(g, "execa", "command") {
		t.Fatalf("default-exported const arrow's parameter is not a public entry point")
	}
}

// The named-export spelling of the same API: `export const execa = (cmd, opts) => …`.
func TestJavaScriptExportedConstArrowIsPublicEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "execa.js")
	src := []byte(`
export const execa = (command, options) => {
  return childProcess.spawn(command, options);
};
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "execa")
	if !ok {
		t.Fatalf("exported const arrow was not extracted; program=%#v", prog)
	}
	if !fn.Exported {
		t.Fatalf("exported const arrow should be marked exported; fn=%#v", fn)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatal(err)
	}
	if !paramIsPublicEntry(g, "execa", "command") {
		t.Fatalf("exported const arrow's parameter is not a public entry point")
	}
}

// The TypeScript grammar gives typed parameters a different shape
// (required_parameter/optional_pattern), so the same two export forms are probed
// through it: a .ts source whose API is a default-exported const arrow.
func TestTypeScriptDefaultExportedConstArrowIsPublicEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "execa.ts")
	src := []byte(`
const execa = (command: string, options?: Options) => {
  return childProcess.spawn(command, options);
};

export default execa;
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "execa")
	if !ok {
		t.Fatalf("default-exported const arrow was not extracted; program=%#v", prog)
	}
	if !fn.Exported {
		t.Fatalf("default-exported const arrow should be marked exported; fn=%#v", fn)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatal(err)
	}
	if !paramIsPublicEntry(g, "execa", "command") {
		t.Fatalf("default-exported const arrow's parameter is not a public entry point")
	}
}

// The precision side of the same walk: a const arrow nobody exports stays an
// internal helper, so its parameters are reached by ordinary propagation only.
func TestJavaScriptUnexportedConstArrowIsNotPublicEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "execa.js")
	src := []byte(`
const execa = (command, options) => {
  return childProcess.spawn(command, options);
};

const wrapper = (command) => execa(command);
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "execa")
	if !ok {
		t.Fatalf("const arrow was not extracted; program=%#v", prog)
	}
	if fn.Exported {
		t.Fatalf("unexported const arrow must not be marked exported; fn=%#v", fn)
	}
	g, err := lowering.Lower(prog, false)
	if err != nil {
		t.Fatal(err)
	}
	if paramIsPublicEntry(g, "execa", "command") {
		t.Fatalf("unexported const arrow's parameter must not be a public entry point")
	}
}

func TestJavaScriptRegisteredClassExpressionMethodsAreExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lan.js")
	src := []byte(`
export const Channel = GObject.registerClass({
  GTypeName: 'LanChannel',
}, class LanChannel extends Core.Channel {
  async accept(connection) {
    this.identity = new Core.Packet(data[0]);
    if (this.identity.body.protocolVersion >= 8) {
      await this.sendPacket(this.backend.identity);
      this.identity = await this.readPacket();
    }
  }
});
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fn, ok := findFuncDef(prog, "accept")
	if !ok {
		t.Fatalf("registered class expression method accept was not extracted; program=%#v", prog)
	}
	if !funcBodyHasCall(fn.Body, "readPacket") {
		t.Fatalf("registered class expression method body did not include readPacket call; body=%#v", fn.Body)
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
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "name=accept") &&
			strings.Contains(tokens, "call_path:this.sendPacket") &&
			strings.Contains(tokens, "call_path:this.readPacket") &&
			strings.Contains(tokens, "assign:this.identity=awaitthis.readPacket()") {
			return
		}
	}
	t.Fatalf("registered class expression method context tokens missing; nodes=%#v", nodes)
}

func TestTypeScriptImportsAreExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.ts")
	src := []byte(`
import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';
import workos from '@workos-inc/node';
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(prog.Modules) != 1 {
		t.Fatalf("module count = %d, want 1", len(prog.Modules))
	}
	got := map[string]bool{}
	for _, imp := range prog.Modules[0].Imports {
		got[imp.Module] = true
	}
	for _, want := range []string{"next/headers", "next/server", "@workos-inc/node"} {
		if !got[want] {
			t.Fatalf("missing import %q; imports=%#v", want, prog.Modules[0].Imports)
		}
	}
}

func TestJavaScriptRequireMemberImportIsExtracted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "index.js")
	src := []byte(`
const quote = require("shell-quote").quote;
quote(command);
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range prog.Modules[0].Imports {
		if imp.Local == "quote" && imp.Module == "shell-quote" && imp.Symbol == "quote" && !imp.IsModule {
			return
		}
	}
	t.Fatalf("missing require member import for shell-quote.quote; imports=%#v", prog.Modules[0].Imports)
}

func TestJavaScriptNestedRegExpInConditionalChainIsLowered(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "index.js")
	src := []byte(`
module.exports.parse = (event) => {
  const boundary = getValueIgnoringKeyCase(event.headers, 'Content-Type').split('=')[1];
  const body = (event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('binary') : event.body)
    .split(new RegExp(boundary))
    .filter(item => item.match(/Content-Disposition/));
  return body;
};
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
		if n.Type == "code.Call" && n.Prop("callee_path") == "RegExp" {
			return
		}
	}
	t.Fatalf("nested new RegExp(boundary) was not lowered; nodes=%#v", nodes)
}

func TestJavaScriptInlineLambdaContextIsLowered(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "origin.ts")
	src := []byte(`
export const middleware = createAuthMiddleware(async (ctx) => {
  if (ctx.request?.method !== "POST") {
    return;
  }
  const callbackURL = ctx.query?.callbackURL;
  callbackURL && validateURL(callbackURL, "callbackURL");
});
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "name=<lambda>") &&
			strings.Contains(tokens, "ctx.request?.method") &&
			strings.Contains(tokens, "callbackURL") &&
			strings.Contains(tokens, "validateURL") {
			return
		}
	}
	t.Fatalf("inline lambda context was not lowered; nodes=%#v", nodes)
}

func TestJavaScriptSiblingInlineLambdaContextsUseDistinctScopes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.ts")
	src := []byte(`
export function setup(app: any) {
  app.post(PATH_EXPORT, async (req, res) => {
    const path = req.body.path;
    await exportAll(path);
  });
  app.post(PATH_DISABLE, async (req, res) => {
    res.status(200).send({ ok: true });
  });
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	var exportCtx, disableCtx, exportCallScope string
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.function.context" {
			tokens := n.Prop("str_args")
			switch {
			case strings.Contains(tokens, "name=<lambda>") && strings.Contains(tokens, "call_path:app.post") && strings.Contains(tokens, "req.body.path") && strings.Contains(tokens, "exportAll"):
				exportCtx = n.Region
			case strings.Contains(tokens, "name=<lambda>") && strings.Contains(tokens, "call_path:app.post") && strings.Contains(tokens, "res.status") && strings.Contains(tokens, "send"):
				disableCtx = n.Region
			}
		}
		if n.Type == "code.Call" && n.Prop("callee_path") == "exportAll" {
			exportCallScope = n.Region
		}
	}
	if exportCtx == "" || disableCtx == "" {
		t.Fatalf("missing sibling lambda contexts: export=%q disable=%q nodes=%#v", exportCtx, disableCtx, nodes)
	}
	if exportCtx == disableCtx {
		t.Fatalf("sibling inline lambda contexts share scope %q", exportCtx)
	}
	if exportCallScope == "" || !strings.HasPrefix(exportCallScope, exportCtx) {
		t.Fatalf("exportAll call scope %q is not nested under export lambda context %q", exportCallScope, exportCtx)
	}
	if strings.HasPrefix(exportCallScope, disableCtx) {
		t.Fatalf("exportAll call scope %q is incorrectly nested under sibling lambda context %q", exportCallScope, disableCtx)
	}
}

func TestJavaScriptModuleContextIncludesStructuredTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "init.js")
	src := []byte(`
let nodeIntegration = 'false';
if (window.location.protocol === 'chrome-devtools:') {
  nodeIntegration = 'true';
}
execFile("powershell.exe", ["-Command", "echo ok"], { shell: true });
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.module.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "expr:window.location.protocol==='chrome-devtools:'") &&
			strings.Contains(tokens, "assign:nodeIntegration=true") &&
			strings.Contains(tokens, "selector:window.location.protocol") &&
			strings.Contains(tokens, "prop:shell=true") {
			return
		}
	}
	t.Fatalf("module context did not include structured tokens; nodes=%#v", nodes)
}

func TestJavaScriptFunctionContextIncludesSubscriptAndRegexTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evaluate.js")
	src := []byte(`
function evaluate(tokens, expr, values) {
  for (var i = 0; i < tokens.length; i++) {
    var item = tokens[i];
    if (/^__proto__|prototype|constructor$/.test(item.value)) throw new Error("prototype access detected");
    if (item.value in expr.functions) return values[item.value];
    return nstack.pop()[item.value];
  }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "index_base:values") &&
			strings.Contains(tokens, "index_key:item.value") &&
			strings.Contains(tokens, "subscript:values[item.value]") &&
			strings.Contains(tokens, "identifier:item") &&
			strings.Contains(tokens, "identifier:values") &&
			strings.Contains(tokens, "regex:^__proto__|prototype|constructor$") &&
			strings.Contains(tokens, "prototype_name_guard=true") {
			return
		}
	}
	t.Fatalf("function context did not include subscript/regex tokens; nodes=%#v", nodes)
}

func TestJavaScriptFunctionContextMarksZeroStepSequenceRisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "brace.js")
	src := []byte(`
function numeric(str) {
  return parseInt(str, 10) == str ? parseInt(str, 10) : str.charCodeAt(0);
}

function lte(i, y) {
  return i <= y;
}

function gte(i, y) {
  return i >= y;
}

function expand(str) {
  var n = str.split(/\.\./);
  var x = numeric(n[0]);
  var y = numeric(n[1]);
  var width = Math.max(n[0].length, n[1].length);
  var incr = n.length == 3
    ? Math.abs(numeric(n[2]))
    : 1;
  var test = lte;
  var reverse = y < x;
  if (reverse) {
    incr *= -1;
    test = gte;
  }
  var pad = n.some(isPadded);
  var N = [];

  for (var i = x; test(i, y); i += incr) {
    N.push(String(i));
  }
  return N;
}

function fixed(str) {
  var n = str.split(/\.\./);
  var incr = n.length == 3
    ? Math.max(Math.abs(numeric(n[2])), 1)
    : 1;
  for (var i = 0; i < 10; i += incr) {}
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	var sawVuln, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "name=expand") && strings.Contains(tokens, "zero_step_sequence_risk=true") {
			sawVuln = true
		}
		if strings.Contains(tokens, "name=fixed") && strings.Contains(tokens, "zero_step_sequence_risk=true") {
			sawFixed = true
		}
	}
	if !sawVuln {
		t.Fatalf("function context did not mark zero-step sequence risk; nodes=%#v", nodes)
	}
	if sawFixed {
		t.Fatalf("function context marked clamped zero-step sequence as risky; nodes=%#v", nodes)
	}
}

func TestJavaScriptFunctionContextMarksFailOpenPolicyDeclarationGuard(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dispatcher.ts")
	src := []byte(`
function skipWhenUndeclared(ep, token) {
  if (token && ep.meta.kind && !token.permission.some(p => p === ep.meta.kind)) {
    throw new Error('denied');
  }
}

function denyWhenUndeclared(ep, token) {
  if (token && ((ep.meta.kind && !token.permission.some(p => p === ep.meta.kind))
    || (!ep.meta.kind && (ep.meta.requireCredential || ep.meta.requireAdmin)))) {
    throw new Error('denied');
  }
}

function denyThroughNullComparison(ep, token) {
  if (token && ((ep.meta.kind && !token.permission.includes(ep.meta.kind))
    || (ep.meta.kind == null && ep.meta.requireCredential))) {
    throw new Error('denied');
  }
}

function denyThroughTypeof(ep, token) {
  if (token && ((ep.meta.kind && !token.permission.some(p => p === ep.meta.kind))
    || (typeof ep.meta.kind === 'undefined' && ep.meta.requireCredential))) {
    throw new Error('denied');
  }
}

function denyThroughStrictUndefined(ep, token) {
  if (token && ((ep.meta.kind && !token.permission.some(p => p === ep.meta.kind))
    || (ep.meta.kind === undefined && ep.meta.requireCredential))) {
    throw new Error('denied');
  }
}

function denyThroughLooseUndefined(ep, token) {
  if (token && ((ep.meta.kind && !token.permission.some(p => p === ep.meta.kind))
    || (ep.meta.kind == undefined && ep.meta.requireCredential))) {
    throw new Error('denied');
  }
}

function presenceTestStillSkips(ep, token) {
  if (token && ep.meta.kind != null && !token.permission.some(p => p === ep.meta.kind)) {
    throw new Error('denied');
  }
}

function membershipAgainstALiteral(token) {
  if (app !== null && !app.permission.some(p => p === 'read:account')) {
    throw new Error('denied');
  }
}

function unrelatedRequirement(ep, token) {
  if (ep.meta.kind && !token.permission.some(p => p === ep.meta.secure)) {
    throw new Error('denied');
  }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	marked := map[string]bool{}
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if !strings.Contains(tokens, "fail_open_policy_declaration_guard=true") {
			continue
		}
		for _, fn := range []string{"skipWhenUndeclared"} {
			if strings.Contains(tokens, "function_name:"+fn) {
				marked[fn] = true
			}
		}
		for _, fn := range []string{"denyWhenUndeclared", "denyThroughNullComparison", "denyThroughTypeof", "denyThroughStrictUndefined", "denyThroughLooseUndefined", "membershipAgainstALiteral", "unrelatedRequirement", "presenceTestStillSkips"} {
			if strings.Contains(tokens, "function_name:"+fn) {
				marked[fn] = true
			}
		}
	}
	if !marked["skipWhenUndeclared"] {
		t.Fatalf("guard gated on the requirement it compares against was not marked; nodes=%#v", nodes)
	}
	// presenceTestStillSkips spells the requirement only inside a comparison, so
	// it has no bare conjunct to key the relation on; that spelling is the
	// stated residual of this observation rather than a denial. The two
	// undefined comparisons are the idiomatic TypeScript absence tests, where
	// bare `undefined` is its own node kind rather than an identifier.
	for _, fn := range []string{"denyWhenUndeclared", "denyThroughNullComparison", "denyThroughTypeof", "denyThroughStrictUndefined", "denyThroughLooseUndefined", "presenceTestStillSkips"} {
		if marked[fn] {
			t.Fatalf("%s must not be marked; nodes=%#v", fn, nodes)
		}
	}
	if marked["membershipAgainstALiteral"] {
		t.Fatalf("membership against a literal requirement was marked; nodes=%#v", nodes)
	}
	if marked["unrelatedRequirement"] {
		t.Fatalf("membership test comparing a different field was marked; nodes=%#v", nodes)
	}
}

func TestJavaScriptFunctionContextMarksConvertSvgMultiSvgSanitizerBypass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Converter.js")
	src := []byte(`
class Converter {
  async [_convert](input, options) {
    input = Buffer.isBuffer(input) ? input.toString('utf8') : input;

    const { provider } = this;
    const svg = cheerio.default.html(this[_sanitize](cheerio.load(input, null, false)('svg'), options));

    const html = ` + "`" + `<!DOCTYPE html>
<html>
<head>
<base href="${options.baseUrl}">
<meta charset="utf-8">
<style>
* { margin: 0; padding: 0; }
html { background-color: ${provider.getBackgroundColor(options)}; }
</style>
</head>
<body>${svg}</body>
</html>` + "`" + `;

    const page = await this[_getPage](html);
    return await page.screenshot();
  }

  async fixed(input, options) {
    const svg = cheerio.default.html(this[_sanitize](cheerio.load(input, null, false)('svg:first'), options));
    const html = ` + "`" + `<body>${svg}</body>` + "`" + `;
    const page = await this[_getPage](html);
    return await page.screenshot();
  }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	var sawVuln, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "name=[_convert]") && strings.Contains(tokens, "convert_svg_multi_svg_sanitizer_bypass=true") {
			sawVuln = true
		}
		if strings.Contains(tokens, "name=fixed") && strings.Contains(tokens, "convert_svg_multi_svg_sanitizer_bypass=true") {
			sawFixed = true
		}
	}
	if !sawVuln {
		t.Fatalf("function context did not mark convert-svg multi-SVG sanitizer bypass; nodes=%#v", nodes)
	}
	if sawFixed {
		t.Fatalf("function context marked fixed svg:first flow as vulnerable; nodes=%#v", nodes)
	}
}

func TestJavaScriptModuleContextMarksIncompleteGeneratedIdentifierReservedWords(t *testing.T) {
	dir := t.TempDir()
	vulnerable := filepath.Join(dir, "vulnerable.ts")
	fixed := filepath.Join(dir, "fixed.ts")
	vulnerableSrc := []byte(`
const IDENTIFIER = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/;
const BLOCKED_TERMS = new Set([
  'class', 'function', 'return', 'await', 'yield', 'this', 'var', 'let', 'const', 'enum',
]);

function usableMember(candidate: string): boolean {
  return IDENTIFIER.test(candidate) && !BLOCKED_TERMS.has(candidate);
}

export function makeAccessExpression(member: string): string {
  if (!usableMember(member)) throw new Error('bad member');
  return ` + "`hostApi.${member}`" + `;
}
`)
	fixedSrc := []byte(`
const IDENTIFIER = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/;
const BLOCKED_TERMS = new Set([
  'class', 'function', 'return', 'await', 'yield', 'this', 'var', 'let', 'const', 'enum',
  'eval', 'arguments',
]);

function usableMember(candidate: string): boolean {
  return IDENTIFIER.test(candidate) && !BLOCKED_TERMS.has(candidate);
}

export function makeAccessExpression(member: string): string {
  if (!usableMember(member)) throw new Error('bad member');
  return ` + "`hostApi.${member}`" + `;
}
`)
	if err := os.WriteFile(vulnerable, vulnerableSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixed, fixedSrc, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{vulnerable, fixed}, dir)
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
	var sawVulnerable, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.module.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(n.Prop("loc"), "vulnerable.ts") && strings.Contains(tokens, "incomplete_generated_js_identifier_reserved_words=true") {
			sawVulnerable = true
		}
		if strings.Contains(n.Prop("loc"), "fixed.ts") && strings.Contains(tokens, "incomplete_generated_js_identifier_reserved_words=true") {
			sawFixed = true
		}
	}
	if !sawVulnerable {
		t.Fatalf("module context did not mark incomplete generated identifier reserved words; nodes=%#v", nodes)
	}
	if sawFixed {
		t.Fatalf("module context marked eval/arguments-protected generated identifiers as incomplete; nodes=%#v", nodes)
	}
}

func TestJavaScriptFunctionContextMarksAjaxBackslashProtocolRelativeURLXSS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pagination.js")
	src := []byte(`
function vulnerableAjax(nextHref, done) {
  if (nextHref[0] != '/' || nextHref[1] == '/')
    nextHref = ('' + location).replace(/[#\?].*/, '') + nextHref;
  $.ajax({ type: 'GET', url: nextHref, success: done });
}

function fixedAjax(nextHref, done) {
  if (nextHref[0] != '/' || nextHref[1] == '/' || nextHref.startsWith("/\\"))
    nextHref = ('' + location).replace(/[#\?].*/, '') + nextHref;
  $.ajax({ type: 'GET', url: nextHref, success: done });
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	var sawVulnerable, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "name=vulnerableAjax") && strings.Contains(tokens, "ajax_backslash_protocol_relative_url_xss=true") {
			sawVulnerable = true
		}
		if strings.Contains(tokens, "name=fixedAjax") && strings.Contains(tokens, "ajax_backslash_protocol_relative_url_xss=true") {
			sawFixed = true
		}
	}
	if !sawVulnerable {
		t.Fatalf("function context did not mark slash-only AJAX URL guard; nodes=%#v", nodes)
	}
	if sawFixed {
		t.Fatalf("function context marked explicit backslash guard as vulnerable; nodes=%#v", nodes)
	}
}

func TestJavaScriptModuleContextMarksCryptoJSRandomFloatWordArrayRisk(t *testing.T) {
	dir := t.TempDir()
	vulnerable := filepath.Join(dir, "vulnerable.js")
	fixed := filepath.Join(dir, "fixed.js")
	vulnerableSrc := []byte(`
var CryptoJS = CryptoJS || (function () {
  var nativeWordFraction = function () {
    var nativeCrypto = global.crypto;
    return Number('0.' + nativeCrypto.randomBytes(3).readUIntBE(0, 3));
  };
  var WordArray = {
    random: function (nBytes) {
      var words = [];
      for (var i = 0; i < nBytes; i += 4) {
        words.push((nativeWordFraction() * 0x100000000) | 0);
      }
      return words;
    }
  };
}());
`)
	fixedSrc := []byte(`
var CryptoJS = CryptoJS || (function () {
  var nativeWordInt = function () {
    var nativeCrypto = global.crypto || require('crypto');
    return nativeCrypto.randomBytes(4).readInt32LE();
  };
  var WordArray = {
    random: function (nBytes) {
      var words = [];
      for (var i = 0; i < nBytes; i += 4) {
        words.push(nativeWordInt());
      }
      return words;
    }
  };
}());
`)
	if err := os.WriteFile(vulnerable, vulnerableSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixed, fixedSrc, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{vulnerable, fixed}, dir)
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
	var sawVulnerable, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.module.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(n.Prop("loc"), "vulnerable.js") && strings.Contains(tokens, "cryptojs_random_float_wordarray_risk=true") {
			sawVulnerable = true
		}
		if strings.Contains(n.Prop("loc"), "fixed.js") && strings.Contains(tokens, "cryptojs_random_float_wordarray_risk=true") {
			sawFixed = true
		}
	}
	if !sawVulnerable {
		t.Fatalf("module context did not mark CryptoJS random float WordArray risk; nodes=%#v", nodes)
	}
	if sawFixed {
		t.Fatalf("module context marked direct native random int generation as vulnerable; nodes=%#v", nodes)
	}
}

func TestJavaScriptTemplateFormatCarriesStaticText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clone.js")
	src := []byte(`
async function clone(remoteUrl, tmpDir) {
  await utils.run(` + "`git clone ${remoteUrl} ${tmpDir}`" + `);
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := g.NodesOfType("code.Format")
	for _, id := range ids {
		n, ok, err := g.GetNode(id)
		if err != nil || !ok {
			continue
		}
		if strings.Contains(n.Prop("str_args"), "gitclone") &&
			strings.Contains(n.Prop("str_args"), "remoteUrl") {
			return
		}
	}
	t.Fatalf("template format did not carry static command text")
}

func TestJavaScriptGitCloneContextTokensShowEndOfOptionsDelimiter(t *testing.T) {
	dir := t.TempDir()
	vulnerable := filepath.Join(dir, "vulnerable.ts")
	fixed := filepath.Join(dir, "fixed.ts")
	vulnerableSrc := []byte(`
export class Git {
  protected gitExec(cmd: string): Promise<string> {
    return Promise.resolve(cmd);
  }

  public clone(repository: string, dest: string, options?: { depth?: number }) {
    const opt = options || { depth: Infinity };
    const depthOption = opt.depth !== Infinity ? ` + "` --depth=${opt.depth}`" + ` : '';
    return this.gitExec(` + "`clone ${repository} ${dest}${depthOption}`" + `);
  }
}
`)
	fixedSrc := []byte(`
export class Git {
  protected gitExec(cmd: string): Promise<string> {
    return Promise.resolve(cmd);
  }

  public clone(repository: string, dest: string, options?: { depth?: number }) {
    const opt = options || { depth: Infinity };
    const depthOption = opt.depth !== Infinity ? ` + "`--depth=${opt.depth}`" + ` : '';
    return this.gitExec(` + "`clone ${depthOption} -- ${repository} ${dest}`" + `);
  }
}
`)
	if err := os.WriteFile(vulnerable, vulnerableSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixed, fixedSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{vulnerable, fixed}, dir)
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
	var sawVulnerable, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		switch {
		case strings.Contains(n.Prop("loc"), "vulnerable.ts") &&
			strings.Contains(tokens, "literal:clone${repository}${dest}${depthOption}") &&
			!strings.Contains(tokens, "--${repository}"):
			sawVulnerable = true
		case strings.Contains(n.Prop("loc"), "fixed.ts") &&
			strings.Contains(tokens, "literal:clone${depthOption}--${repository}${dest}"):
			sawFixed = true
		}
	}
	if !sawVulnerable || !sawFixed {
		t.Fatalf("git clone context tokens did not distinguish delimiter: vulnerable=%v fixed=%v nodes=%#v", sawVulnerable, sawFixed, nodes)
	}
}

func TestJavaScriptGitCloneArgvContextTokensShowEndOfOptionsDelimiter(t *testing.T) {
	dir := t.TempDir()
	vulnerable := filepath.Join(dir, "vulnerable.js")
	fixed := filepath.Join(dir, "fixed.js")
	vulnerableSrc := []byte(`
function cloneRepo(url, outPath, depth) {
  const flag = depth < Infinity ? '--depth=' + depth : '--single-branch';
  const args = ['clone', flag, url, outPath];
  spawn('git', args, {}, cb);
}
`)
	fixedSrc := []byte(`
function cloneRepo(url, outPath, depth) {
  const flag = depth < Infinity ? '--depth=' + depth : '--single-branch';
  const args = ['clone', flag, '--', url, outPath];
  spawn('git', args, {}, cb);
}
`)
	if err := os.WriteFile(vulnerable, vulnerableSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixed, fixedSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{vulnerable, fixed}, dir)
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
	var sawVulnerable, sawFixed bool
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		switch {
		case strings.Contains(n.Prop("loc"), "vulnerable.js") &&
			strings.Contains(tokens, "git_clone_argv_sequence=cloneflagurloutPath") &&
			strings.Contains(tokens, "git_clone_argv_missing_delimiter=true"):
			sawVulnerable = true
		case strings.Contains(n.Prop("loc"), "fixed.js") &&
			strings.Contains(tokens, "git_clone_argv_sequence=cloneflag--urloutPath") &&
			strings.Contains(tokens, "git_clone_argv_delimited=true") &&
			!strings.Contains(tokens, "git_clone_argv_missing_delimiter=true"):
			sawFixed = true
		}
	}
	if !sawVulnerable || !sawFixed {
		t.Fatalf("git clone argv context tokens did not distinguish delimiter: vulnerable=%v fixed=%v nodes=%#v", sawVulnerable, sawFixed, nodes)
	}
}

func TestJavaScriptRegexMayBacktrackAmbiguousAdjacentQuantifiers(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want bool
	}{
		{
			name: "ambiguous numeric halves with optional decimal",
			src:  `const numberRx = /^(?:[0-9]*\.?[0-9]*){1}$/;`,
			want: true,
		},
		{
			name: "decimal suffix grouped as a single optional branch",
			src:  `const numberRx = /^(?:[0-9]*(\.[0-9]*)?){1}$/;`,
			want: false,
		},
		{
			name: "classic nested quantified group",
			src:  `const nested = /^(a+)+$/;`,
			want: true,
		},
		{
			name: "hapi content-type: a class run beside an optional dot run",
			src:  `const typeRx = /^([^\/\s]+\/[^\s;]+)(.*)?$/;`,
			want: true,
		},
		{
			name: "hapi content-type with the params bounded",
			src:  `const typeRx = /^([^\/\s]+\/[^\s;]+)([ \t;][^\r\n]*)?$/;`,
			want: false,
		},
		{
			name: "hapi disposition: a whitespace run beside a dot run",
			src:  `const dispRx = /^\s*form-data\s*(?:;\s*(.+))?$/i;`,
			want: true,
		},
		{
			name: "hapi disposition with the ext-value excluding whitespace",
			src:  `const dispRx = /^\s*form-data\s*(?:;\s*(\S.*))?$/i;`,
			want: false,
		},
		{
			name: "dot run before a whitespace run stays ordinary",
			src:  `const tail = /.*\s*$/;`,
			want: false,
		},
		{
			name: "tough-cookie pair regex: a wide class run beside the whitespace run",
			src:  `var COOKIE_PAIR = /^(([^=;]+))\s*=\s*([^\n\r\0]*)/;`,
			want: true,
		},
		{
			name: "the same literal with the space run bounded",
			src:  `var COOKIE_PAIR = /^(([^=;]+))\s{0,256}=\s{0,256}([^\n\r\0]*)/;`,
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "regex.js")
			if err := os.WriteFile(path, []byte(tt.src), 0o600); err != nil {
				t.Fatal(err)
			}
			prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
			got := false
			for _, n := range nodes {
				got = got || n.Type == "code.Call" && n.Prop("callee_path") == "__regex.match"
			}
			if got != tt.want {
				t.Fatalf("synthetic regex match = %v, want %v; nodes=%#v", got, tt.want, nodes)
			}
		})
	}
}

func TestJavaScriptBrowserGlobalAssignmentLambdaParamEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "origin.tsx")
	src := []byte(`
function setup(board: Board) {
  (window as any)['__debug_console'] = (value: string) => {
    addDebugLog(board, value);
  };
}
function addDebugLog(board: Board, value: string) {
  const div = document.createElement('div');
  div.innerHTML = value;
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	var eventID, paramID string
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == "analysis.parameter.entry" &&
			strings.Contains(n.Prop("str_args"), "entry_kind:global_function_assignment") &&
			strings.Contains(n.Prop("str_args"), "global_object:window") &&
			strings.Contains(n.Prop("str_args"), "global_target:window.__debug_console") &&
			strings.Contains(n.Prop("str_args"), "param_name:value") {
			eventID = n.ID
		}
		if n.Type == "code.Param" && n.Prop("name") == "value" && n.Loc == "origin.tsx:3" {
			paramID = n.ID
		}
	}
	if eventID == "" || paramID == "" {
		t.Fatalf("missing global assignment parameter entry event=%q param=%q nodes=%#v", eventID, paramID, nodes)
	}
	outs, _ := g.OutEdges(eventID, "FLOWS")
	for _, edge := range outs {
		if edge.Dst == paramID {
			return
		}
	}
	t.Fatalf("global assignment parameter entry event does not flow to callback param")
}

func TestJavaScriptCallObjectPropertyLambdaParamEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "webApp.ts")
	src := []byte(`
telegramWebView.addMultipleEventsListeners({
  iframe_ready: (result) => {
    this.readyResult = result;
  },
  web_app_open_link: ({url}) => {
    window.open(url, '_blank');
  },
  [evName]: (payload) => {
    window.open(payload, '_blank');
  },
  on: { theme_changed: (theme) => { document.title = theme; } }
});
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	var eventID, paramID, nestedID string
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.parameter.entry" {
			continue
		}
		args := n.Prop("str_args")
		if !strings.Contains(args, "entry_kind:call_property_lambda_param") ||
			!strings.Contains(args, "call_path:telegramWebView.addMultipleEventsListeners") {
			continue
		}
		switch {
		case strings.Contains(args, "call_property:web_app_open_link") &&
			strings.Contains(args, "param_name:url"):
			eventID = n.ID
		case strings.Contains(args, "call_property:on.theme_changed") &&
			strings.Contains(args, "param_name:theme"):
			nestedID = n.ID
		}
		if strings.Contains(args, "call_property:") && strings.Contains(args, "[evName]") {
			t.Fatalf("computed key marked as a property channel: %q", args)
		}
	}
	if eventID == "" || nestedID == "" {
		t.Fatalf("missing call property lambda parameter entry events direct=%q nested=%q nodes=%#v", eventID, nestedID, nodes)
	}
	for _, n := range nodes {
		if n.Type == "code.Param" && n.Prop("name") == "url" {
			paramID = n.ID
		}
	}
	if paramID == "" {
		t.Fatalf("missing handler param")
	}
	outs, _ := g.OutEdges(eventID, "FLOWS")
	for _, edge := range outs {
		if edge.Dst == paramID {
			return
		}
	}
	t.Fatalf("call property lambda parameter entry event does not flow to handler param")
}

func TestJavaScriptModuleContextIsLowered(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "table.js")
	src := []byte(`
const defaults = {
  exportOptions: {
    onCellHtmlData (cell, rowIndex, colIndex, htmlData) {
      return htmlData;
    }
  }
};
function exportTable () {
  tableExport({ escape: false });
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.module.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "lang=javascript") &&
			strings.Contains(tokens, "onCellHtmlData") &&
			strings.Contains(tokens, "returnhtmlData") &&
			strings.Contains(tokens, "tableExport") &&
			strings.Contains(tokens, "escape:false") {
			return
		}
	}
	t.Fatalf("module context was not lowered with file-level tokens; nodes=%#v", nodes)
}

func TestTypeScriptNuxtPublicRuntimeSecretConfigToken(t *testing.T) {
	dir := t.TempDir()
	vuln := filepath.Join(dir, "vuln.ts")
	fixed := filepath.Join(dir, "fixed.ts")
	if err := os.WriteFile(vuln, []byte(`
export default defineNuxtModule({
  setup (options, nuxt) {
    const config = {
      owner: options.owner || process.env.GITHUB_OWNER,
      token: options.token || process.env.GITHUB_TOKEN
    }
    nuxt.options.runtimeConfig.public.github = defu(nuxt.options.runtimeConfig.public.github, config)
  }
})
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixed, []byte(`
export default defineNuxtModule({
  setup (options, nuxt) {
    const config = {
      owner: options.owner || process.env.GITHUB_OWNER
    }
    nuxt.options.runtimeConfig.public.github = defu(nuxt.options.runtimeConfig.public.github, config)
    nuxt.options.runtimeConfig.github = defu(nuxt.options.runtimeConfig.github, {
      token: options.token || process.env.GITHUB_TOKEN
    }, config)
  }
})
`), 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{vuln, fixed}, dir)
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
	seenVulnToken := false
	seenVulnCall := false
	for _, n := range nodes {
		if strings.Contains(n.Prop("loc"), "vuln.ts") && n.Type == "code.Call" && n.Prop("callee_path") == "defineNuxtModule" {
			seenVulnCall = true
		}
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.module.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(n.Prop("loc"), "vuln.ts") && strings.Contains(tokens, "public_runtime_secret_config") {
			seenVulnToken = true
		}
		if strings.Contains(n.Prop("loc"), "fixed.ts") && strings.Contains(tokens, "public_runtime_secret_config") {
			t.Fatalf("fixed private runtime config should not emit public secret token: %s", tokens)
		}
	}
	if !seenVulnCall {
		t.Fatalf("default-export defineNuxtModule call was not extracted; nodes=%#v", nodes)
	}
	if !seenVulnToken {
		t.Fatalf("vulnerable public runtime secret config token was not emitted; nodes=%#v", nodes)
	}
}

func TestTypeScriptEffectMixedSchedulerSharedRunnerObservation(t *testing.T) {
	dir := t.TempDir()
	vuln := filepath.Join(dir, "vuln.ts")
	fixed := filepath.Join(dir, "fixed.ts")
	if err := os.WriteFile(vuln, []byte(`
export type Task = () => void
export interface Scheduler {
  scheduleTask(task: Task, priority: number): void
}
export class PriorityBuckets<in out T = Task> {
  public buckets: Array<[number, Array<T>]> = []
  scheduleTask(task: T, priority: number) {
    this.buckets.push([priority, [task]])
  }
}
export class MixedScheduler implements Scheduler {
  running = false
  tasks = new PriorityBuckets()
  constructor(readonly maxNextTickBeforeTimer: number) {}
  private starveInternal(depth: number) {
    const tasks = this.tasks.buckets
    this.tasks.buckets = []
    for (const [_, toRun] of tasks) {
      for (let i = 0; i < toRun.length; i++) {
        toRun[i]()
      }
    }
    if (this.tasks.buckets.length === 0) {
      this.running = false
    } else {
      this.starve(depth)
    }
  }
  private starve(depth = 0) {
    if (depth >= this.maxNextTickBeforeTimer) {
      setTimeout(() => this.starveInternal(0), 0)
    } else {
      Promise.resolve(void 0).then(() => this.starveInternal(depth + 1))
    }
  }
  scheduleTask(task: Task, priority: number) {
    this.tasks.scheduleTask(task, priority)
    if (!this.running) {
      this.running = true
      this.starve()
    }
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixed, []byte(`
export type Task = () => void
export interface Scheduler {
  scheduleTask(task: Task, priority: number, fiber?: RuntimeFiber<unknown, unknown>): void
}
export class SchedulerRunner {
  running = false
  tasks = new PriorityBuckets()
  constructor(readonly scheduleDrain: (depth: number, drain: (depth: number) => void) => void) {}
  static cached(scheduleDrain: (depth: number, drain: (depth: number) => void) => void) {
    const fallback = new SchedulerRunner(scheduleDrain)
    const runners = new WeakMap<RuntimeFiber<unknown, unknown>, SchedulerRunner>()
    return (fiber?: RuntimeFiber<unknown, unknown>) => {
      if (fiber === undefined) return fallback
      let runner = runners.get(fiber)
      if (runner === undefined) {
        runner = new SchedulerRunner(scheduleDrain)
        runners.set(fiber, runner)
      }
      return runner
    }
  }
}
export class MixedScheduler implements Scheduler {
  private readonly getRunner = SchedulerRunner.cached((depth, drain) => {
    if (depth >= this.maxNextTickBeforeTimer) {
      setTimeout(() => drain(0), 0)
    } else {
      Promise.resolve(void 0).then(() => drain(depth + 1))
    }
  })
  constructor(readonly maxNextTickBeforeTimer: number) {}
  scheduleTask(task: Task, priority: number, fiber?: RuntimeFiber<unknown, unknown>) {
    this.getRunner(fiber).scheduleTask(task, priority)
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{vuln, fixed}, dir)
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
	seen := false
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.module.context" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(n.Prop("loc"), "vuln.ts") && strings.Contains(tokens, "effect_mixed_scheduler_shared_runner=true") {
			seen = true
		}
		if strings.Contains(n.Prop("loc"), "fixed.ts") && strings.Contains(tokens, "effect_mixed_scheduler_shared_runner=true") {
			t.Fatalf("fixed scheduler runner isolation should suppress shared-runner token: %s", tokens)
		}
	}
	if !seen {
		t.Fatalf("vulnerable MixedScheduler shared-runner token was not emitted; nodes=%#v", nodes)
	}
}

// paramIsPublicEntry reports whether a function's parameter node carries the
// `exported` prop — what the library param-source applicator gates on, so a
// public API's parameters can be labelled sources.
func paramIsPublicEntry(g usg.Store, fn, name string) bool {
	id := paramOf(g, fn, name)
	if id == "" {
		return false
	}
	n, ok, err := g.GetNode(id)
	return err == nil && ok && n.Prop("exported") == "true"
}

func findFuncDef(prog nir.Program, name string) (nir.FuncDef, bool) {
	for _, mod := range prog.Modules {
		if fn, ok := findFuncDefInStmts(mod.Body, name); ok {
			return fn, true
		}
	}
	return nir.FuncDef{}, false
}

func findFuncDefInStmts(stmts []nir.Stmt, name string) (nir.FuncDef, bool) {
	for _, st := range stmts {
		switch s := st.(type) {
		case nir.FuncDef:
			if s.Name == name {
				return s, true
			}
			if fn, ok := findFuncDefInStmts(s.Body, name); ok {
				return fn, true
			}
		case nir.ClassDef:
			if fn, ok := findFuncDefInStmts(s.Body, name); ok {
				return fn, true
			}
		case nir.Block:
			if fn, ok := findFuncDefInStmts(s.Stmts, name); ok {
				return fn, true
			}
		case nir.If:
			if fn, ok := findFuncDefInStmts(s.Then, name); ok {
				return fn, true
			}
			if fn, ok := findFuncDefInStmts(s.Else, name); ok {
				return fn, true
			}
		case nir.Loop:
			if fn, ok := findFuncDefInStmts(s.Body, name); ok {
				return fn, true
			}
		case nir.Try:
			if fn, ok := findFuncDefInStmts(s.Body, name); ok {
				return fn, true
			}
			for _, h := range s.Handlers {
				if fn, ok := findFuncDefInStmts(h, name); ok {
					return fn, true
				}
			}
		}
	}
	return nir.FuncDef{}, false
}

func funcBodyHasPath(stmts []nir.Stmt, path string) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case nir.ExprStmt:
			if exprHasPath(s.Value, path) {
				return true
			}
		case nir.Return:
			if exprHasPath(s.Value, path) {
				return true
			}
		case nir.Assign:
			if exprHasPath(s.Value, path) {
				return true
			}
		case nir.Block:
			if funcBodyHasPath(s.Stmts, path) {
				return true
			}
		case nir.If:
			if funcBodyHasPath(s.Then, path) || funcBodyHasPath(s.Else, path) {
				return true
			}
		case nir.Loop:
			if funcBodyHasPath(s.Body, path) {
				return true
			}
		case nir.Try:
			if funcBodyHasPath(s.Body, path) {
				return true
			}
			for _, h := range s.Handlers {
				if funcBodyHasPath(h, path) {
					return true
				}
			}
		}
	}
	return false
}

func funcBodyHasAssignTarget(stmts []nir.Stmt, target string) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case nir.Assign:
			for _, t := range s.Targets {
				if t == target {
					return true
				}
			}
		case nir.Block:
			if funcBodyHasAssignTarget(s.Stmts, target) {
				return true
			}
		case nir.If:
			if funcBodyHasAssignTarget(s.Then, target) || funcBodyHasAssignTarget(s.Else, target) {
				return true
			}
		case nir.Loop:
			if funcBodyHasAssignTarget(s.Body, target) {
				return true
			}
		case nir.Try:
			if funcBodyHasAssignTarget(s.Body, target) {
				return true
			}
			for _, h := range s.Handlers {
				if funcBodyHasAssignTarget(h, target) {
					return true
				}
			}
		}
	}
	return false
}

func exprHasPath(expr nir.Expr, path string) bool {
	switch e := expr.(type) {
	case nir.Call:
		if e.Path == path {
			return true
		}
		for _, arg := range e.Args {
			if exprHasPath(arg, path) {
				return true
			}
		}
		return exprHasPath(e.Callee, path)
	case nir.Attr:
		return exprHasPath(e.Base, path)
	case nir.Index:
		return exprHasPath(e.Base, path) || exprHasPath(e.Key, path)
	case nir.Thru:
		return exprHasPath(e.Inner, path)
	case nir.Format:
		for _, part := range e.Parts {
			if exprHasPath(part, path) {
				return true
			}
		}
	}
	return false
}

func funcBodyHasCall(stmts []nir.Stmt, method string) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case nir.ExprStmt:
			if exprHasCall(s.Value, method) {
				return true
			}
		case nir.Return:
			if exprHasCall(s.Value, method) {
				return true
			}
		case nir.Assign:
			if exprHasCall(s.Value, method) {
				return true
			}
		case nir.Block:
			if funcBodyHasCall(s.Stmts, method) {
				return true
			}
		case nir.If:
			if funcBodyHasCall(s.Then, method) || funcBodyHasCall(s.Else, method) {
				return true
			}
		case nir.Loop:
			if funcBodyHasCall(s.Body, method) {
				return true
			}
		case nir.Try:
			if funcBodyHasCall(s.Body, method) {
				return true
			}
			for _, h := range s.Handlers {
				if funcBodyHasCall(h, method) {
					return true
				}
			}
		}
	}
	return false
}

func exprHasCall(expr nir.Expr, method string) bool {
	switch e := expr.(type) {
	case nir.Call:
		if e.Method == method {
			return true
		}
		for _, arg := range e.Args {
			if exprHasCall(arg, method) {
				return true
			}
		}
	case nir.Thru:
		return exprHasCall(e.Inner, method)
	case nir.Format:
		for _, part := range e.Parts {
			if exprHasCall(part, method) {
				return true
			}
		}
	case nir.Seq:
		for _, part := range e.Parts {
			if exprHasCall(part, method) {
				return true
			}
		}
	}
	return false
}

func funcBodyHasCallArgPath(stmts []nir.Stmt, method, path string) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case nir.ExprStmt:
			if exprHasCallArgPath(s.Value, method, path) {
				return true
			}
		case nir.Return:
			if exprHasCallArgPath(s.Value, method, path) {
				return true
			}
		case nir.Assign:
			if exprHasCallArgPath(s.Value, method, path) {
				return true
			}
		case nir.Block:
			if funcBodyHasCallArgPath(s.Stmts, method, path) {
				return true
			}
		case nir.If:
			if funcBodyHasCallArgPath(s.Then, method, path) || funcBodyHasCallArgPath(s.Else, method, path) {
				return true
			}
		case nir.Loop:
			if funcBodyHasCallArgPath(s.Body, method, path) {
				return true
			}
		case nir.Try:
			if funcBodyHasCallArgPath(s.Body, method, path) {
				return true
			}
			for _, h := range s.Handlers {
				if funcBodyHasCallArgPath(h, method, path) {
					return true
				}
			}
		}
	}
	return false
}

func exprHasCallArgPath(expr nir.Expr, method, path string) bool {
	switch e := expr.(type) {
	case nir.Call:
		if e.Method == method {
			for _, arg := range e.Args {
				if exprPathEquals(arg, path) {
					return true
				}
			}
		}
		for _, arg := range e.Args {
			if exprHasCallArgPath(arg, method, path) {
				return true
			}
		}
		return exprHasCallArgPath(e.Callee, method, path)
	case nir.Thru:
		return exprHasCallArgPath(e.Inner, method, path)
	case nir.Format:
		for _, part := range e.Parts {
			if exprHasCallArgPath(part, method, path) {
				return true
			}
		}
	case nir.Seq:
		for _, part := range e.Parts {
			if exprHasCallArgPath(part, method, path) {
				return true
			}
		}
	}
	return false
}

func exprPathEquals(expr nir.Expr, path string) bool {
	switch e := expr.(type) {
	case nir.Attr:
		return e.Path == path
	case nir.Thru:
		return exprPathEquals(e.Inner, path)
	}
	return false
}

// TestJavaScriptObjectMethodsInCallArgumentsAreLowered pins the fix for a gap that
// made a whole class of bindings unmatchable: object literals were only scanned for
// methods when they were a variable's value, so a config object passed straight to
// a call (`$.extend(defaults, { opts: { onCellHtmlData() {…} } })`) contributed no
// function at all. Anything keyed on the method name could never fire.
func TestJavaScriptObjectMethodsInCallArgumentsAreLowered(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.js")
	src := []byte(`
$.extend($.fn.bootstrapTable.defaults, {
  exportOptions: {
    onCellHtmlData (cell, rowIndex, colIndex, htmlData) {
      return htmlData;
    }
  }
});
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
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
	// The method lowers to a function body of its own, which the graph carries as an
	// analysis.function.context call naming it.
	for _, n := range nodes {
		if n.CalleePath == "analysis.function.context" && strings.Contains(n.StrArgs, "name=onCellHtmlData") {
			return
		}
	}
	t.Fatalf("no function lowered for the nested object method; nodes=%#v", nodes)
}

func TestJavaScriptLoopRestartFactsMatchTheRecordedDesign(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"restart.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  let next: string | null = links[0]
  while (next && i < limit) {
    if (next === 'self') continue
    console.log(next)
    next = links[i]
    i++
  }
}
`,
		"advanced.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  let next: string | null = links[0]
  while (next && i < limit) {
    i++
    if (next === 'self') continue
    console.log(next)
    next = links[i]
  }
}
`,
		"opassign.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  while (i < limit) {
    if (links[i] === 'self') continue
    i += 1
  }
}
`,
		"plainassign.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  while (i < limit) {
    if (links[i] === 'self') continue
    i = i + 1
  }
}
`,
		"update.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  while (i < limit) {
    if (links[i] === 'self') continue
    i++
  }
}
`,
		"sibling.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  let next: string | null = links[0]
  while (next && i < limit) {
    if (next === 'a') { i++; continue }
    if (next === 'b') continue
    console.log(next)
    next = links[i]
    i++
  }
}
`,
		"forinfinite.ts": `
export function crawl(links: string[], limit: number) {
  let next: string | null = links[0]
  let i = 0
  for (;;) {
    if (i >= limit) break
    if (next === 'self') continue
    console.log(next)
    next = links[i]
    i++
  }
}
`,
		"forupdate.ts": `
export function crawl(links: string[], limit: number) {
  let next: string | null = links[0]
  for (let i = 0; i < limit; i++) {
    if (next === 'self') continue
    console.log(next)
    next = links[i]
  }
}
`,
		"condassign.ts": `
export function read(reader: any) {
  let line: string | null
  let i = 0
  while ((line = reader.readLine()) != null && i < 100) {
    if (line === '') continue
    console.log(line)
    i++
  }
}
`,
		"external.ts": `
export let running = true
export function loop(dispatch: (e: any) => void) {
  while (running) {
    const e = nextEvent()
    if (e == null) continue
    dispatch(e)
  }
}
`,
		"receiver.ts": `
export function drain(queue: string[]) {
  while (queue.length > 0) {
    const item = queue.shift()
    if (item === 'self') continue
    console.log(item)
  }
}
`,
		"branchcover.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  let next: string | null = links[0]
  while (next && i < limit) {
    if (next === 'self') { i++; next = links[i]; continue }
    console.log(next)
    i++
    next = links[i]
  }
}
`,
		"nestedfn.ts": `
export function outer(links: string[], limit: number) {
  const inner = () => {
    let i = 0
    let next: string | null = links[0]
    while (next && i < limit) {
      if (next === 'self') continue
      console.log(next)
      next = links[i]
      i++
    }
  }
  return inner
}
`,
		"getarg.ts": `
export function parseArg(argv: string[]) {
  const options: Record<string, string> = {}

  function getArg(): string {
    const arg = argv.shift()
    if (arg == null) return ''
    if (arg.indexOf('--') === 0) {
      const pair = arg.split('=')
      if (pair.length > 1) options[pair[0]] = pair[1]
      return pair[0]
    }
    return arg
  }

  while (argv.length) {
    const arg = getArg()
    if (arg.indexOf('--') === 0) {
      if (!(arg in options)) continue
      console.log(arg)
    } else {
      console.log(arg)
    }
  }
}
`,
		"fornocond.ts": `
export function crawl(links: string[], limit: number) {
  let i = 0
  while (true) {
    for (; i < limit;) {
      if (links[i] === 'self') continue
      i++
    }
    break
  }
}
`,
		"rebind.ts": `
export function scan(input: string, e: RegExp) {
  const out: string[] = []
  for (e.lastIndex = 0;;) {
    var L = e.exec(input)
    if (!L) break
    if (L[0] === 'x') continue
    out.push(L[0])
    L = String(L)
  }
  return out
}
`,
		"forincrement.ts": `
export function spans(h: any, d: boolean) {
  for (var i = 0; i < h.markedSpans.length; ++i) {
    var k = h.markedSpans[i]
    if (d && k.explicitlyCleared) {
      if (h.markedSpans) { --i; continue }
      break
    }
    if (!k.atomic) continue
    var l = k.find(1)
  }
}
`,
		"opaquecall.ts": `
export function crawl(links: string[], limit: number, advance: (f: () => void) => void) {
  let i = 0
  let next: string | null = links[0]
  while (next && i < limit) {
    advance(() => { i++ })
    if (next === 'self') continue
    next = links[i]
  }
}
`,
	}
	var paths []string
	for name, src := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	prog, err := treesitter.ExtractJavaScript(paths, dir)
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
	// restart[filename] = functions whose context carries the restart fact,
	// hidden[filename] = same for the unresolved-call control.
	restart := map[string][]string{}
	hidden := map[string][]string{}
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		loc := n.Prop("loc")
		if strings.Contains(tokens, "loop_restart_without_progress=true") {
			restart[loc] = append(restart[loc], loc)
		}
		if strings.Contains(tokens, "loop_progress_hidden_in_call=true") {
			hidden[loc] = append(hidden[loc], loc)
		}
	}
	if len(restart) != 10 {
		t.Fatalf("restart fact should attribute to exactly ten innermost functions (restart, opassign, plainassign, update, sibling, forinfinite, fornocond, nestedfn-inner, opaquecall, rebind), got %d: %v", len(restart), restart)
	}
	for _, absent := range []string{"advanced.ts", "forupdate.ts", "forincrement.ts", "condassign.ts", "external.ts", "receiver.ts", "branchcover.ts", "getarg.ts"} {
		for loc := range restart {
			if strings.Contains(loc, absent) {
				t.Fatalf("loop restart fact must not attribute to %s: %v", absent, loc)
			}
		}
	}
	if len(hidden) != 2 {
		t.Fatalf("unresolved-call control should attribute to opaquecall.ts and rebind.ts only, got %d: %v", len(hidden), hidden)
	}
	for loc := range hidden {
		if !strings.Contains(loc, "opaquecall.ts") && !strings.Contains(loc, "rebind.ts") {
			t.Fatalf("unresolved-call control attributed to the wrong function: %s", loc)
		}
	}
}

func TestJavaScriptTernaryAllocatedContainerWriteObservation(t *testing.T) {
	dir := t.TempDir()
	allocated := filepath.Join(dir, "allocated.js")
	mixed := filepath.Join(dir, "mixed.js")
	computed := filepath.Join(dir, "computed.js")
	if err := os.WriteFile(allocated, []byte("function alloc(root, path, deep) {\n"+
		"  root[path] = deep ? [] : {};\n"+
		"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mixed, []byte("function both(root, path, deep) {\n"+
		"  root[path] = deep ? {} : {};\n"+
		"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(computed, []byte("function store(root, path, deep, value) {\n"+
		"  root[path] = deep ? {} : value;\n"+
		"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{allocated, mixed, computed}, dir)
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
	sawAllocated, sawBoth, sawComputed := false, false, false
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		tokens := n.Prop("str_args")
		switch {
		case strings.Contains(tokens, "name=alloc"):
			sawAllocated = strings.Contains(tokens, "dynamic_property_write_object_literal=true") &&
				strings.Contains(tokens, "dynamic_property_write_array_literal=true")
		case strings.Contains(tokens, "name=both"):
			sawBoth = strings.Contains(tokens, "dynamic_property_write_object_literal=true") &&
				!strings.Contains(tokens, "dynamic_property_write_array_literal=true")
		case strings.Contains(tokens, "name=store"):
			sawComputed = !strings.Contains(tokens, "dynamic_property_write_object_literal=true") &&
				!strings.Contains(tokens, "dynamic_property_write_array_literal=true")
		}
	}
	if !sawAllocated || !sawBoth || !sawComputed {
		t.Fatalf("ternary-allocated container kinds not observed: allocated=%v both=%v computed=%v", sawAllocated, sawBoth, sawComputed)
	}
}

// The promisified-wrapper idiom, as TypeScript actually spells it: the calls
// through `runIt` and `execAsync` have to carry the same callee path as the
// direct `exec(cmd)` above them, or no binding naming child_process.exec sees
// them (CVE-2026-8112's shape).
func TestTypeScriptConstAliasedCalleeResolvesToTheWrappedImport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kernel.ts")
	src := []byte(`import { exec } from "node:child_process";
import { promisify } from "node:util";

const execAsync = promisify(exec);
const runIt = exec;

export async function pulse(cmd: string) {
  exec(cmd);
  runIt(cmd);
  await execAsync(cmd, { env: {} });
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"kernel.ts:8":  "node:child_process.exec",
		"kernel.ts:9":  "node:child_process.exec",
		"kernel.ts:10": "node:child_process.exec",
	}
	got := map[string]string{}
	ids, _ := g.NodesOfType("code.Call")
	for _, id := range ids {
		n, _, _ := g.GetNode(id)
		if _, ok := want[n.Prop("loc")]; ok {
			got[n.Prop("loc")] = n.Prop("callee_path")
		}
	}
	for loc, w := range want {
		if got[loc] != w {
			t.Errorf("callee_path at %s = %q, want %q", loc, got[loc], w)
		}
	}
}

// `(new Function(body))()` runs attacker-shaped text as code: the Function
// constructor is a real call site whose argument must reach an Arg slot, the
// same slot a `Function(body)` assignment produces. The parentheses put the
// constructor call behind the parenthesized-expression chain, so the lowering
// has to see through it to lower the inner call.
func TestJavaScriptInvokedConstructorArgGetsArgSlot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eval.js")
	src := []byte("module.exports = function handler(req) {\n" +
		"  (new Function(req.query.expr))();\n" +
		"};\n")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractJavaScript([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := g.NodesOfType("code.Call")
	for _, id := range ids {
		n, _, _ := g.GetNode(id)
		if n.Prop("callee_path") == "Function" && n.Prop("arg0") != "" {
			return
		}
	}
	t.Fatalf("no code.Call for the Function constructor with an arg0 slot; nodes=%d", len(ids))
}
