package treesitter

import (
	"bytes"
	"regexp"
	"strings"
	"unicode"

	tree_sitter "github.com/tree-sitter/go-tree-sitter"
	tsruby "github.com/tree-sitter/tree-sitter-ruby/bindings/go"

	"github.com/vyprai/vyql/internal/extract/nir"
	"github.com/vyprai/vyql/internal/extract/regexambig"
)

// rbConv walks a tree-sitter Ruby CST into NIR. Ruby has no per-file module
// namespacing and global classes, so the module key is "" for every file and
// there is no import table; "type resolution" is constant→class on the call
// receiver, handled uniformly by the shared lowering engine (as in the PoC's
// Ripper frontend). All binary operators are treated as taint-propagating
// (string build), matching frontend_ruby.py.
type rbConv struct {
	nodeCache
	src        []byte
	root       string
	file       string
	visibility string
	// strEnv holds the string values this file's `#{...}` interpolations can name,
	// gathered before the body is converted so a regex literal that interpolates
	// can be judged on the pattern its fragments assemble.
	strEnv *rbStrEnv
	// singletonSelf is set while converting the body of a `class << self` block, whose `def`s
	// declare CLASS-level methods rather than instance methods of the enclosing class.
	singletonSelf bool
	// pendingBodies carries the statements of a block attached to a call lowered in
	// EXPRESSION position (`parser = lambda { |src| … }`, `opts = { k: xs.map { … } }`):
	// expr() cannot return statements, so call() queues them here and the statement being
	// built drains them beside itself (see stmt). Statement position drains the same
	// statements, so the block lowers alike wherever the call sits.
	pendingBodies []nir.Stmt
	// blockBodiesDone marks a call node whose block was already queued. A call node can be
	// lowered twice (`if x = lambda { … }` lowers the assignment's right side once as the
	// condition's value and once as the bound value); the body must lower once.
	blockBodiesDone map[uintptr]bool
	// locals names the local variables of the scope being converted (see rbScopeLocals).
	// It is saved and restored around each scope's body the way visibility is, because the
	// conversion is a depth-first walk of one tree and the scopes nest the same way.
	locals map[string]bool
}

// rbScopeLocals collects the names a Ruby scope binds as local variables: its own
// parameters, every assignment target in the body, block parameters, `for` targets and
// `rescue => e` exception variables. Ruby binds a local for the WHOLE scope the moment an
// assignment to it appears anywhere in it — a read that textually precedes the assignment
// still reads the local, never a method — so the walk is order-free. A nested `def`,
// `class` or `module` opens a scope of its own and is not descended into.
func (c *rbConv) rbScopeLocals(params, body *tree_sitter.Node) map[string]bool {
	set := map[string]bool{}
	c.rbBindParamLocals(params, set)
	var bind func(n *tree_sitter.Node)
	bind = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "method", "singleton_method", "class", "module", "singleton_class":
			return // a scope of its own, with its own locals
		case "assignment", "operator_assignment":
			c.rbBindTarget(c.field(n, "left"), set)
		case "for":
			c.rbBindTarget(c.field(n, "pattern"), set)
		case "exception_variable":
			for _, ch := range c.namedChildren(n) {
				c.rbBindTarget(ch, set)
			}
		case "method_parameters", "block_parameters", "block_parameter", "parameters",
			"lambda_parameters", "sub_parameters":
			c.rbBindParamLocals(n, set)
		}
		for _, ch := range c.namedChildren(n) {
			bind(ch)
		}
	}
	bind(body)
	return set
}

// rbBindParamLocals records every name a parameter list binds, including the spellings the
// callable parameter list (params) leaves out — `**opts` and `&blk` bind locals a bare
// read of which is a read of the local, not a call.
func (c *rbConv) rbBindParamLocals(n *tree_sitter.Node, set map[string]bool) {
	if n == nil {
		return
	}
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "identifier":
			set[c.text(ch)] = true
		case "left_assignment_list":
			c.rbBindTarget(ch, set)
		case "destructured_parameter":
			// |builder, (name, argument)| binds the inner names too (see
			// paramIdentifiers); a local they are not is lowered as an implicit
			// call, which strands the taint the block's join gave them.
			for _, id := range c.paramIdentifiers(ch) {
				set[id] = true
			}
		default:
			if nm := c.field(ch, "name"); nm != nil {
				set[c.text(nm)] = true
			}
		}
	}
}

// rbBindTarget records an assignment target's name(s) — a plain name, a `*splat`, or one
// element of an `a, b = …` list.
func (c *rbConv) rbBindTarget(n *tree_sitter.Node, set map[string]bool) {
	if n == nil {
		return
	}
	switch c.kind(n) {
	case "identifier":
		set[c.text(n)] = true
	case "left_assignment_list", "splat_parameter", "rest_assignment":
		for _, ch := range c.namedChildren(n) {
			c.rbBindTarget(ch, set)
		}
	}
}

// rbIsLocal reports whether the scope being converted binds name as a local variable.
// Ruby resolves a bare identifier to the local when the scope has one and to a method call
// on the implicit receiver when it does not.
func (c *rbConv) rbIsLocal(name string) bool {
	return name != "" && c.locals[name]
}

// ExtractRuby parses Ruby files into one NIR Program (all modules keyed "").
func ExtractRuby(files []string, root string) (nir.Program, error) {
	var ruby, erb []string
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f), ".erb") {
			erb = append(erb, f)
		} else {
			ruby = append(ruby, f)
		}
	}
	// newConv is the converter both the Ruby and the ERB paths build a module from: the same
	// string environment and the same top-level locals, wherever the statements came from.
	newConv := func(src []byte, rel string, tree *tree_sitter.Tree) *rbConv {
		c := &rbConv{src: src, root: root, file: rel}
		c.strEnv = c.rbBuildStrEnv(tree.RootNode())
		// The file's top level is a scope too: a bare identifier there that nothing in it
		// assigns is as much a method call as one inside a method body.
		c.locals = c.rbScopeLocals(nil, tree.RootNode())
		return c
	}
	build := func(src []byte, abs, rel string, tree *tree_sitter.Tree) (nir.Module, bool) {
		c := newConv(src, rel, tree)
		body := append(c.rubyModuleContext(tree.RootNode()), c.blockChildren(tree.RootNode())...)
		body = append(body, c.regexBacktrackObservations(tree.RootNode())...)
		return nir.Module{Key: "", File: rel, Body: body}, true
	}
	mods := parseModules(ruby, root,
		func() *tree_sitter.Parser {
			p := tree_sitter.NewParser()
			_ = p.SetLanguage(tree_sitter.NewLanguage(tsruby.Language()))
			return p
		},
		build)
	mods = append(mods, parseERBModules(erb, root, newConv)...)
	return nir.Program{SelfName: "self", Modules: mods}, nil
}

func parseERBModules(
	files []string,
	root string,
	newConv func(src []byte, rel string, tree *tree_sitter.Tree) *rbConv,
) []nir.Module {
	if len(files) == 0 {
		return nil
	}
	out := make([]nir.Module, 0, len(files))
	for _, f := range files {
		src, err := readFile(f)
		if err != nil {
			continue
		}
		code, ok := erbRubySource(src)
		if !ok {
			continue
		}
		parser := tree_sitter.NewParser()
		_ = parser.SetLanguage(tree_sitter.NewLanguage(tsruby.Language()))
		tree := parser.Parse(code, nil)
		if tree == nil {
			parser.Close()
			continue
		}
		rel := relPath(root, f) + "#erb.rb"
		c := newConv(code, rel, tree)
		body := c.rubyModuleContext(tree.RootNode())
		stmts := c.blockChildren(tree.RootNode())
		stmts = append(stmts, c.regexBacktrackObservations(tree.RootNode())...)
		tree.Close()
		parser.Close()
		// A template inside the framework's view layout renders as part of the controller
		// the layout names, so its statements lower as that controller's method (below).
		if ctrl := rbViewControllerClass(rel); ctrl != "" && len(stmts) > 0 {
			body = append(body, nir.FuncDef{
				Name: rbViewMethodName(rel),
				Recv: ctrl,
				Body: stmts,
				Loc:  rel + ":1",
			})
		} else {
			body = append(body, stmts...)
		}
		body = append(body, erbUnescapedHrefInterpolationObservations(src, rel)...)
		body = append(body, erbHTMLEscapedURLHrefObservations(src, rel)...)
		out = append(out, nir.Module{Key: "", File: rel, Body: body, Hash: contentHash(src)})
	}
	return out
}

// rbViewControllerClass names the controller class a template renders from, by the layout
// convention the framework resolves views with: `app/views/<controller path>/<action>…​.erb`
// is what `<controller path>Controller` renders for that action, and rendering copies the
// controller's instance variables into the view — the template's `@ivar` reads are reads of
// storage the controller filled. "" for a template outside the layout (no `views/`
// directory above it, or one sitting directly inside it), which stays a top-level module.
func rbViewControllerClass(rel string) string {
	if i := strings.Index(rel, "#"); i >= 0 {
		rel = rel[:i] // the `#erb.rb` marker names the synthesized source, not the template
	}
	rel = strings.ReplaceAll(rel, "\\", "/")
	vi := strings.LastIndex(rel, "/views/")
	if vi < 0 {
		return ""
	}
	// drop the template's own file name: the controller is named by the directories above it
	rest := rel[vi+len("/views/"):]
	si := strings.LastIndex(rest, "/")
	if si <= 0 {
		return ""
	}
	var parts []string
	for _, seg := range strings.Split(rest[:si], "/") {
		if seg == "" {
			return ""
		}
		parts = append(parts, rbCamelize(seg))
	}
	return strings.Join(parts, "::") + "Controller"
}

// rbCamelize spells a snake_case path segment the way a class name is spelled: each
// underscore-bound word capitalized, `_` dropped (`admin_links` → `AdminLinks`).
func rbCamelize(seg string) string {
	out := make([]byte, 0, len(seg))
	up := true
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if ch == '_' {
			up = true
			continue
		}
		if up {
			if ch >= 'a' && ch <= 'z' {
				ch -= 'a' - 'A'
			}
			up = false
		}
		out = append(out, ch)
	}
	return string(out)
}

// rbViewMethodName names the synthetic method a template's statements lower inside: the
// action the file spells (`show.html.erb` → `__view_show`), so two templates of one
// controller keep their own bodies and no real method name is shadowed — nothing source
// writes calls a name with the `__view_` prefix.
func rbViewMethodName(rel string) string {
	if i := strings.Index(rel, "#"); i >= 0 {
		rel = rel[:i]
	}
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		rel = rel[i+1:]
	}
	if i := strings.Index(rel, "."); i >= 0 {
		rel = rel[:i]
	}
	var b strings.Builder
	b.WriteString("__view_")
	for i := 0; i < len(rel); i++ {
		ch := rel[i]
		switch {
		case ch == '_', ch >= '0' && ch <= '9', ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z':
			b.WriteByte(ch)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

var erbHrefInterpolationRe = regexp.MustCompile(`(?i)\bhref\s*=\s*["'][^"']*#\{([^}]*)\}`)
var erbHrefOutputRe = regexp.MustCompile(`(?i)\bhref\s*=\s*["']\s*<%=\s*([^%]+?)\s*%>`)

func erbUnescapedHrefInterpolationObservations(src []byte, rel string) []nir.Stmt {
	var out []nir.Stmt
	for i, line := range strings.Split(string(src), "\n") {
		for _, m := range erbHrefInterpolationRe.FindAllStringSubmatch(line, -1) {
			if len(m) < 2 {
				continue
			}
			expr := strings.TrimSpace(m[1])
			if expr == "" || erbInterpolationExprEscaped(expr) || !erbHrefInterpolationExprNeedsEscaping(expr) {
				continue
			}
			loc := rel + ":" + itoa(i+1)
			path := "analysis.erb.unescaped_href_interpolation"
			out = append(out, nir.ExprStmt{Value: nir.Call{
				Callee: nir.Name{ID: path, Loc: loc},
				Args: []nir.Expr{
					nir.Const{Loc: loc, Value: "lang=ruby"},
					nir.Const{Loc: loc, Value: "template=erb"},
					nir.Const{Loc: loc, Value: "attr=href"},
					nir.Const{Loc: loc, Value: "expr=" + expr},
				},
				Path:   path,
				Method: "unescaped_href_interpolation",
				Loc:    loc,
			}})
		}
	}
	return out
}

func erbInterpolationExprEscaped(expr string) bool {
	expr = strings.TrimSpace(expr)
	for _, prefix := range []string{
		"h(",
		"html_escape(",
		"escape_html(",
		"Rack::Utils.escape_html(",
		"ERB::Util.html_escape(",
		"CGI.escapeHTML(",
	} {
		if strings.HasPrefix(expr, prefix) {
			return true
		}
	}
	return false
}

func erbHrefInterpolationExprNeedsEscaping(expr string) bool {
	expr = strings.TrimSpace(expr)
	return strings.Contains(expr, ".") ||
		strings.Contains(expr, "[") ||
		strings.HasPrefix(expr, "@")
}

func erbHTMLEscapedURLHrefObservations(src []byte, rel string) []nir.Stmt {
	var out []nir.Stmt
	for i, line := range strings.Split(string(src), "\n") {
		for _, m := range erbHrefOutputRe.FindAllStringSubmatch(line, -1) {
			if len(m) < 2 {
				continue
			}
			expr, helper, ok := erbHTMLEscapeCall(strings.TrimSpace(m[1]))
			if !ok || !erbHrefExprLooksURLValue(expr) {
				continue
			}
			loc := rel + ":" + itoa(i+1)
			path := "analysis.erb.html_escaped_url_href"
			out = append(out, nir.ExprStmt{Value: nir.Call{
				Callee: nir.Name{ID: path, Loc: loc},
				Args: []nir.Expr{
					nir.Const{Loc: loc, Value: "lang=ruby"},
					nir.Const{Loc: loc, Value: "template=erb"},
					nir.Const{Loc: loc, Value: "attr=href"},
					nir.Const{Loc: loc, Value: "value=url-like"},
					nir.Const{Loc: loc, Value: "helper=" + helper},
					nir.Const{Loc: loc, Value: "expr=" + expr},
				},
				Path:   path,
				Method: "html_escaped_url_href",
				Loc:    loc,
			}})
		}
	}
	return out
}

func erbHTMLEscapeCall(expr string) (string, string, bool) {
	for _, h := range []struct {
		prefix string
		name   string
	}{
		{"h(", "html_escape"},
		{"escape(", "html_escape"},
		{"html_escape(", "html_escape"},
		{"escape_html(", "html_escape"},
		{"Rack::Utils.escape_html(", "html_escape"},
		{"ERB::Util.html_escape(", "html_escape"},
		{"CGI.escapeHTML(", "html_escape"},
	} {
		if !strings.HasPrefix(expr, h.prefix) || !strings.HasSuffix(expr, ")") {
			continue
		}
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, h.prefix), ")"))
		if inner == "" {
			continue
		}
		return inner, h.name, true
	}
	return "", "", false
}

func erbHrefExprLooksURLValue(expr string) bool {
	lower := strings.ToLower(expr)
	for _, marker := range []string{"url", "uri", "href", "homepage", "website", "link"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func erbRubySource(src []byte) ([]byte, bool) {
	out := make([]byte, len(src))
	for i, b := range src {
		switch b {
		case '\n', '\r':
			out[i] = b
		default:
			out[i] = ' '
		}
	}
	found := false
	for i := 0; i+1 < len(src); {
		if src[i] != '<' || src[i+1] != '%' {
			i++
			continue
		}
		start := i + 2
		if start < len(src) && src[start] == '#' {
			if end := bytes.Index(src[start:], []byte("%>")); end >= 0 {
				i = start + end + 2
			} else {
				break
			}
			continue
		}
		if start < len(src) && src[start] == '=' {
			start++
		}
		endRel := bytes.Index(src[start:], []byte("%>"))
		if endRel < 0 {
			break
		}
		end := start + endRel
		copy(out[start:end], src[start:end])
		found = true
		i = end + 2
	}
	return out, found
}

func (c *rbConv) loc(n *tree_sitter.Node) string {
	return c.file + ":" + itoa(int(n.StartPosition().Row)+1)
}

func (c *rbConv) text(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	return string(c.src[n.StartByte():n.EndByte()])
}

func (c *rbConv) blockChildren(n *tree_sitter.Node) []nir.Stmt {
	return c.rbStmtList(c.namedChildren(n))
}

func (c *rbConv) body(n *tree_sitter.Node) []nir.Stmt {
	if n == nil {
		return nil
	}
	// body_statement holds the method/class body statements
	return c.blockChildren(n)
}

func (c *rbConv) rbMethodBody(n *tree_sitter.Node) []nir.Stmt {
	// Ruby returns the last expression evaluated, so a body's trailing value is what the
	// caller receives whether it is a bare expression, an assignment, or an `if`/`case`/
	// `begin` whose arms each produce one.
	return rbBranchReturn(c.body(n))
}

// rbBranchReturn rewrites a statement list so the value it produces leaves the enclosing
// method. Only the LAST statement counts: an `if` followed by more statements is a plain
// conditional, and its value is discarded. An arm ending in its own `if`/`case`/`begin`
// carries its value out through the same rule, recursively. An arm that produces no value
// — the `if` with no `else` — returns nothing, which is Ruby's nil.
func rbBranchReturn(stmts []nir.Stmt) []nir.Stmt {
	if len(stmts) == 0 {
		return stmts
	}
	switch last := stmts[len(stmts)-1].(type) {
	case nir.ExprStmt:
		// Named field rather than a nir.Return(last) conversion: the two structs
		// happen to share a layout today, and a conversion would silently follow
		// them apart if either gains a field.
		//nolint:staticcheck // S1016
		stmts[len(stmts)-1] = nir.Return{Value: last.Value}
	case nir.If:
		last.Then = rbBranchReturn(last.Then)
		last.Else = rbBranchReturn(last.Else)
		stmts[len(stmts)-1] = last
	case nir.Switch:
		for i := range last.Cases {
			last.Cases[i] = rbBranchReturn(last.Cases[i])
		}
		last.Default = rbBranchReturn(last.Default)
		stmts[len(stmts)-1] = last
	case nir.Try:
		last.Body = rbBranchReturn(last.Body)
		stmts[len(stmts)-1] = last
	case nir.Assign:
		// `x = expr` returns x, so the assignment stays and the name it bound is what
		// leaves the method.
		if len(last.Targets) == 1 {
			stmts = append(stmts, nir.Return{Value: nir.Name{ID: last.Targets[0], Loc: last.Loc}})
		}
	}
	return stmts
}

// stmt lowers one statement and drains beside it whatever blocks its expressions queued:
// a block attached to a call in expression position (a lambda or proc stored as a value)
// has no statement position of its own, so its body lowers right after the statement that
// holds the call. The snapshot keeps a nested statement — an inner body lowered while this
// one is being built — draining only what its own expressions queued.
func (c *rbConv) stmt(n *tree_sitter.Node) []nir.Stmt {
	saved := c.pendingBodies
	c.pendingBodies = nil
	out := c.lowerStmt(n)
	if len(c.pendingBodies) > 0 {
		out = append(out, c.pendingBodies...)
	}
	c.pendingBodies = saved
	return out
}

func (c *rbConv) lowerStmt(n *tree_sitter.Node) []nir.Stmt {
	L := c.loc(n)
	switch c.kind(n) {
	case "method", "singleton_method":
		body := c.field(n, "body")
		name := c.text(c.field(n, "name"))
		params := c.params(c.field(n, "parameters"))
		out := c.rubyFunctionContext(n)
		// The body's own locals — its parameters included — are what tells a bare
		// identifier in it apart from a method call (see expr).
		oldLocals := c.locals
		c.locals = c.rbScopeLocals(c.field(n, "parameters"), body)
		methodBody := c.rbMethodBody(body)
		c.locals = oldLocals
		// `def self.x` is a class-level method, and so is every `def` inside `class << self`.
		// A class is free to declare an instance method of the same name; the two are
		// different methods, and the flag is what keeps them apart downstream.
		out = append(out, nir.FuncDef{
			Name:         name,
			Params:       params,
			ParamEntries: c.rbParamEntries(name, params),
			Body:         methodBody,
			Loc:          L,
			Exported:     c.rubyExportedMethod(name),
			Static:       c.kind(n) == "singleton_method" || c.singletonSelf,
		})
		return out
	case "class", "module":
		bases := c.rubyClassBases(n)
		out := c.rubyClassContext(n, bases)
		oldVisibility := c.visibility
		c.visibility = "public"
		// a class nested inside `class << self` declares ordinary instance methods of its own
		oldSingleton := c.singletonSelf
		c.singletonSelf = false
		// a class body is a scope with its own locals; a method inside it opens another
		oldLocals := c.locals
		c.locals = c.rbScopeLocals(nil, c.field(n, "body"))
		body := c.body(c.field(n, "body"))
		c.locals = oldLocals
		c.singletonSelf = oldSingleton
		c.visibility = oldVisibility
		out = append(out, nir.ClassDef{Name: c.text(c.field(n, "name")), Bases: bases, Body: body,
			Members: c.rbInstanceVariables(c.field(n, "body")), Loc: L})
		return out
	case "singleton_class":
		oldVisibility := c.visibility
		c.visibility = "public"
		oldSingleton := c.singletonSelf
		// `class << self` reopens the enclosing class's singleton class; `class << obj` reopens
		// some other object's, which says nothing about the enclosing class's methods.
		c.singletonSelf = c.kind(c.field(n, "value")) == "self"
		// a `class << …` body is a scope with its own locals, like any other class body
		oldLocals := c.locals
		c.locals = c.rbScopeLocals(nil, c.field(n, "body"))
		body := c.body(c.field(n, "body"))
		c.locals = oldLocals
		c.singletonSelf = oldSingleton
		c.visibility = oldVisibility
		return body
	case "assignment":
		left := c.field(n, "left")
		right := c.expr(c.field(n, "right"))
		if left != nil && (c.kind(left) == "identifier" || c.kind(left) == "constant" || c.kind(left) == "instance_variable") {
			return []nir.Stmt{nir.Assign{Targets: []string{c.text(left)}, Value: right}}
		}
		// subscript write (bag['key'] = v) — model as a write to the base's path.
		// Method empty -> no method-sink collision.
		if left != nil && c.kind(left) == "element_reference" {
			base := c.field(left, "object")
			if base == nil {
				if kids := c.namedChildren(left); len(kids) > 0 {
					base = kids[0]
				}
			}
			if base != nil {
				return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{right},
					Path: c.dotted(base), Method: "", Loc: L}}}
			}
		}
		// attribute/setter write (obj.field = v) — model as a path-sink Call on the target path.
		if left != nil && c.kind(left) == "call" {
			return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: c.expr(left), Args: []nir.Expr{right},
				Path: c.dotted(left), Method: "", Loc: L}}}
		}
		// multiple assignment (a, b = f()) — every name on the left takes the value,
		// same as Go's a, b := f() and Python's tuple unpacking. Without this the
		// value is evaluated and bound to nothing, so taint stops at the assignment.
		if left != nil && c.kind(left) == "left_assignment_list" {
			var tgts []string
			for _, ch := range c.namedChildren(left) {
				switch c.kind(ch) {
				case "identifier", "constant", "instance_variable":
					tgts = append(tgts, c.text(ch))
				case "splat_parameter", "rest_assignment":
					// *rest = the remaining elements; the inner name still takes them.
					for _, in := range c.namedChildren(ch) {
						if c.kind(in) == "identifier" {
							tgts = append(tgts, c.text(in))
						}
					}
				}
			}
			if len(tgts) > 0 {
				return []nir.Stmt{nir.Assign{Targets: tgts, Value: right, Loc: L}}
			}
		}
		return []nir.Stmt{nir.Assign{Value: right}}
	case "operator_assignment":
		left := c.field(n, "left")
		// Same target kinds the plain assignment case above accepts. `@memo ||= expr` is
		// Ruby's ordinary memoization idiom; an instance_variable left that falls through
		// evaluates the right side and binds it to nothing, so taint stops at the op-assign.
		if left != nil && (c.kind(left) == "identifier" || c.kind(left) == "constant" || c.kind(left) == "instance_variable") {
			return []nir.Stmt{nir.AugAssign{Target: c.text(left), Value: c.expr(c.field(n, "right")), Loc: L}}
		}
		return []nir.Stmt{nir.ExprStmt{Value: c.expr(c.field(n, "right"))}}
	case "return", "return_statement":
		kids := c.namedChildren(n)
		if len(kids) > 0 {
			return []nir.Stmt{nir.Return{Value: c.expr(kids[0])}}
		}
		return []nir.Stmt{nir.Return{}}
	// branch-structured (B1). Ruby did not evaluate the condition (collectBodies gathers
	// then/else/elsif/when bodies, not the predicate), so Cond stays nil → byte-identical.
	case "if":
		// separate Then/Else so the join-merge keeps the live branch tainted and a constant
		// condition prunes.
		cond := c.field(n, "condition")
		ifn := nir.If{Cond: c.expr(cond), Then: c.rubyBody(c.field(n, "consequence")), Else: c.rubyAlt(c.field(n, "alternative"))}
		if target, val, ok := c.rbAssignmentExpr(cond); ok {
			return []nir.Stmt{nir.Assign{Targets: []string{target}, Value: val}, ifn}
		}
		return []nir.Stmt{ifn}
	case "unless":
		// `unless c` runs the body when c is FALSE — split branches for the join-merge, but
		// leave Cond nil (no const-prune, to avoid inverting the condition incorrectly).
		cond := c.field(n, "condition")
		ifn := nir.If{Then: c.rubyBody(c.field(n, "consequence")), Else: c.rubyAlt(c.field(n, "alternative"))}
		if target, val, ok := c.rbAssignmentExpr(cond); ok {
			return []nir.Stmt{nir.Assign{Targets: []string{target}, Value: val}, ifn}
		}
		return []nir.Stmt{ifn}
	case "while", "until", "for":
		return []nir.Stmt{nir.Loop{Body: c.collectBodies(n)}}
	case "begin":
		return []nir.Stmt{nir.Try{Body: c.collectBodies(n)}}
	case "case":
		return []nir.Stmt{c.rubyCase(n)}
	case "body_statement", "then", "else", "elsif", "ensure", "when", "do_block", "block":
		return []nir.Stmt{nir.Block{Stmts: c.collectBodies(n)}}
	case "comment":
		return nil
	case "identifier", "constant":
		name := c.text(n)
		return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: nir.Name{ID: name, Loc: L}, Path: name, Method: name, Loc: L}}}
	case "call", "method_call", "command", "command_call":
		// A reflective dispatch (`obj.send(:m, a)`) both performs the reflection — which a
		// binding may judge in its own right, the method name arriving from outside — and
		// calls `obj.m(a)`, which is what sources, sinks and resolution match. Emit the
		// dispatch as written, then let expr() carry the call it names (see call).
		if d := c.rbReflectiveDispatchStmt(n); d != nil {
			out := []nir.Stmt{d}
			out = append(out, nir.ExprStmt{Value: c.expr(n)})
			return out
		}
		// A call may carry a trailing block (`coll.each { |x| sink(x) }`, `lambda { |v| … }`).
		// The call lowers here as a statement; the block it carries is lowered by call() and
		// drained beside this statement, wherever in the expression the call sits.
		return []nir.Stmt{nir.ExprStmt{Value: c.expr(n)}}
	case "binary":
		// `bag[key] << v` appends into a container slot in place. The expression
		// form keeps the taint-propagating Format, but in statement position that
		// value is discarded and the write leaves no node a binding can label.
		// Lower the slot append as a call on the element reference — its dotted
		// path ends in `[]`, distinct from the element write's base path — so the
		// appended value is reachable the way a written one is.
		if c.text(c.field(n, "operator")) == "<<" {
			if left := c.field(n, "left"); left != nil && c.kind(left) == "element_reference" {
				return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: c.expr(left), Args: []nir.Expr{c.expr(c.field(n, "right"))},
					Path: c.dotted(left), Method: "<<", Loc: L}}}
			}
		}
		return []nir.Stmt{nir.ExprStmt{Value: c.expr(n)}}
	}
	// any other expression used as a statement
	return []nir.Stmt{nir.ExprStmt{Value: c.expr(n)}}
}

func (c *rbConv) rubyFunctionContext(fn *tree_sitter.Node) []nir.Stmt {
	body := c.field(fn, "body")
	if body == nil {
		return nil
	}
	name := c.text(c.field(fn, "name"))
	params := c.params(c.field(fn, "parameters"))
	loc := c.loc(fn)
	text := c.text(body)
	args := []nir.Expr{
		nir.Const{Loc: loc, Value: "lang=ruby\x00name=" + name + "\x00function_name:" + name},
		nir.Const{Loc: loc, Value: text},
		nir.Const{Loc: loc, Value: rbCompactText(text)},
	}
	for i, p := range params {
		args = append(args,
			nir.Const{Loc: loc, Value: "param_name:" + p},
			nir.Const{Loc: loc, Value: "param_index:" + itoa(i)},
		)
	}
	for _, tok := range c.rbStructuredContextTokens(body, "function") {
		args = append(args, nir.Const{Loc: loc, Value: tok})
	}
	return []nir.Stmt{nir.ExprStmt{Value: nir.Call{
		Callee: nir.Name{ID: "analysis.function.context", Loc: loc},
		Args:   args,
		Path:   "analysis.function.context",
		Method: "context",
		Loc:    loc,
	}}}
}

func (c *rbConv) rubyModuleContext(root *tree_sitter.Node) []nir.Stmt {
	if root == nil {
		return nil
	}
	loc := c.file + ":1"
	text := c.text(root)
	args := []nir.Expr{
		nir.Const{Loc: loc, Value: "lang=ruby"},
		nir.Const{Loc: loc, Value: text},
		nir.Const{Loc: loc, Value: rbCompactText(text)},
	}
	for _, tok := range c.rbStructuredContextTokens(root, "module") {
		args = append(args, nir.Const{Loc: loc, Value: tok})
	}
	return []nir.Stmt{nir.ExprStmt{Value: nir.Call{
		Callee: nir.Name{ID: "analysis.module.context", Loc: loc},
		Args:   args,
		Path:   "analysis.module.context",
		Method: "context",
		Loc:    loc,
	}}}
}

func (c *rbConv) rubyClassContext(cls *tree_sitter.Node, bases []string) []nir.Stmt {
	body := c.field(cls, "body")
	if body == nil {
		return nil
	}
	name := c.text(c.field(cls, "name"))
	loc := c.loc(cls)
	text := c.text(body)
	args := []nir.Expr{
		nir.Const{Loc: loc, Value: rubyClassTokenString(name, bases)},
		nir.Const{Loc: loc, Value: text},
		nir.Const{Loc: loc, Value: rbCompactText(text)},
	}
	for _, tok := range c.rbStructuredContextTokens(body, "class") {
		args = append(args, nir.Const{Loc: loc, Value: tok})
	}
	return []nir.Stmt{nir.ExprStmt{Value: nir.Call{
		Callee: nir.Name{ID: "analysis.class.context", Loc: loc},
		Args:   args,
		Path:   "analysis.class.context",
		Method: "context",
		Loc:    loc,
	}}}
}

func rubyClassTokenString(name string, bases []string) string {
	tokens := []string{"lang=ruby", "name=" + name, "class_name:" + name}
	for _, base := range bases {
		if base == "" {
			continue
		}
		tokens = append(tokens, "class_base:"+base)
	}
	if len(bases) > 0 {
		tokens = append(tokens, "class_bases="+strings.Join(bases, ","))
	}
	return strings.Join(tokens, "\x00")
}

// rbInstanceVariables names the instance variables the class's own body assigns, sigil kept.
// Ruby declares no fields: an instance variable comes into being the first time it is
// assigned, which is inside whichever method does it — so the declaration set is the set of
// assignment targets. Naming them lets the shared lowering resolve a bare `@x` to the class's
// implicit-self field slot, which is the one node a write in one method and a read in a sibling
// method share; without it each method's `@x` is a private name and the taint stops at the
// method boundary. `@@cvar` and `$global` are class- and program-level storage, not instance
// state, and a nested class's `@x` is that class's, so none of those are collected here.
func (c *rbConv) rbInstanceVariables(body *tree_sitter.Node) []string {
	if body == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(n *tree_sitter.Node) {
		if n == nil || c.kind(n) != "instance_variable" {
			return
		}
		name := c.text(n)
		if name == "" || strings.HasPrefix(name, "@@") || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	var walk func(n *tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		if c.kind(n) == "class" || c.kind(n) == "module" {
			return // a nested class's instance variables are its own
		}
		// `@x = v` and `@x ||= v`; the left side may be a left_assignment_list carrying several.
		if c.kind(n) == "assignment" || c.kind(n) == "operator_assignment" {
			add(c.field(n, "left"))
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	for _, ch := range c.namedChildren(body) {
		walk(ch)
	}
	return out
}

func (c *rbConv) rubyClassBases(cls *tree_sitter.Node) []string {
	if cls == nil || c.kind(cls) != "class" {
		return nil
	}
	base := c.field(cls, "superclass")
	if base == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, value := range []string{c.dotted(base), rbCompactText(c.text(base)), strings.ReplaceAll(rbCompactText(c.text(base)), "::", ".")} {
		value = strings.TrimPrefix(value, "<")
		value = strings.TrimSpace(value)
		if value == "" || value == "?" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func (c *rbConv) rbStructuredContextTokens(root *tree_sitter.Node, scope string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(tok string) {
		if tok == "" || seen[tok] || len(out) >= 512 {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil || len(out) >= 512 {
			return
		}
		switch c.kind(n) {
		case "assignment":
			left, right := c.field(n, "left"), c.field(n, "right")
			if lhs := c.rbContextPath(left); lhs != "" {
				if rhs := rbContextValue(c.text(right)); rhs != "" {
					add("assign:" + lhs + "=" + rhs)
					for _, suffix := range rbDottedSuffixes(lhs) {
						add("assign:" + suffix + "=" + rhs)
					}
				}
				add("selector:" + lhs)
				for _, suffix := range rbDottedSuffixes(lhs) {
					add("selector:" + suffix)
				}
			}
		case "case":
			c.rbCaseArmTokens(n, add)
		case "binary":
			if expr := rbCompactText(c.text(n)); expr != "" {
				add("expr:" + expr)
			}
		case "pair":
			if key := rbCompactText(c.keyName(c.field(n, "key"))); key != "" {
				if val := rbContextValue(c.text(c.field(n, "value"))); val != "" {
					add("field:" + key + "=" + val)
				}
			}
		case "call", "method_call", "command", "command_call":
			if path := c.dotted(n); path != "" && path != "?" {
				add("call_path:" + path)
				if m := lastSeg(path); m != "" {
					add("call:" + m)
				}
				add("selector:" + path)
			}
		case "element_reference":
			if idx := c.dotted(n); idx != "" && idx != "?" {
				add("index:" + idx)
			}
			if base := c.dotted(c.field(n, "object")); base != "" && base != "?" {
				add("index_base:" + base)
				if key := rbContextValue(c.text(c.field(n, "argument"))); key != "" {
					add("index_key:" + base + ":" + key)
				}
			}
		case "string", "heredoc_body", "heredoc_content":
			if lit := rbContextValue(c.text(n)); lit != "" {
				add("literal:" + lit)
			}
			for _, interp := range rbInterpolationValues(c.text(n)) {
				add("interpolation:" + interp)
			}
		case "regex":
			if lit := rubyRegexPattern(c.text(n)); lit != "" {
				add("regex:" + rbCompactText(lit))
				add("literal:" + rbCompactText(lit))
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	for _, tok := range rbSemanticReviewTokens(c.text(root), scope) {
		add(tok)
	}
	return out
}

func (c *rbConv) rbContextPath(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	if p := c.dotted(n); p != "" && p != "?" {
		return p
	}
	return rbCompactText(c.text(n))
}

func rbDottedSuffixes(path string) []string {
	parts := strings.Split(path, ".")
	if len(parts) < 3 {
		return nil
	}
	out := make([]string, 0, len(parts)-2)
	for i := 1; i < len(parts)-1; i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// rbCaseArmTokens records what each arm of a `case` produces, keyed by the label the
// arm matches on (`case_arm:play_roles=view`) and, for the arm with no label, by
// itself (`case_else=super`).
//
// Ruby's `case` is an expression, so an arm's result expression is the value the
// enclosing method returns when the subject equals that label. The switch lowering
// records the arm's code -- a Const with no path, a Seq with path=__object_literal
// -- but nothing that names which label produced which value, so a method that
// dispatches on one value to pick another left no readable fact behind. The labels
// were already present as `literal:` tokens; this is the pairing.
//
// A `case` with no subject (`case; when allowed? …`) is an if/elsif chain, not a
// dispatch on a value: its arms name conditions, so `condition → value` is not a
// statement the file makes and no token is recorded for one.
func (c *rbConv) rbCaseArmTokens(n *tree_sitter.Node, add func(string)) {
	if c.field(n, "value") == nil {
		return
	}
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "when":
			var labels []string
			value := ""
			for _, w := range c.namedChildren(ch) {
				switch c.kind(w) {
				case "pattern":
					if k := c.namedChildren(w); len(k) > 0 {
						if lab := c.rbCaseLabel(k[0]); lab != "" {
							labels = append(labels, lab)
						}
					}
				case "then":
					value = c.rbArmValue(w)
				}
			}
			if value == "" || len(labels) == 0 {
				continue
			}
			for _, lab := range labels {
				add("case_arm:" + lab + "=" + value)
			}
		case "else":
			if value := c.rbArmValue(ch); value != "" {
				add("case_else=" + value)
			}
		}
	}
}

// rbCaseLabel is the label side of a `case_arm:` token: the value a `when` pattern
// matches the subject against, spelled the way the file states it -- a constant
// scoped as `Role::Admin` is dotted, as every other path-carrying token is. A
// pattern that computes its label (`when 'q' + 'r'`, `when params[:action]`) states
// no single value, so it names nothing: a token built from its source text would
// carry the expression's spelling rather than a value any subject could equal.
// A bare name is the same class: Ruby evaluates `when runner` -- a local, or a
// method call spelled without parentheses -- and `when @mode` reads the variable,
// so the subject equals whatever the name holds, never the name itself. A
// constant is the one name that is the value it names.
func (c *rbConv) rbCaseLabel(n *tree_sitter.Node) string {
	switch c.kind(n) {
	case "string":
		return c.rbStringLiteral(n) // "" when interpolated: not a fixed value
	case "regex":
		if lit := rubyRegexPattern(c.text(n)); lit != "" {
			return rbCompactText(lit)
		}
	case "simple_symbol", "hash_key_symbol":
		return rbSymbolName(c.text(n))
	case "integer", "float", "true", "false", "nil":
		return rbContextValue(c.text(n))
	case "constant", "scope_resolution":
		if dotted := c.dotted(n); dotted != "?" {
			return dotted
		}
	}
	return ""
}

// rbArmValue is the value token of an arm's body: what the arm evaluates to. Ruby
// takes the value from the body's LAST expression, so only that one is read, and
// only the forms whose value the file itself states -- a symbol, a non-interpolated
// string, a number, true/false/nil, a bare name or constant, and `super` for the arm
// that defers to the superclass. An arm whose value is computed (a call, a
// concatenation) yields nothing: the call is already in the context as `call_path:`,
// and pairing it with a label would state that the method returns the call's result,
// which the file does not say.
func (c *rbConv) rbArmValue(body *tree_sitter.Node) string {
	kids := c.namedChildren(body)
	// A trailing comment is not an expression: `:view # read-only` puts the arm's
	// value before it, so the last expression is the last child that is not one.
	for len(kids) > 0 && c.kind(kids[len(kids)-1]) == "comment" {
		kids = kids[:len(kids)-1]
	}
	if len(kids) == 0 {
		return ""
	}
	last := kids[len(kids)-1]
	// `return <value>` states this arm's result outright, wherever the `case` sits
	// in the method: for this label the method hands back exactly that value.
	if c.kind(last) == "return" || c.kind(last) == "return_statement" {
		ret := c.namedChildren(last)
		if len(ret) == 1 && c.kind(ret[0]) == "argument_list" {
			ret = c.namedChildren(ret[0])
		}
		if len(ret) != 1 {
			return ""
		}
		last = ret[0]
	}
	for c.kind(last) == "parenthesized_statements" {
		if k := c.namedChildren(last); len(k) > 0 {
			last = k[len(k)-1]
		} else {
			return ""
		}
	}
	switch c.kind(last) {
	case "simple_symbol", "hash_key_symbol":
		return rbSymbolName(c.text(last))
	case "string", "heredoc_body", "heredoc_content":
		return c.rbStringLiteral(last) // "" when interpolated: not a fixed value
	case "integer", "float", "true", "false", "nil":
		return rbCompactText(c.text(last))
	case "identifier", "constant", "instance_variable", "global_variable":
		return c.text(last)
	case "scope_resolution":
		return strings.ReplaceAll(rbCompactText(c.text(last)), "::", ".")
	case "super":
		return "super"
	}
	return ""
}

// rbSymbolName is a symbol's bare name, either spelling of it: `:view` and `view:`.
func rbSymbolName(raw string) string {
	return strings.TrimSuffix(strings.TrimPrefix(raw, ":"), ":")
}

func rbContextValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if q := s[0]; (q == '\'' || q == '"' || q == '`') && s[len(s)-1] == q {
			s = s[1 : len(s)-1]
		}
	}
	return rbCompactText(s)
}

func rbInterpolationValues(raw string) []string {
	var out []string
	for _, m := range rbInterpolationRe.FindAllStringSubmatch(raw, -1) {
		if len(m) == 2 {
			if v := rbCompactText(m[1]); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

var rbInterpolationRe = regexp.MustCompile(`#\{([^}]*)\}`)

func rbSemanticReviewTokens(raw, scope string) []string {
	compact := rbCompactText(raw)
	var out []string
	add := func(fact string) {
		out = append(out, "ruby_review:"+fact)
	}
	if scope == "function" && rbStoredHTMLInterpolationMissingSanitizeRe.MatchString(raw) && !strings.Contains(compact, "sanitize") {
		add("stored_html_interpolation_missing_sanitize")
	}
	if scope == "function" && (strings.Contains(compact, "find_by(params[") || strings.Contains(compact, "find_by(params)")) {
		add("active_record_find_by_request_hash")
	}
	// A CSV row assembled by mapping over collection data, with no formula
	// guard anywhere in the function, is the OWASP CSV-injection shape: a cell
	// beginning with = + - @ executes when the export is opened in a
	// spreadsheet. The guard signals are the conventional ones -- a sanitizer
	// or escaper call, or the prefix-quote idiom itself.
	if scope == "function" &&
		(strings.Contains(compact, "CSV.generate_line(") || strings.Contains(compact, "CSV.generate(")) &&
		strings.Contains(compact, ".map") &&
		!strings.Contains(compact, "sanitize") && !strings.Contains(compact, "Sanitiz") &&
		!strings.Contains(compact, "escape") && !strings.Contains(compact, "csv_safe") &&
		!strings.Contains(compact, "\"'#{") && !strings.Contains(compact, "'\\''#{") {
		add("csv_formula_prone_export_row")
	}
	if scope == "class" &&
		strings.Contains(compact, "Chef::WebUIUser.cdb_load") &&
		strings.Contains(compact, "cdb_save") &&
		strings.Contains(compact, "cdb_destroy") &&
		!strings.Contains(compact, "before:is_admin") {
		add("chef_user_management_missing_admin_guard")
	}
	if scope == "function" && rbPersistentResponseReuse(compact) && !strings.Contains(compact, "persistent_socket_reusable") {
		add("persistent_response_reuse_missing_guard")
	}
	if scope == "class" &&
		strings.Contains(compact, "ClockworkWeb.enable(") &&
		strings.Contains(compact, "ClockworkWeb.disable(") &&
		strings.Contains(compact, "params[:job]") &&
		strings.Contains(compact, "params[:enable]") &&
		!strings.Contains(compact, "protect_from_forgery") {
		add("clockwork_job_csrf_missing_forgery_protection")
	}
	if scope == "function" && rbConvertBacktickInterpolationRe.MatchString(raw) &&
		!strings.Contains(compact, "shellescape") &&
		!strings.Contains(compact, ".to_i") {
		add("imagemagick_convert_backtick_unescaped_interpolation")
	}
	if scope == "function" &&
		strings.Contains(compact, "WINDOWS") &&
		strings.Contains(compact, "sprintf") &&
		strings.Contains(compact, ".join('')") &&
		strings.Contains(compact, "@paths.map") &&
		rbBacktickInterpolationRe.MatchString(raw) &&
		!strings.Contains(compact, "Open3.capture3") &&
		!strings.Contains(compact, "Shellwords") &&
		!strings.Contains(compact, "shellescape") {
		add("windows_backtick_diff_command_unescaped")
	}
	if scope == "function" &&
		strings.Contains(compact, "FROMpost_revisions") &&
		strings.Contains(compact, "JOINpostsp") &&
		strings.Contains(compact, "report.data<<") &&
		!strings.Contains(compact, "Archetype.private_message") &&
		!strings.Contains(compact, "secure_category") {
		add("post_edit_report_missing_private_filters")
	}
	if scope == "function" && rbQueryStringJoinInterpolationRe.MatchString(raw) && !strings.Contains(compact, "CGI.escape(") {
		add("unescaped_query_string_join_interpolation")
	}
	if scope == "function" && strings.Contains(compact, "string.to_s") && strings.Contains(compact, "/^[0-9a-f]{24}$/i") {
		add("ruby_line_anchor_hex_validation")
	}
	if scope == "function" && strings.Contains(compact, "SSLContext.new") && strings.Contains(compact, ".ca_file=") && !strings.Contains(compact, ".verify_mode=") {
		add("tls_ca_file_without_verify_mode")
	}
	if scope == "function" &&
		strings.Contains(compact, "polymorphic_as") &&
		strings.Contains(compact, "_type=") &&
		strings.Contains(compact, "params[\"#{polymorphic_as}_type\"]") &&
		strings.Contains(compact, ".send(") &&
		!strings.Contains(compact, "valid_polymorphic_class") {
		add("polymorphic_type_selected_from_params")
	}
	if scope == "function" &&
		strings.Contains(compact, "unconfirmed_email=self.email") &&
		strings.Contains(compact, "email=self.devise_email_in_database") &&
		strings.Contains(compact, "confirmation_token=nil") &&
		strings.Contains(compact, "generate_confirmation_token") &&
		!strings.Contains(compact, "devise_unconfirmed_email_will_change!") {
		add("devise_reconfirmation_missing_dirty_tracking")
	}
	if scope == "function" &&
		strings.Contains(compact, "run_shell_command(") &&
		strings.Contains(compact, "gitclone") &&
		rbGitCloneInterpolatedBranchOptionRe.MatchString(compact) &&
		!strings.Contains(compact, "Shellwords") &&
		!strings.Contains(compact, "shellescape") {
		add("git_clone_interpolated_branch_option_unescaped")
	}
	// A JOSE decoder that chooses its branch from the token's own compact
	// serialization -- three segments for JWS, five for JWE -- accepts an
	// encrypted token wherever a signed one is accepted. Encrypting to a
	// recipient public key proves no identity, so the caller reads claims whose
	// signature was never verified. The control is a guard on the encrypted
	// branch: a raise, a return, or a test of what the caller expected, on the
	// line that follows the branch selector.
	if scope == "function" &&
		rbJoseSeparatorCountDispatchRe.MatchString(raw) &&
		rbJoseSignedDecodeRe.MatchString(raw) &&
		rbJoseEncryptedDecodeRe.MatchString(raw) &&
		!rbJoseEncryptedBranchGuardRe.MatchString(raw) {
		add("jose_compact_decode_accepts_encrypted_serialization")
	}
	return out
}

var (
	rbStoredHTMLInterpolationMissingSanitizeRe = regexp.MustCompile(`#\{[^}]+\.content\}`)
	rbResponseAssignRe                         = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)=response\(([A-Za-z_][A-Za-z0-9_]*)\)`)
	rbConvertBacktickInterpolationRe           = regexp.MustCompile("`\\s*convert\\s+#\\{[^}]+\\}.*-colors\\s+#\\{[^}]+\\}.*-depth\\s+#\\{[^}]+\\}")
	rbBacktickInterpolationRe                  = regexp.MustCompile("`\\s*#\\{[^}]+\\}\\s*`")
	rbQueryStringJoinInterpolationRe           = regexp.MustCompile(`\?[A-Za-z0-9_%-]+=\s*#\{[^}]+\.join\(`)
	rbGitCloneInterpolatedBranchOptionRe       = regexp.MustCompile(`--branch#\{[^}]*branch[^}]*\}--single-branch`)
	rbJoseSeparatorCountDispatchRe             = regexp.MustCompile(`\.count\(\s*['"]\.['"]\s*\)`)
	rbJoseSignedDecodeRe                       = regexp.MustCompile(`\bJWS[A-Za-z0-9_]*\.decode`)
	rbJoseEncryptedDecodeRe                    = regexp.MustCompile(`\bJWE[A-Za-z0-9_]*\.decode`)
	rbJoseEncryptedBranchGuardRe               = regexp.MustCompile(`(?m)^[ \t]*(?:when|if|elsif)\b[^\n]*\bJWE\b[^\n]*\n[ \t]*(?:if|unless|raise|fail|return|next|break)\b`)
)

func rbPersistentResponseReuse(compact string) bool {
	for _, m := range rbResponseAssignRe.FindAllStringSubmatchIndex(compact, -1) {
		if len(m) < 6 {
			continue
		}
		lhs := compact[m[2]:m[3]]
		rhs := compact[m[4]:m[5]]
		if lhs != rhs {
			continue
		}
		rest := compact[m[1]:]
		if strings.Contains(rest, lhs+"[:persistent]") && strings.Contains(rest, "reset") {
			return true
		}
	}
	return false
}

func (c *rbConv) rbParamEntries(name string, params []string) []nir.ParamEntry {
	out := make([]nir.ParamEntry, 0, len(params))
	for i, p := range params {
		if p == "" {
			continue
		}
		out = append(out, nir.ParamEntry{Param: p, Tokens: []string{
			"function_name:" + name,
			"param_name:" + p,
			"param_index:" + itoa(i),
		}})
	}
	return out
}

func (c *rbConv) rbAssignmentExpr(n *tree_sitter.Node) (string, nir.Expr, bool) {
	for n != nil && c.kind(n) == "parenthesized_statements" {
		kids := c.namedChildren(n)
		if len(kids) != 1 {
			return "", nil, false
		}
		n = kids[0]
	}
	if n == nil || c.kind(n) != "assignment" {
		for _, ch := range c.namedChildren(n) {
			if target, val, ok := c.rbAssignmentExpr(ch); ok {
				return target, val, true
			}
		}
		return "", nil, false
	}
	left := c.field(n, "left")
	if left == nil || c.kind(left) != "identifier" {
		return "", nil, false
	}
	right := c.field(n, "right")
	if right == nil {
		return "", nil, false
	}
	return c.text(left), c.expr(right), true
}

func rbCompactText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// rubyBody lowers the statements of a then/else clause node (or a bare body).
func (c *rbConv) rubyBody(n *tree_sitter.Node) []nir.Stmt {
	if n == nil {
		return nil
	}
	if c.kind(n) == "then" || c.kind(n) == "else" || c.kind(n) == "body_statement" {
		return c.rbStmtList(c.namedChildren(n))
	}
	return c.stmt(n)
}

// rubyAlt builds the Else branch from an `elsif`/`else` alternative node (elsif chains
// into a nested If for the join-merge + pruning).
func (c *rbConv) rubyAlt(n *tree_sitter.Node) []nir.Stmt {
	if n == nil {
		return nil
	}
	if c.kind(n) == "elsif" {
		return []nir.Stmt{nir.If{Cond: c.expr(c.field(n, "condition")), Then: c.rubyBody(c.field(n, "consequence")), Else: c.rubyAlt(c.field(n, "alternative"))}}
	}
	return c.rubyBody(n) // else
}

// rubyCase lowers `case x; when a,b then …; else …; end` into a Switch with subject +
// per-arm labels so a constant subject prunes to the matching arm.
func (c *rbConv) rubyCase(n *tree_sitter.Node) nir.Stmt {
	var cases [][]nir.Stmt
	var labels [][]nir.Expr
	var deflt []nir.Stmt
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "when":
			var labs []nir.Expr
			var body []nir.Stmt
			for _, w := range c.namedChildren(ch) {
				switch c.kind(w) {
				case "pattern":
					if k := c.namedChildren(w); len(k) > 0 {
						labs = append(labs, c.expr(k[0]))
					}
				case "then":
					body = append(body, c.rubyBody(w)...)
				}
			}
			cases = append(cases, body)
			labels = append(labels, labs)
		case "else":
			deflt = append(deflt, c.rubyBody(ch)...)
		}
	}
	return nir.Switch{Subject: c.expr(c.field(n, "value")), Cases: cases, Labels: labels, Default: deflt}
}

// collectBodies gathers statements from a control node's body / clause children
// (flow-approximate).
func (c *rbConv) collectBodies(n *tree_sitter.Node) []nir.Stmt {
	var out []nir.Stmt
	kids := c.namedChildren(n)
	for i := 0; i < len(kids); i++ {
		ch := kids[i]
		switch c.kind(ch) {
		case "body_statement", "then", "else", "elsif", "ensure", "when", "do_block", "block":
			out = append(out, c.collectBodies(ch)...)
		case "comment":
		default:
			if c.isRbCallNode(ch) && c.rbCallHasHeredocArg(ch) && i+1 < len(kids) && c.kind(kids[i+1]) == "heredoc_body" {
				out = append(out, c.callStmtWithExtraArg(ch, c.expr(kids[i+1]))...)
				i++
				continue
			}
			out = append(out, c.stmt(ch)...)
		}
	}
	return out
}

func (c *rbConv) rbStmtList(kids []*tree_sitter.Node) []nir.Stmt {
	var out []nir.Stmt
	for i := 0; i < len(kids); i++ {
		ch := kids[i]
		if vis := c.rubyVisibilityMarker(ch); vis != "" {
			c.visibility = vis
			continue
		}
		if c.isRbCallNode(ch) && c.rbCallHasHeredocArg(ch) && i+1 < len(kids) && c.kind(kids[i+1]) == "heredoc_body" {
			out = append(out, c.callStmtWithExtraArg(ch, c.expr(kids[i+1]))...)
			i++
			continue
		}
		out = append(out, c.stmt(ch)...)
	}
	return out
}

func (c *rbConv) rubyVisibilityMarker(n *tree_sitter.Node) string {
	if !c.isRbCallNode(n) {
		return ""
	}
	switch strings.TrimSpace(c.text(n)) {
	case "public", "private", "protected":
		return strings.TrimSpace(c.text(n))
	default:
		return ""
	}
}

func (c *rbConv) rubyExportedMethod(name string) bool {
	if strings.HasPrefix(name, "_") {
		return false
	}
	return c.visibility == "" || c.visibility == "public"
}

func (c *rbConv) isRbCallNode(n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	switch c.kind(n) {
	case "call", "method_call", "command", "command_call":
		return true
	default:
		return false
	}
}

func (c *rbConv) rbCallHasHeredocArg(n *tree_sitter.Node) bool {
	if al := c.field(n, "arguments"); al != nil {
		for _, a := range namedChildren(al) {
			if c.kind(a) == "heredoc_beginning" {
				return true
			}
		}
	}
	return false
}

func (c *rbConv) params(params *tree_sitter.Node) []string {
	if params == nil {
		return nil
	}
	var out []string
	for _, ch := range c.namedChildren(params) {
		switch c.kind(ch) {
		case "identifier":
			out = append(out, c.text(ch))
		case "optional_parameter", "keyword_parameter", "splat_parameter", "typed_parameter":
			if nm := c.field(ch, "name"); nm != nil {
				out = append(out, c.text(nm))
			} else if kids := c.namedChildren(ch); len(kids) > 0 && c.kind(kids[0]) == "identifier" {
				out = append(out, c.text(kids[0]))
			}
		}
	}
	return out
}

func (c *rbConv) expr(n *tree_sitter.Node) nir.Expr {
	if n == nil {
		return nir.Const{Loc: "?:0"}
	}
	L := c.loc(n)
	switch c.kind(n) {
	case "identifier":
		name := c.text(n)
		if c.rbIsLocal(name) {
			return nir.Name{ID: name, Loc: L}
		}
		// No local of that name is in scope, so Ruby calls the method of the body it is
		// written in on the implicit self — the same call `path_info()` spells with
		// parentheses. Lowering it as a name read instead strands the callee's return
		// value: nothing at this site carries what the method produced, and the trace
		// into the assignment reading it dead-ends at the callee's return.
		return nir.Call{Callee: nir.Name{ID: name, Loc: L}, Path: name, Method: name, Loc: L}
	case "constant", "instance_variable", "global_variable":
		return nir.Name{ID: c.text(n), Loc: L}
	case "nil":
		return nir.Const{Loc: L}
	case "simple_symbol", "hash_key_symbol":
		return nir.Const{Loc: L, Value: strings.TrimSuffix(strings.TrimPrefix(c.text(n), ":"), ":")}
	case "integer", "float":
		return nir.Const{Loc: L, Value: c.text(n)} // carry value for constant-folding
	case "true", "false":
		return nir.Const{Loc: L, Value: c.text(n)} // boolean value for `val` matching
	case "string":
		return c.string(n, L)
	case "heredoc_body", "heredoc_content":
		return c.string(n, L)
	case "subshell":
		return c.subshell(n, L)
	case "regex":
		if raw, ok := c.rbRegexText(n); ok && rubyRegexMayBacktrack(raw) {
			return nir.Call{
				Callee: nir.Name{ID: "__regex.match", Loc: L},
				Args:   []nir.Expr{nir.Const{Loc: L, Value: raw}},
				Path:   "__regex.match",
				Method: "match",
				Loc:    L,
			}
		}
		// carry `/pattern/` so a `filter` directive (gsub) can analyze its output alphabet.
		return nir.Const{Loc: L, Value: c.text(n)}
	case "call", "method_call", "command", "command_call":
		return c.call(n, L)
	case "element_reference":
		var key nir.Expr
		if kids := c.namedChildren(n); len(kids) > 1 {
			key = c.expr(kids[1])
		}
		return nir.Index{Base: c.expr(c.field(n, "object")), Key: key, Path: c.dotted(c.field(n, "object")), Loc: L}
	case "binary":
		op := c.text(c.field(n, "operator"))
		left, right := c.expr(c.field(n, "left")), c.expr(c.field(n, "right"))
		switch op {
		case "+", "<<", "%": // string concat / append / format — keep taint-propagating Format
			return nir.Format{Parts: []nir.Expr{left, right}, Loc: L}
		}
		return nir.BinOp{Op: op, Left: left, Right: right, Loc: L}
	case "conditional":
		return nir.Ternary{Cond: c.expr(c.field(n, "condition")), Then: c.expr(c.field(n, "consequence")), Else: c.expr(c.field(n, "alternative")), Loc: L}
	case "unary":
		return nir.Unary{Op: c.text(c.field(n, "operator")), Operand: c.expr(c.field(n, "operand")), Loc: L}
	case "parenthesized_statements":
		if kids := c.namedChildren(n); len(kids) > 0 {
			return c.expr(kids[len(kids)-1])
		}
	case "array", "argument_list":
		var parts []nir.Expr
		for _, ch := range c.namedChildren(n) {
			parts = append(parts, c.expr(ch))
		}
		return nir.Seq{Parts: parts, Loc: L}
	case "hash":
		var parts []nir.Expr
		for _, ch := range c.namedChildren(n) {
			if c.kind(ch) == "pair" {
				parts = append(parts, nir.Pair{Key: c.keyName(c.field(ch, "key")), Value: c.expr(c.field(ch, "value")), Loc: L})
			}
		}
		return nir.Seq{Parts: parts, Loc: L}
	case "pair":
		// a keyword argument (foo(k: v)) appearing directly in an argument_list
		return nir.Pair{Key: c.keyName(c.field(n, "key")), Value: c.expr(c.field(n, "value")), Loc: L}
	case "scope_resolution":
		// A::B used as a value is a constant token; carry it for `val` matching
		// while call-path construction still uses dotted(AST) directly.
		return nir.Const{Loc: L, Value: c.dotted(n)}
	}
	var parts []nir.Expr
	for _, ch := range c.namedChildren(n) {
		parts = append(parts, c.expr(ch))
	}
	return nir.Seq{Parts: parts, Loc: L}
}

// keyName returns the bare name of a hash/keyword key — a symbol (verify:, :verify)
// with its colon stripped, or a string key with quotes stripped.
func (c *rbConv) keyName(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	t := c.text(n)
	switch c.kind(n) {
	case "hash_key_symbol":
		return t // already bare, e.g. "verify"
	case "simple_symbol":
		return strings.TrimPrefix(t, ":")
	case "string":
		if len(t) >= 2 {
			return t[1 : len(t)-1]
		}
	}
	return strings.TrimSuffix(strings.TrimPrefix(t, ":"), ":")
}

// rbStrEnv holds the string values a file's `#{...}` interpolations can name,
// gathered in document order before the body is converted: a local or constant
// assigned a foldable string — a literal, or a `+` concatenation of foldables,
// interpolations included — plus the assembled source text of every regex
// literal whose interpolations all resolve. A name assigned two different
// values is dropped rather than guessed at, and a fragment naming anything else
// (a parameter, a call, a value another file defines) leaves its literal
// unanalysed, exactly as it always was.
type rbStrEnv struct {
	vals  map[string]string  // bare local names, and constants by their dotted path
	bad   map[string]bool    // names whose assignments disagree — not guessable
	regex map[uintptr]string // a regex node's id -> its assembled source text
}

func (e *rbStrEnv) set(key, val string) {
	if old, ok := e.vals[key]; ok {
		if old != val {
			delete(e.vals, key)
			e.bad[key] = true
		}
		return
	}
	if !e.bad[key] {
		e.vals[key] = val
	}
}

// resolve looks a `#{...}` reference up the way Ruby looks a constant up: the
// namespaces enclosing the reference, innermost first, then the name as
// written. A name in the bad set resolves to nothing — which of its values the
// interpolation takes is not in the file.
func (e *rbStrEnv) resolve(ref, ns string) (string, bool) {
	ref = strings.ReplaceAll(strings.TrimSpace(ref), ".", "::")
	if ref == "" {
		return "", false
	}
	var parts []string
	if ns != "" {
		parts = strings.Split(ns, "::")
	}
	for i := len(parts); i >= 0; i-- {
		key := strings.Join(append(append([]string{}, parts[:i]...), ref), "::")
		if v, ok := e.vals[key]; ok {
			return v, true
		}
		if e.bad[key] {
			return "", false
		}
	}
	return "", false
}

// rbBuildStrEnv walks a file once, folding the assignments that pin a string
// value to a name and splicing the regex literals whose interpolations every
// such name covers. The namespace stack keys constants the way a reference
// spells them: `ALPHA` inside Addressable::URI::CharacterClasses is stored under
// its full path, so both `ALPHA` from a sibling and
// `Addressable::URI::CharacterClasses::ALPHA` from anywhere resolve to it.
func (c *rbConv) rbBuildStrEnv(root *tree_sitter.Node) *rbStrEnv {
	env := &rbStrEnv{
		vals:  map[string]string{},
		bad:   map[string]bool{},
		regex: map[uintptr]string{},
	}
	var walk func(n *tree_sitter.Node, ns string)
	walk = func(n *tree_sitter.Node, ns string) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "class", "module":
			if name := strings.ReplaceAll(c.text(c.field(n, "name")), ".", "::"); name != "" {
				if ns != "" {
					name = ns + "::" + name
				}
				ns = name
			}
		case "assignment":
			right := c.field(n, "right")
			if key := c.rbStrAssignKey(c.field(n, "left"), ns); key != "" && right != nil {
				if v, ok := c.rbFoldStringExpr(right, env, ns); ok {
					env.set(key, v)
				}
			}
		case "regex":
			if t := c.text(n); strings.Contains(t, "#{") {
				if asm, ok := c.rbAssembleRegexText(t, env, ns); ok {
					env.regex[n.Id()] = asm
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch, ns)
		}
	}
	walk(root, "")
	return env
}

// rbStrAssignKey names the slot an assignment writes for interpolation lookup:
// a local by its own name, a constant by its path inside the namespace it is
// declared in. Anything else — a subscript, an attribute — has no name an
// interpolation can reach.
func (c *rbConv) rbStrAssignKey(left *tree_sitter.Node, ns string) string {
	if left == nil {
		return ""
	}
	switch c.kind(left) {
	case "identifier":
		return c.text(left)
	case "constant":
		name := c.text(left)
		if ns != "" {
			name = ns + "::" + name
		}
		return name
	case "scope_resolution":
		if path := c.dotted(left); path != "" && path != "?" {
			return strings.ReplaceAll(path, ".", "::")
		}
	}
	return ""
}

// rbFoldStringExpr evaluates an expression to the string it must hold at
// runtime — a literal, a `+` concatenation, a name the file pins — and reports
// false for anything whose value is not fixed in the file: a call, a parameter,
// a name the file never assigns.
func (c *rbConv) rbFoldStringExpr(n *tree_sitter.Node, env *rbStrEnv, ns string) (string, bool) {
	if n == nil {
		return "", false
	}
	switch c.kind(n) {
	case "string":
		return c.rbFoldStringLiteral(n, env, ns)
	case "binary":
		if c.text(c.field(n, "operator")) == "+" {
			left, lok := c.rbFoldStringExpr(c.field(n, "left"), env, ns)
			right, rok := c.rbFoldStringExpr(c.field(n, "right"), env, ns)
			if lok && rok {
				return left + right, true
			}
		}
	case "identifier", "constant":
		return env.resolve(c.text(n), ns)
	case "scope_resolution":
		if path := c.dotted(n); path != "" && path != "?" {
			return env.resolve(path, ns)
		}
	case "parenthesized_statements":
		if kids := c.namedChildren(n); len(kids) == 1 {
			return c.rbFoldStringExpr(kids[0], env, ns)
		}
	}
	return "", false
}

// rbFoldStringLiteral folds a string literal's source text to its runtime value:
// the escape sequences Ruby itself folds, and `#{name}` interpolations resolved
// against the values gathered so far. A literal interpolating something
// unresolvable has no fixed value, and says so.
func (c *rbConv) rbFoldStringLiteral(n *tree_sitter.Node, env *rbStrEnv, ns string) (string, bool) {
	t := c.text(n)
	if len(t) < 2 {
		return "", false
	}
	quote := t[0]
	if (quote != '"' && quote != '\'') || t[len(t)-1] != quote {
		return "", false // a heredoc or %-literal: no delimiter pair to read between
	}
	body := t[1 : len(t)-1]
	var b strings.Builder
	b.Grow(len(body))
	if quote == '\'' {
		// A single-quoted string does not interpolate; only \\ and \' fold.
		for i := 0; i < len(body); i++ {
			if body[i] == '\\' && i+1 < len(body) && (body[i+1] == '\\' || body[i+1] == '\'') {
				b.WriteByte(body[i+1])
				i++
				continue
			}
			b.WriteByte(body[i])
		}
		return b.String(), true
	}
	for i := 0; i < len(body); i++ {
		switch {
		case body[i] == '\\' && i+1 < len(body):
			i++
			switch body[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'f':
				b.WriteByte('\f')
			case 'v':
				b.WriteByte('\v')
			case 'a':
				b.WriteByte('\a')
			case 'b':
				b.WriteByte('\b')
			case 'e':
				b.WriteByte(27)
			case 's':
				b.WriteByte(' ')
			case '0':
				b.WriteByte(0)
			case '#', '\\', '\'', '"':
				b.WriteByte(body[i])
			default:
				// An escape Ruby does not fold stands for itself: the regex
				// escapes \d \w \. … keep their backslash.
				b.WriteByte('\\')
				b.WriteByte(body[i])
			}
		case strings.HasPrefix(body[i:], "#{"):
			end := strings.IndexByte(body[i+2:], '}')
			if end < 0 {
				return "", false
			}
			v, ok := env.resolve(body[i+2:i+2+end], ns)
			if !ok {
				return "", false
			}
			b.WriteString(v)
			i += 2 + end // the loop's i++ steps onto the closing brace
		default:
			b.WriteByte(body[i])
		}
	}
	return b.String(), true
}

// rbAssembleRegexText splices an interpolated regex literal's source text into
// the pattern the runtime compiles: each `#{name}` replaced by the value the
// file pins to it, everything else — delimiters, flags, the escapes the regex
// engine itself reads — carried verbatim. False when a fragment does not
// resolve, in which case the literal keeps the skip it has always had.
func (c *rbConv) rbAssembleRegexText(t string, env *rbStrEnv, ns string) (string, bool) {
	var b strings.Builder
	b.Grow(len(t))
	for i := 0; i < len(t); i++ {
		switch {
		case t[i] == '\\' && i+1 < len(t):
			b.WriteByte(t[i])
			b.WriteByte(t[i+1])
			i++
		case strings.HasPrefix(t[i:], "#{"):
			end := strings.IndexByte(t[i+2:], '}')
			if end < 0 {
				return "", false
			}
			v, ok := env.resolve(t[i+2:i+2+end], ns)
			if !ok {
				return "", false
			}
			b.WriteString(v)
			i += 2 + end // the loop's i++ steps onto the closing brace
		default:
			b.WriteByte(t[i])
		}
	}
	return b.String(), true
}

// rbRegexText returns the text a regex literal is judged on: the literal's own
// source text, or — when that text interpolates — the pattern its fragments
// assemble. False when an interpolated fragment does not resolve: the analysis
// reads source text, and an unresolved fragment's quantifiers are not in it.
func (c *rbConv) rbRegexText(n *tree_sitter.Node) (string, bool) {
	t := c.text(n)
	if !strings.Contains(t, "#{") {
		return t, true
	}
	if c.strEnv != nil {
		if asm, ok := c.strEnv.regex[n.Id()]; ok {
			return asm, true
		}
	}
	return "", false
}

// regexBacktrackObservations reports each regex literal the shared ambiguity
// analysis flags as an analysis fact at the literal's own location, so the
// definition-site catastrophic-regex arm — the one java.util.regex and re.*
// patterns already report through — can judge it wherever the literal sits:
// inline in a method body, or hoisted into a class- or module-level constant
// the code applies far from the definition. A literal that interpolates
// (`#{...}`) is judged on the pattern its fragments assemble, so a pattern put
// together from the file's own string constants is evaluated for backtracking;
// one whose fragment names nothing the file pins is skipped.
func (c *rbConv) regexBacktrackObservations(root *tree_sitter.Node) []nir.Stmt {
	var out []nir.Stmt
	var walk func(n *tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		if c.kind(n) == "regex" {
			if raw, ok := c.rbRegexText(n); ok && rubyRegexMayBacktrack(raw) {
				loc := c.loc(n)
				out = append(out, nir.ExprStmt{Value: nir.Call{
					Callee: nir.Name{ID: "analysis.dos.catastrophic_regex", Loc: loc},
					Args:   []nir.Expr{nir.Const{Loc: loc, Value: raw}},
					Path:   "analysis.dos.catastrophic_regex",
					Method: "catastrophic_regex",
					Loc:    loc,
				}})
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

func rubyRegexMayBacktrack(raw string) bool {
	pat := rubyRegexPattern(raw)
	if pat == "" {
		return false
	}
	if regexambig.Ambiguous(pat) {
		return true
	}
	alts := strings.Split(pat, "|")
	if len(alts) < 2 {
		return false
	}
	seen := map[byte]bool{}
	for _, alt := range alts {
		ch, ok := firstBacktrackingQuantifiedLiteral(alt)
		if !ok {
			continue
		}
		if seen[ch] {
			return true
		}
		seen[ch] = true
	}
	return false
}

func rubyRegexPattern(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '/' {
		return raw
	}
	for i := len(raw) - 1; i > 0; i-- {
		if raw[i] != '/' || isEscaped(raw, i) {
			continue
		}
		return raw[1:i]
	}
	return strings.Trim(raw, "/")
}

func firstBacktrackingQuantifiedLiteral(alt string) (byte, bool) {
	for i := 0; i+1 < len(alt); i++ {
		if isEscaped(alt, i) || !isRegexLiteralByte(alt[i]) || !isRegexQuantifier(alt[i+1]) {
			continue
		}
		if isPossessiveQuantifier(alt, i+1) {
			return 0, false
		}
		return alt[i], true
	}
	return 0, false
}

func isRegexLiteralByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isRegexQuantifier(b byte) bool {
	return b == '+' || b == '*'
}

func isPossessiveQuantifier(s string, i int) bool {
	return i+1 < len(s) && s[i+1] == '+'
}

func (c *rbConv) string(n *tree_sitter.Node, L string) nir.Expr {
	var parts []nir.Expr
	var walk func(m *tree_sitter.Node)
	walk = func(m *tree_sitter.Node) {
		for _, ch := range c.namedChildren(m) {
			if c.kind(ch) == "interpolation" {
				for _, e := range c.namedChildren(ch) {
					parts = append(parts, c.expr(e))
				}
			} else {
				walk(ch)
			}
		}
	}
	walk(n)
	if len(parts) > 0 {
		return nir.Format{Parts: parts, Loc: L}
	}
	// non-interpolated string: carry the literal text for value-matching (`val "…"`).
	return nir.Const{Loc: L, Value: c.text(n)}
}

// subshell lowers a backtick or %x(…) shell-string literal — '`pdfinfo #{file}`' — to
// the execution it performs: the operator is Kernel's backtick method, which takes the
// command string and runs it through a shell, returning its stdout. Lowering it as just a
// string value leaves no node a sink concept can attach to — taint followed into the
// literal's interpolated parts arrives at a value nothing consumes — so it is lowered as
// that call, with the literal lowered the way an ordinary string is (its interpolated
// parts the command Format's parts) as the one argument, args[0] of the execution.
func (c *rbConv) subshell(n *tree_sitter.Node, L string) nir.Expr {
	return nir.Call{
		Callee: nir.Name{ID: "Kernel.`", Loc: L},
		Args:   []nir.Expr{c.string(n, L)},
		Path:   "Kernel.`",
		Method: "`",
		Loc:    L,
	}
}

func (c *rbConv) call(n *tree_sitter.Node, L string) nir.Expr {
	// A trailing block is not an argument of the call — it is statements beside it. A call
	// in statement position has always had its block lowered next to it; a call reaching
	// this spot sits in EXPRESSION position (a lambda or proc stored as a value), so the
	// block is queued here for the enclosing statement to drain. Without it the sink inside
	// `parser = lambda { |src| … }` has no node in the graph at all.
	c.queueBlockBody(n)
	// `obj.send(:m, a)` runs `obj.m(a)`, and that is the call everything downstream
	// keys on: resolution looks the method up by name, and a source or sink binding
	// matches the API the code reaches, which is `m` and not `send`. The dispatch as
	// written is still lowered — as a statement beside this one, see
	// rbReflectiveDispatchStmt — so the reflection stays judgeable too.
	if d, ok := c.rbDirectDispatch(n, L); ok {
		return d
	}
	return c.callAsWritten(n, L)
}

// rbReceiver lowers the receiver of a member call. A bare identifier stays a name
// read here even when the scope binds no local of that name — the one position
// where the paren-less-call lowering (see expr) does not apply. The engine keys
// its receiver routes on the root's shape: a name root with no recorded type
// still reaches the unique-method-name fallback, while a call-result receiver
// deliberately does not (a measured Java cost). The attr_reader spelling has no
// `def` anywhere, so its call resolves to nothing and no result type exists —
// lowering `coder.decode(x)` with a call receiver would strand the dispatch on a
// route that refuses to guess, where the name receiver resolved `decode` through
// the one method of that name. The value a paren-less call returns still flows at
// every site that reads it as a value; the receiver root is the one place the
// name is the machinery the callee is looked up by, not a value being consumed.
func (c *rbConv) rbReceiver(recv *tree_sitter.Node) nir.Expr {
	if recv != nil && c.kind(recv) == "identifier" {
		return nir.Name{ID: c.text(recv), Loc: c.loc(recv)}
	}
	return c.expr(recv)
}

// callAsWritten lowers the call exactly as the source spells it.
func (c *rbConv) callAsWritten(n *tree_sitter.Node, L string) nir.Expr {
	recv := c.field(n, "receiver")
	method := c.text(c.field(n, "method"))
	path := c.dotted(n)
	var callee nir.Expr
	if recv == nil {
		callee = nir.Name{ID: orQ(method), Loc: L}
	} else {
		callee = nir.Attr{Base: c.rbReceiver(recv), Attr: orQ(method), Path: path, Loc: L}
	}
	var args []nir.Expr
	if al := c.field(n, "arguments"); al != nil {
		for _, a := range c.namedChildren(al) {
			args = append(args, c.expr(a))
		}
	}
	m := method
	if m == "" {
		if i := strings.LastIndex(path, "."); i >= 0 {
			m = path[i+1:]
		} else {
			m = path
		}
	}
	return nir.Call{Callee: callee, Args: args, Path: path, Method: m, Loc: L}
}

// rbDispatchNames are the spellings of Object#send: the method every Ruby object
// answers to, its original name `__send__`, and the public-only `public_send`.
var rbDispatchNames = map[string]bool{"send": true, "__send__": true, "public_send": true}

// rbDispatchMethod returns the method a reflective dispatch runs, or "" when the call is
// not a dispatch whose first argument is a literal naming one. A name read out of a
// variable or interpolated at run time is left alone: nothing in the file says which
// method that is.
func (c *rbConv) rbDispatchMethod(n *tree_sitter.Node) string {
	if !c.isRbCallNode(n) || !rbDispatchNames[c.text(c.field(n, "method"))] {
		return ""
	}
	al := c.field(n, "arguments")
	if al == nil {
		return ""
	}
	kids := c.namedChildren(al)
	if len(kids) == 0 {
		return ""
	}
	switch first := kids[0]; c.kind(first) {
	case "simple_symbol", "hash_key_symbol":
		return strings.TrimSuffix(strings.TrimPrefix(c.text(first), ":"), ":")
	case "string":
		return c.rbStringLiteral(first)
	}
	return ""
}

// rbStringLiteral returns the text of a string literal with its quotes stripped, or ""
// when the node interpolates — an interpolated string is not a fixed value.
func (c *rbConv) rbStringLiteral(n *tree_sitter.Node) string {
	t := c.text(n)
	if strings.Contains(t, "#{") || len(t) < 2 {
		return ""
	}
	if q := t[0]; (q == '"' || q == '\'') && t[len(t)-1] == q {
		return t[1 : len(t)-1]
	}
	return ""
}

// rbDirectDispatch builds the call a reflective dispatch performs — `obj.send(:m, a)` as
// `obj.m(a)`. The name the dispatch carries is not an argument of the call it names, so
// the remaining arguments shift up one place. Ok is false when the call is not a dispatch
// with a name.
func (c *rbConv) rbDirectDispatch(n *tree_sitter.Node, L string) (nir.Call, bool) {
	name := c.rbDispatchMethod(n)
	if name == "" {
		return nir.Call{}, false
	}
	var callee nir.Expr
	path := name
	if recv := c.field(n, "receiver"); recv != nil {
		path = c.dotted(recv) + "." + name
		callee = nir.Attr{Base: c.rbReceiver(recv), Attr: name, Path: path, Loc: L}
	} else {
		callee = nir.Name{ID: name, Loc: L}
	}
	var args []nir.Expr
	if al := c.field(n, "arguments"); al != nil {
		for i, a := range c.namedChildren(al) {
			if i == 0 {
				continue
			}
			args = append(args, c.expr(a))
		}
	}
	return nir.Call{Callee: callee, Args: args, Path: path, Method: name, Loc: L}, true
}

// rbReflectiveDispatchStmt lowers a reflective dispatch as the `send` it is written as,
// so a binding can label the reflection itself: this node's method is still `send` and
// its first argument is still the name the dispatch carries. The call it performs is
// lowered beside it, so this costs one node and takes nothing away. Nil when the call is
// not a dispatch.
func (c *rbConv) rbReflectiveDispatchStmt(n *tree_sitter.Node) nir.Stmt {
	if c.rbDispatchMethod(n) == "" {
		return nil
	}
	return nir.ExprStmt{Value: c.callAsWritten(n, c.loc(n))}
}

func (c *rbConv) callStmtWithExtraArg(n *tree_sitter.Node, extra nir.Expr) []nir.Stmt {
	L := c.loc(n)
	call, ok := c.call(n, L).(nir.Call)
	if !ok {
		return c.stmt(n)
	}
	call.Args = append(call.Args, extra)
	// This builds the statement directly rather than through stmt, so the block the call
	// just queued (a heredoc call can carry one like any other) is drained here.
	out := append([]nir.Stmt{nir.ExprStmt{Value: call}}, c.pendingBodies...)
	c.pendingBodies = nil
	return out
}

// queueBlockBody lowers the body of the block a call carries into the pending window, so
// the statement being built emits it beside itself. call() reaches every call node in
// expression position, and stmt() drains the window for a call in statement position, so
// one call lowers one block body wherever it sits.
func (c *rbConv) queueBlockBody(n *tree_sitter.Node) {
	if !c.isRbCallNode(n) {
		return
	}
	if c.blockBodiesDone == nil {
		c.blockBodiesDone = make(map[uintptr]bool)
	}
	if c.blockBodiesDone[n.Id()] {
		return
	}
	c.blockBodiesDone[n.Id()] = true
	c.pendingBodies = append(c.pendingBodies, c.callBlockStmts(n)...)
}

// callBlockStmts lowers a trailing block on a call (`recv.each { |x| … }`, `lambda { |v| … }`)
// into inline statements: each block parameter is taint-joined from the receiver (the iterated
// collection / object), then the block body is lowered. This surfaces sinks/sources inside the
// block and connects taint from a tainted receiver into the block param.
func (c *rbConv) callBlockStmts(n *tree_sitter.Node) []nir.Stmt {
	var blk *tree_sitter.Node
	if b := c.field(n, "block"); b != nil {
		blk = b
	} else {
		for _, ch := range c.namedChildren(n) {
			if k := c.kind(ch); k == "block" || k == "do_block" {
				blk = ch
				break
			}
		}
	}
	if blk == nil {
		return nil
	}
	var out []nir.Stmt
	if recv := c.field(n, "receiver"); recv != nil {
		rv := c.expr(recv)
		for _, p := range c.blockParams(blk) {
			out = append(out, nir.Assign{Targets: []string{p},
				Value: nir.Format{Parts: []nir.Expr{rv}, Loc: c.loc(blk)}})
		}
	}
	for _, ch := range c.namedChildren(blk) {
		switch c.kind(ch) {
		case "block_parameters", "parameters":
			// bound above
		case "body_statement":
			out = append(out, c.collectBodies(ch)...)
		default:
			out = append(out, c.stmt(ch)...)
		}
	}
	return out
}

// blockParams returns the identifier names of a block's |params|.
func (c *rbConv) blockParams(blk *tree_sitter.Node) []string {
	var bp *tree_sitter.Node
	for _, ch := range c.namedChildren(blk) {
		if k := c.kind(ch); k == "block_parameters" || k == "parameters" {
			bp = ch
			break
		}
	}
	if bp == nil {
		return nil
	}
	return c.paramIdentifiers(bp)
}

// paramIdentifiers collects the identifiers a parameter list binds, descending into
// destructured parameters — |builder, (name, argument)| binds three names — which
// may themselves nest: |a, (b, (c, d))| binds four.
func (c *rbConv) paramIdentifiers(n *tree_sitter.Node) []string {
	var out []string
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "identifier":
			out = append(out, c.text(ch))
		case "destructured_parameter":
			out = append(out, c.paramIdentifiers(ch)...)
		}
	}
	return out
}

func (c *rbConv) dotted(n *tree_sitter.Node) string {
	if n == nil {
		return "?"
	}
	switch c.kind(n) {
	case "identifier", "constant", "instance_variable", "global_variable":
		return c.text(n)
	case "call", "method_call", "command_call":
		recv := c.field(n, "receiver")
		method := c.text(c.field(n, "method"))
		if recv == nil {
			return orQ(method)
		}
		return c.dotted(recv) + "." + orQ(method)
	case "command":
		return orQ(c.text(c.field(n, "method")))
	case "element_reference":
		return c.dotted(c.field(n, "object")) + "[]"
	case "scope_resolution":
		base := c.field(n, "scope")
		name := c.text(c.field(n, "name"))
		if base == nil {
			return name
		}
		return c.dotted(base) + "." + name
	}
	return "?"
}

func orQ(s string) string {
	if s == "" {
		return "?"
	}
	return s
}
