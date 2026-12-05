package treesitter

import (
	"github.com/vyprai/vyql/internal/extract/regexambig"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	tree_sitter "github.com/tree-sitter/go-tree-sitter"
	tsjs "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
	tstypescript "github.com/tree-sitter/tree-sitter-typescript/bindings/go"

	"github.com/vyprai/vyql/internal/extract/nir"
)

// jsConv walks a tree-sitter JavaScript/TypeScript CST into NIR. The SAME walker handles
// both — TS is a syntactic superset of JS, so the JS node kinds are identical; TS-only
// nodes (type annotations, generics, `as`/`!`/`satisfies`, accessibility modifiers) are
// either skipped as unknown or unwrapped to their inner expression. Crucially, .ts/.tsx
// files are parsed with the TYPESCRIPT grammar (not the JS grammar), so a generic in a
// type annotation — `: Promise<string | null>` — no longer mis-parses `<` as less-than
// and drops the function body.
type jsConv struct {
	nodeCache
	src         []byte
	root        string
	file        string
	key         string
	exported    map[string]bool
	siblings    map[string]*tree_sitter.Node
	calleeFacts map[string][]string
	// namespacePaths / namespaceFuncSites come from scanNamespaces, which runs before the
	// module body is lowered: the dotted paths this module builds namespaces on, and the
	// start-byte sites of the function expressions those namespaces' member assignments
	// attach — the `Ns.fn = function …` statements exprStmt turns into FuncDefs.
	namespacePaths     map[string]bool
	namespaceFuncSites map[uint]bool
}

func jsParserFor(lang unsafe.Pointer) func() *tree_sitter.Parser {
	return func() *tree_sitter.Parser {
		p := tree_sitter.NewParser()
		_ = p.SetLanguage(tree_sitter.NewLanguage(lang))
		return p
	}
}

// ExtractJavaScript parses JS/TS files into one NIR Program. Files are routed to the
// matching grammar by extension (.ts → typescript, .tsx → tsx, else javascript); all
// share the jsConv walker.
func ExtractJavaScript(files []string, root string) (nir.Program, error) {
	var js, ts, tsx, vue, html []string
	for _, f := range files {
		l := strings.ToLower(f)
		switch {
		case strings.HasSuffix(l, ".vue"):
			vue = append(vue, f)
		case isHTMLFile(l):
			html = append(html, f)
		case strings.HasSuffix(l, ".tsx"):
			tsx = append(tsx, f)
		case strings.HasSuffix(l, ".ts") || strings.HasSuffix(l, ".mts") || strings.HasSuffix(l, ".cts"):
			ts = append(ts, f)
		default:
			js = append(js, f)
		}
	}
	build := func(src []byte, abs, rel string, tree *tree_sitter.Tree) (nir.Module, bool) {
		c := &jsConv{src: src, root: root, file: rel, key: jsModuleKey(root, abs)}
		root0 := tree.RootNode()
		c.exported = c.exportedNames(root0)
		c.siblings = c.jsSiblingFunctionBodies(root0)
		c.calleeFacts = map[string][]string{}
		c.scanNamespaces(root0)
		body := append(c.jsModuleContext(root0), c.blockChildren(root0)...)
		return nir.Module{Key: c.key, File: rel, Imports: c.imports(root0), Body: body}, true
	}
	var mods []nir.Module
	mods = append(mods, parseModules(js, root, jsParserFor(tsjs.Language()), build)...)
	mods = append(mods, parseModules(ts, root, jsParserFor(tstypescript.LanguageTypescript()), build)...)
	mods = append(mods, parseModules(tsx, root, jsParserFor(tstypescript.LanguageTSX()), build)...)
	mods = append(mods, parseVueModules(vue, root, build)...)
	mods = append(mods, parseHTMLScriptModules(html, root, build)...)
	return nir.Program{SelfName: "this", Modules: mods}, nil
}

func parseVueModules(
	files []string,
	root string,
	build func(src []byte, abs, rel string, tree *tree_sitter.Tree) (nir.Module, bool),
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
		rel := relPath(root, f)
		script, lang, ok := vueScriptSource(src)
		if ok {
			parserFactory := jsParserFor(tsjs.Language())
			switch lang {
			case "ts":
				parserFactory = jsParserFor(tstypescript.LanguageTypescript())
			case "tsx":
				parserFactory = jsParserFor(tstypescript.LanguageTSX())
			}
			parser := parserFactory()
			tree := parser.Parse(script, nil)
			if tree != nil {
				m, good := build(script, f, rel, tree)
				tree.Close()
				parser.Close()
				if good {
					m.Hash = contentHash(src)
					// The template's directives lower after the script: the
					// methods a directive binds are defined before the markup
					// that calls them.
					m.Body = append(m.Body, vueTemplateStatements(src, root, f, rel, lang)...)
					out = append(out, m)
					continue
				}
			} else {
				parser.Close()
			}
		}
		// No script block (or none that parsed): a template-only component is
		// still analyzable source for the writes its directives make.
		stmts := vueTemplateStatements(src, root, f, rel, "js")
		if len(stmts) > 0 {
			out = append(out, nir.Module{Key: jsModuleKey(root, f), File: rel, Body: stmts, Hash: contentHash(src)})
		}
	}
	return out
}

func vueScriptSource(src []byte) ([]byte, string, bool) {
	lower := strings.ToLower(string(src))
	start := strings.Index(lower, "<script")
	if start < 0 {
		return nil, "", false
	}
	tagEndRel := strings.IndexByte(lower[start:], '>')
	if tagEndRel < 0 {
		return nil, "", false
	}
	tagEnd := start + tagEndRel
	codeStart := tagEnd + 1
	endRel := strings.Index(lower[codeStart:], "</script>")
	if endRel < 0 {
		return nil, "", false
	}
	codeEnd := codeStart + endRel
	out := make([]byte, len(src))
	for i, b := range src {
		switch b {
		case '\n', '\r':
			out[i] = b
		default:
			out[i] = ' '
		}
	}
	copy(out[codeStart:codeEnd], src[codeStart:codeEnd])
	tag := lower[start:tagEnd]
	switch {
	case strings.Contains(tag, `lang="tsx"`) || strings.Contains(tag, `lang='tsx'`) || strings.Contains(tag, "lang=tsx"):
		return out, "tsx", true
	case strings.Contains(tag, `lang="ts"`) || strings.Contains(tag, `lang='ts'`) || strings.Contains(tag, "lang=ts"):
		return out, "ts", true
	default:
		return out, "js", true
	}
}

// vueHTMLDirective is one v-html attribute of a .vue template: the element it
// sits on, the attribute's own offset, and the byte range of its value.
type vueHTMLDirective struct {
	tag                string
	attrStart          int
	exprStart, exprEnd int
}

// vueForDirective is one v-for attribute of a .vue template: the attribute's
// own offset, the iteration alias it binds, and the byte range of the
// collection expression it iterates.
type vueForDirective struct {
	attrStart          int
	alias              string
	exprStart, exprEnd int
}

// vueTemplateScan is one pass over a .vue file's markup: the v-html and v-for
// attributes its elements carry, and the elements themselves, so a directive's
// enclosing v-fors — the aliases its bound expression reads in scope — are
// known.
type vueTemplateScan struct {
	html     []vueHTMLDirective
	fors     []vueForDirective
	elements []vueElement
}

// scanVueTemplate finds the v-html and v-for attributes a .vue template's
// elements carry. The scan is structural — a directive is an attribute NAME inside an
// element's open tag — so a v-html spelled inside another attribute's value
// (`title="v-html='evil()'"`) is text, and one inside an HTML comment or a
// script/style block is markup the component does not render.
func scanVueTemplate(src []byte) vueTemplateScan {
	lower := strings.ToLower(string(src))
	skip := vueSkipRanges(lower)
	var s vueTemplateScan
	for _, r := range vueOpenTagRanges(lower) {
		if inAnyRange(r[0], skip) {
			continue
		}
		h, f := vueOpenTagDirectives(lower, r)
		s.html = append(s.html, h...)
		s.fors = append(s.fors, f...)
	}
	s.elements = vueElements(lower, skip)
	return s
}

func vueSkipRanges(lower string) [][2]int {
	skip := htmlCommentRanges(lower)
	skip = append(skip, vueBlockRanges(lower, "<script")...)
	skip = append(skip, vueBlockRanges(lower, "<style")...)
	return skip
}

// vueOpenTagRanges returns the [start, end) range of every element open tag,
// from `<` through `>`, skipping quoted attribute values so a quote-borne `>`
// (`:title="a > b"`) does not end the tag early.
func vueOpenTagRanges(lower string) [][2]int {
	var out [][2]int
	for i := 0; i < len(lower); i++ {
		if lower[i] != '<' || i+1 >= len(lower) || !isVueTagStart(lower[i+1]) {
			continue
		}
		quote := byte(0)
		for j := i + 1; j < len(lower); j++ {
			ch := lower[j]
			if quote != 0 {
				if ch == quote {
					quote = 0
				}
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				continue
			}
			if ch == '>' {
				out = append(out, [2]int{i, j + 1})
				i = j
				break
			}
		}
	}
	return out
}

// vueOpenTagDirectives walks one open tag's attribute list — names at
// attribute positions, values skipped to their closing quote — and returns the
// v-html and v-for directives it carries.
func vueOpenTagDirectives(lower string, tagRange [2]int) ([]vueHTMLDirective, []vueForDirective) {
	end := tagRange[1]
	i := tagRange[0] + 1
	if i >= end || !isVueTagStart(lower[i]) {
		return nil, nil
	}
	for i < end && isVueNameByte(lower[i]) {
		i++
	}
	name := lower[tagRange[0]+1 : i]
	var html []vueHTMLDirective
	var fors []vueForDirective
	for i < end {
		for i < end && isVueSpace(lower[i]) {
			i++
		}
		if i >= end {
			break
		}
		attrStart := i
		for i < end && !isVueSpace(lower[i]) && lower[i] != '=' {
			i++
		}
		attr := lower[attrStart:i]
		valStart, valEnd := -1, -1
		if i < end && lower[i] == '=' {
			i++
			if i < end && (lower[i] == '"' || lower[i] == '\'') {
				quote := lower[i]
				i++
				v0 := i
				for i < end && lower[i] != quote {
					i++
				}
				valStart, valEnd = v0, i
				if i < end {
					i++ // past the closing quote
				}
			} else {
				v0 := i
				for i < end && !isVueSpace(lower[i]) && lower[i] != '>' {
					i++
				}
				valStart, valEnd = v0, i
			}
		}
		if valStart >= 0 {
			// The bound expression is the value trimmed of the whitespace a
			// template may carry inside its quotes.
			vs, ve := valStart, valEnd
			for vs < ve && isVueSpace(lower[vs]) {
				vs++
			}
			for ve > vs && isVueSpace(lower[ve-1]) {
				ve--
			}
			if vs >= ve {
				continue
			}
			switch attr {
			case "v-html":
				html = append(html, vueHTMLDirective{tag: name, attrStart: attrStart, exprStart: vs, exprEnd: ve})
			case "v-for":
				if alias, es, ee, ok := vueForParts(lower, vs, ve); ok {
					fors = append(fors, vueForDirective{attrStart: attrStart, alias: alias, exprStart: es, exprEnd: ee})
				}
			}
		}
	}
	return html, fors
}

// vueForParts splits a v-for value into the alias it binds and the byte range
// of the collection expression it iterates: `(row, i) in dataCollection` binds
// row from dataCollection. The separator is the LAST top-level `in`/`of` — the
// keyword sits between the aliases and the collection — and only a
// plain-identifier first alias binds, because the later aliases are the index
// and key and a destructuring pattern has no one name to give the elements.
func vueForParts(lower string, valStart, valEnd int) (alias string, exprStart, exprEnd int, ok bool) {
	sep := -1 // just past the last top-level in/of keyword
	depth, quote := 0, byte(0)
	for i := valStart; i < valEnd; i++ {
		b := lower[i]
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '\'', '"', '`':
			quote = b
			continue
		case '(', '[', '{':
			depth++
			continue
		case ')', ']', '}':
			depth--
			continue
		}
		if depth != 0 || (b != 'i' && b != 'o') || i+2 > valEnd {
			continue
		}
		if kw := lower[i : i+2]; (kw == "in" || kw == "of") &&
			i > valStart && isVueSpace(lower[i-1]) &&
			i+2 < valEnd && isVueSpace(lower[i+2]) {
			sep = i + 2
			i++
		}
	}
	if sep < 0 {
		return "", 0, 0, false
	}
	left := strings.TrimSpace(lower[valStart : sep-2])
	if strings.HasPrefix(left, "(") && strings.HasSuffix(left, ")") {
		// `(item)` is a parenthesised alias; `(item, index)` carries the index
		// or key beside it, and only the value alias binds.
		inner := strings.TrimSpace(left[1 : len(left)-1])
		if c := vueTopLevelComma(inner); c >= 0 {
			inner = strings.TrimSpace(inner[:c])
		}
		left = inner
	}
	if !isVueIdentifier(left) {
		return "", 0, 0, false
	}
	exprStart = sep
	for exprStart < valEnd && isVueSpace(lower[exprStart]) {
		exprStart++
	}
	exprEnd = valEnd
	for exprEnd > exprStart && isVueSpace(lower[exprEnd-1]) {
		exprEnd--
	}
	if exprStart >= exprEnd {
		return "", 0, 0, false
	}
	return left, exprStart, exprEnd, true
}

// vueTopLevelComma returns the offset of s's first comma outside any bracket
// or quote, or -1 when there is none.
func vueTopLevelComma(s string) int {
	depth, quote := 0, byte(0)
	for i := 0; i < len(s); i++ {
		b := s[i]
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '\'', '"', '`':
			quote = b
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isVueIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b == '_', b == '$':
		case b >= '0' && b <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// vueBlockRanges returns the [start, end) range of every element named by
// open — its open tag through its closing tag — so directive scanning never
// reads script code or CSS as template markup.
func vueBlockRanges(lower, open string) [][2]int {
	closeTag := "</" + open[1:] + ">"
	var out [][2]int
	searchAt := 0
	for {
		rel := strings.Index(lower[searchAt:], open)
		if rel < 0 {
			return out
		}
		start := searchAt + rel
		tagEndRel := strings.IndexByte(lower[start:], '>')
		if tagEndRel < 0 {
			return append(out, [2]int{start, len(lower)})
		}
		codeStart := start + tagEndRel + 1
		endRel := strings.Index(lower[codeStart:], closeTag)
		if endRel < 0 {
			return append(out, [2]int{start, len(lower)})
		}
		end := codeStart + endRel + len(closeTag)
		out = append(out, [2]int{start, end})
		searchAt = end
	}
}

// vueElement is one element of a .vue template: its open tag's range, and the
// end of its matching close tag — the extent a v-for on it binds its alias
// over.
type vueElement struct {
	name           string
	start, openEnd int
	end            int
}

// vueElements returns every element of a template with its extent, a stack
// walk over the same structural open tags the directive scan reads —
// quote-aware, and skipping the comments and script/style blocks that are not
// markup. An element with no matching close tag (a void element, or markup
// that is not well formed) extends only over its own open tag, so nothing
// after it is mistaken for its content.
func vueElements(lower string, skip [][2]int) []vueElement {
	var out []vueElement
	var stack []int
	for i := 0; i < len(lower); {
		if lower[i] != '<' {
			i++
			continue
		}
		if inAnyRange(i, skip) {
			i++
			continue
		}
		if strings.HasPrefix(lower[i:], "</") {
			j := i + 2
			for j < len(lower) && isVueNameByte(lower[j]) {
				j++
			}
			if name := lower[i+2 : j]; name != "" && j < len(lower) && (lower[j] == '>' || isVueSpace(lower[j])) {
				end := len(lower)
				if rel := strings.IndexByte(lower[j:], '>'); rel >= 0 {
					end = j + rel + 1
				}
				for k := len(stack) - 1; k >= 0; k-- {
					if out[stack[k]].name == name {
						for _, idx := range stack[k:] {
							out[idx].end = end
						}
						stack = stack[:k]
						break
					}
				}
				i = end
				continue
			}
			i++
			continue
		}
		if i+1 < len(lower) && isVueTagStart(lower[i+1]) {
			quote := byte(0)
			j := i + 1
			for ; j < len(lower); j++ {
				ch := lower[j]
				if quote != 0 {
					if ch == quote {
						quote = 0
					}
					continue
				}
				if ch == '"' || ch == '\'' {
					quote = ch
					continue
				}
				if ch == '>' {
					break
				}
			}
			if j >= len(lower) {
				break
			}
			openEnd := j + 1
			nameEnd := i + 1
			for nameEnd < openEnd && isVueNameByte(lower[nameEnd]) {
				nameEnd++
			}
			idx := len(out)
			out = append(out, vueElement{name: lower[i+1 : nameEnd], start: i, openEnd: openEnd, end: openEnd})
			if !(openEnd >= 2 && lower[openEnd-2] == '/') {
				stack = append(stack, idx)
			}
			i = openEnd
			continue
		}
		i++
	}
	return out
}

// elementAt returns the element whose open tag carries offset — the element an
// attribute at that offset belongs to.
func (s vueTemplateScan) elementAt(off int) *vueElement {
	for i := range s.elements {
		if s.elements[i].start <= off && off < s.elements[i].openEnd {
			return &s.elements[i]
		}
	}
	return nil
}

// forChain returns the indices of the v-for directives whose elements enclose
// the v-html directive html[hi] — outermost first, which is document order —
// the aliases its bound expression reads in scope.
func (s vueTemplateScan) forChain(hi int) []int {
	var chain []int
	off := s.html[hi].attrStart
	for fi := range s.fors {
		own := s.elementAt(s.fors[fi].attrStart)
		if own != nil && own.start <= off && off < own.end {
			chain = append(chain, fi)
		}
	}
	return chain
}

func isVueTagStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isVueNameByte(b byte) bool {
	return b == '-' || b == '_' || b == ':' || b == '.' || b == '@' ||
		(b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isVueSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

// vueTemplateSource blanks every byte of a .vue file except the directives'
// bound expressions — each v-html's expression and each v-for's collection —
// so parsing the buffer yields one expression per directive at the offset it
// occupies in the file.
func vueTemplateSource(src []byte, scan vueTemplateScan) []byte {
	out := make([]byte, len(src))
	for i, b := range src {
		switch b {
		case '\n', '\r':
			out[i] = b
		default:
			out[i] = ' '
		}
	}
	keep := func(start, end int) {
		copy(out[start:end], src[start:end])
		// Two kept expressions on one row need a separator for automatic
		// semicolon insertion; a newline already is one, and the blanking
		// leaves nothing else for the guard to collide with.
		if end < len(out) && out[end] == ' ' {
			out[end] = ';'
		}
	}
	for _, d := range scan.html {
		keep(d.exprStart, d.exprEnd)
	}
	for _, d := range scan.fors {
		keep(d.exprStart, d.exprEnd)
	}
	return out
}

// vueTemplateStatements lowers a .vue template's v-html directives together
// with the v-for scope their expressions are read in. Vue's own compiler
// lowers each v-html to the data object of a createElement call — the bound
// expression under domProps.innerHTML — and each enclosing v-for to the
// binding of its alias over an element of the iterated collection, so those
// are the shapes the frontend produces: a binding can anchor a sink on the
// directive, and the alias the bound expression reads carries the collection's
// taint to it. A v-for no v-html sits under lowers nothing.
func vueTemplateStatements(src []byte, root, abs, rel, lang string) []nir.Stmt {
	scan := scanVueTemplate(src)
	if len(scan.html) == 0 {
		return nil
	}
	parserFactory := jsParserFor(tsjs.Language())
	switch lang {
	case "ts":
		parserFactory = jsParserFor(tstypescript.LanguageTypescript())
	case "tsx":
		parserFactory = jsParserFor(tstypescript.LanguageTSX())
	}
	parser := parserFactory()
	tmpl := vueTemplateSource(src, scan)
	tree := parser.Parse(tmpl, nil)
	if tree == nil {
		parser.Close()
		return nil
	}
	c := &jsConv{src: tmpl, root: root, file: rel, key: jsModuleKey(root, abs)}
	root0 := tree.RootNode()
	c.exported = c.exportedNames(root0)
	c.siblings = c.jsSiblingFunctionBodies(root0)
	c.calleeFacts = map[string][]string{}
	htmlSpans := make([][2]int, len(scan.html))
	for i, d := range scan.html {
		htmlSpans[i] = [2]int{d.exprStart, d.exprEnd}
	}
	forSpans := make([][2]int, len(scan.fors))
	for i, d := range scan.fors {
		forSpans[i] = [2]int{d.exprStart, d.exprEnd}
	}
	htmlExpr, htmlOK := c.vueTemplateExprs(root0, htmlSpans)
	forExpr, forOK := c.vueTemplateExprs(root0, forSpans)
	var out []nir.Stmt
	bound := make(map[int]bool, len(scan.fors))
	for hi := range scan.html {
		if !htmlOK[hi] {
			continue
		}
		// The v-for bindings come before the directive that reads them; the
		// chain is outermost first, so an alias the collection itself reads is
		// bound before the v-for that reads it.
		chain := scan.forChain(hi)
		for k, fi := range chain {
			if bound[fi] || !forOK[fi] {
				continue
			}
			bound[fi] = true
			shadowed := make(map[string]bool, k)
			for _, outer := range chain[:k] {
				shadowed[scan.fors[outer].alias] = true
			}
			out = append(out, c.vueForBinding(scan.fors[fi], forExpr[fi], shadowed))
		}
		out = append(out, nir.ExprStmt{Value: c.vueVHTMLRender(scan.html[hi], htmlExpr[hi])})
	}
	tree.Close()
	parser.Close()
	return out
}

// vueTemplateExprs matches the buffer's parsed expression statements to the
// directive spans they sit in, so each directive's bound expression keeps the
// offsets that map it to its own place in the file.
func (c *jsConv) vueTemplateExprs(root0 *tree_sitter.Node, spans [][2]int) ([]nir.Expr, []bool) {
	exprs := make([]nir.Expr, len(spans))
	seen := make([]bool, len(spans))
	for _, n := range c.namedChildren(root0) {
		if c.kind(n) != "expression_statement" {
			continue
		}
		kids := c.namedChildren(n)
		if len(kids) == 0 {
			continue
		}
		// The statement node swallows the `;` separator, so the range matched
		// against the directive is the expression's own.
		start, end := int(kids[0].StartByte()), int(kids[0].EndByte())
		for di, sp := range spans {
			if seen[di] || start < sp[0] || end > sp[1] {
				continue
			}
			seen[di] = true
			exprs[di] = c.expr(kids[0])
			break
		}
	}
	return exprs, seen
}

// vueForBinding builds the statement a v-for directive lowers to: the alias
// names an element of the iterated collection. A template reads component
// state, and a bare identifier in it is a component property — a computed's
// value is its getter's return, which the graph spells as a call on this —
// unless an enclosing v-for's alias shadows the name.
func (c *jsConv) vueForBinding(d vueForDirective, coll nir.Expr, shadowed map[string]bool) nir.Stmt {
	L := c.locAt(d.attrStart)
	if name, ok := coll.(nir.Name); ok && name.ID != "this" && !shadowed[name.ID] {
		p := "this." + name.ID
		coll = nir.Call{
			Callee: nir.Attr{Base: nir.Name{ID: "this", Loc: L}, Attr: name.ID, Path: p, Loc: L},
			Path:   p,
			Method: name.ID,
			Loc:    L,
		}
	}
	return nir.Assign{
		Targets: []string{d.alias},
		Value: nir.Index{
			Base: coll,
			Key:  nir.Const{Loc: L, Value: "0"},
			Path: vueDottedPath(coll),
			Loc:  L,
		},
		Decl: true,
		Loc:  L,
	}
}

// vueDottedPath is the callee path a subscript over expr carries — the same
// spelling the parser's own subscript lowering derives from its base.
func vueDottedPath(e nir.Expr) string {
	switch b := e.(type) {
	case nir.Name:
		return b.ID
	case nir.Attr:
		return b.Path
	case nir.Call:
		return b.Path
	case nir.Index:
		return b.Path + "[]"
	}
	return "?"
}

// vueVHTMLRender builds the call a v-html directive compiles to: the element's
// own tag and a data object carrying the bound expression under
// domProps.innerHTML, located at the directive itself.
func (c *jsConv) vueVHTMLRender(d vueHTMLDirective, expr nir.Expr) nir.Call {
	L := c.locAt(d.attrStart)
	domProps := nir.Pair{Key: "domProps", Value: nir.Seq{Parts: []nir.Expr{
		nir.Pair{Key: "innerHTML", Value: expr, Loc: L},
	}, Loc: L}, Loc: L}
	return nir.Call{
		Callee: nir.Name{ID: "createElement", Loc: L},
		Args: []nir.Expr{
			nir.Const{Loc: L, Value: "'" + d.tag + "'"},
			nir.Seq{Parts: []nir.Expr{domProps}, Loc: L},
		},
		Path:   "createElement",
		Method: "createElement",
		Loc:    L,
	}
}

// locAt is the file:line of a byte offset into c.src, for NIR built from a
// template position rather than a parse node.
func (c *jsConv) locAt(off int) string {
	if off > len(c.src) {
		off = len(c.src)
	}
	row := 0
	for _, b := range c.src[:off] {
		if b == '\n' {
			row++
		}
	}
	return c.file + ":" + itoa(row+1)
}

func parseHTMLScriptModules(
	files []string,
	root string,
	build func(src []byte, abs, rel string, tree *tree_sitter.Tree) (nir.Module, bool),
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
		script, ok := htmlScriptSource(src)
		if !ok {
			continue
		}
		parser := jsParserFor(tsjs.Language())()
		tree := parser.Parse(script, nil)
		if tree == nil {
			parser.Close()
			continue
		}
		m, good := build(script, f, relPath(root, f), tree)
		tree.Close()
		parser.Close()
		if good {
			m.Hash = contentHash(src)
			out = append(out, m)
		}
	}
	return out
}

func htmlScriptSource(src []byte) ([]byte, bool) {
	lower := strings.ToLower(string(src))
	out := make([]byte, len(src))
	for i, b := range src {
		switch b {
		case '\n', '\r':
			out[i] = b
		default:
			out[i] = ' '
		}
	}
	commentRanges := htmlCommentRanges(lower)
	found := false
	searchAt := 0
	for {
		startRel := strings.Index(lower[searchAt:], "<script")
		if startRel < 0 {
			break
		}
		start := searchAt + startRel
		tagEndRel := strings.IndexByte(lower[start:], '>')
		if tagEndRel < 0 {
			break
		}
		tagEnd := start + tagEndRel
		codeStart := tagEnd + 1
		endRel := strings.Index(lower[codeStart:], "</script>")
		if endRel < 0 {
			break
		}
		codeEnd := codeStart + endRel
		searchAt = codeEnd + len("</script>")
		if inAnyRange(start, commentRanges) || !isJavaScriptScriptTag(lower[start:tagEnd]) {
			continue
		}
		copy(out[codeStart:codeEnd], src[codeStart:codeEnd])
		found = true
	}
	return out, found
}

func htmlCommentRanges(lower string) [][2]int {
	var out [][2]int
	searchAt := 0
	for {
		startRel := strings.Index(lower[searchAt:], "<!--")
		if startRel < 0 {
			return out
		}
		start := searchAt + startRel
		endRel := strings.Index(lower[start+4:], "-->")
		if endRel < 0 {
			return append(out, [2]int{start, len(lower)})
		}
		end := start + 4 + endRel + len("-->")
		out = append(out, [2]int{start, end})
		searchAt = end
	}
}

func inAnyRange(pos int, ranges [][2]int) bool {
	for _, r := range ranges {
		if pos >= r[0] && pos < r[1] {
			return true
		}
	}
	return false
}

func isJavaScriptScriptTag(tag string) bool {
	if strings.Contains(tag, " src=") || strings.Contains(tag, "\tsrc=") || strings.Contains(tag, "\nsrc=") || strings.Contains(tag, "\rsrc=") {
		return false
	}
	for _, attr := range []string{"type", "language"} {
		val, ok := htmlTagAttr(tag, attr)
		if !ok {
			continue
		}
		val = strings.TrimSpace(strings.ToLower(val))
		if attr == "language" {
			return val == "javascript" || val == "js" || val == "ecmascript"
		}
		switch val {
		case "", "text/javascript", "application/javascript", "application/ecmascript", "text/ecmascript", "module":
			return true
		default:
			return false
		}
	}
	return true
}

func htmlTagAttr(tag, name string) (string, bool) {
	needle := name + "="
	i := strings.Index(tag, needle)
	if i < 0 {
		return "", false
	}
	i += len(needle)
	if i >= len(tag) {
		return "", true
	}
	quote := tag[i]
	if quote == '"' || quote == '\'' {
		j := strings.IndexByte(tag[i+1:], quote)
		if j < 0 {
			return tag[i+1:], true
		}
		return tag[i+1 : i+1+j], true
	}
	j := i
	for j < len(tag) && tag[j] != ' ' && tag[j] != '\t' && tag[j] != '\n' && tag[j] != '\r' && tag[j] != '>' {
		j++
	}
	return tag[i:j], true
}

func isHTMLFile(path string) bool {
	return strings.HasSuffix(path, ".html") || strings.HasSuffix(path, ".htm")
}

// ReadsAsPolkitRules reports whether a .rules file is a polkit authorization
// rule — the JavaScript a polkit daemon loads from polkit-1/rules.d — rather
// than a udev rule, which shares the extension for a key-value grammar
// (`KERNEL=="sda", MODE="0660"`) no JavaScript parser accepts. The two are
// told apart by what only a polkit rule contains: a polkit.addRule or
// polkit.addAdminRule call, the API a rule exists to register. The head of the
// file is enough — a marker past it would leave the rule unregisterable — and
// reading a bounded head keeps the probe off a large udev rules file.
func ReadsAsPolkitRules(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }() // read-only; a close error is not actionable
	buf := make([]byte, 64<<10)
	n, _ := f.Read(buf)
	head := string(buf[:n])
	return strings.Contains(head, "polkit.addRule") || strings.Contains(head, "polkit.addAdminRule")
}

func (c *jsConv) exportedNames(root *tree_sitter.Node) map[string]bool {
	out := map[string]bool{}
	markObjectExports := func(obj *tree_sitter.Node) {
		if obj == nil || c.kind(obj) != "object" {
			return
		}
		for _, pr := range c.namedChildren(obj) {
			switch c.kind(pr) {
			case "pair":
				v := c.field(pr, "value")
				if v != nil && c.kind(v) == "identifier" {
					out[c.text(v)] = true
				} else if c.isJsFuncNode(v) {
					if name := c.keyName(c.field(pr, "key")); name != "" {
						out[name] = true
					}
				}
			case "shorthand_property_identifier":
				out[c.text(pr)] = true
			}
		}
	}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "export_statement":
			// `export default <identifier>` is the ESM spelling of `module.exports = fn`
			// below: the identifier it names — typically a module-level const arrow
			// function (`const execa = …; export default execa`) — is the public entry.
			// Only the `value` field is the default export; `export * as ns from …`
			// names its namespace in a namespace_export node, not here.
			if v := c.field(n, "value"); v != nil && c.kind(v) == "identifier" {
				if name := c.text(v); name != "" {
					out[name] = true
				}
			}
			for _, ch := range c.namedChildren(n) {
				if c.kind(ch) == "function_declaration" || c.kind(ch) == "generator_function_declaration" {
					if name := c.text(c.field(ch, "name")); name != "" {
						out[name] = true
					}
				} else if c.kind(ch) == "class_declaration" || c.kind(ch) == "abstract_class_declaration" {
					if name := c.text(c.field(ch, "name")); name != "" {
						out[name] = true
					}
				} else if c.kind(ch) == "lexical_declaration" || c.kind(ch) == "variable_declaration" {
					// `export const <name> = <arrow function>` publishes the arrow as
					// the API just as `export function` does. The function-valued test
					// is the same one the declarator lowering applies, so a name is
					// marked exactly when a FuncDef is emitted for it.
					for _, d := range c.namedChildren(ch) {
						if c.kind(d) != "variable_declarator" {
							continue
						}
						name := c.field(d, "name")
						if name == nil || c.kind(name) != "identifier" {
							continue
						}
						if c.isJsFuncNode(c.field(d, "value")) || c.isFunctionLikeDeclarator(d) {
							out[c.text(name)] = true
						}
					}
				}
			}
		case "class_declaration", "abstract_class_declaration":
			if name := c.text(c.field(n, "name")); name != "" && out[name] {
				c.markThisAssignedHelpers(c.field(n, "body"), out)
			}
		case "assignment_expression":
			left, rhs := c.field(n, "left"), c.field(n, "right")
			if left != nil && c.kind(left) == "member_expression" {
				if c.isModuleExports(left) {
					if rhs != nil && c.kind(rhs) == "identifier" {
						out[c.text(rhs)] = true
					}
					markObjectExports(rhs)
				} else if name := c.exportFuncName(left); name != "" {
					out[name] = true
					if rhs != nil && c.kind(rhs) == "identifier" {
						out[c.text(rhs)] = true
					}
				}
			} else if left != nil && c.kind(left) == "identifier" && c.isModuleExports(rhs) {
				out[c.text(left)] = true
			}
		case "variable_declarator":
			// `const alias = module.exports;` names the export root, so
			// `alias.method = fn` further down is an export of `method`.
			if name := c.field(n, "name"); name != nil && c.kind(name) == "identifier" && c.isModuleExports(c.field(n, "value")) {
				out[c.text(name)] = true
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

func (c *jsConv) markThisAssignedHelpers(body *tree_sitter.Node, out map[string]bool) {
	if body == nil {
		return
	}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		if c.kind(n) == "assignment_expression" {
			left, rhs := c.field(n, "left"), c.field(n, "right")
			if left != nil && c.kind(left) == "member_expression" && rhs != nil && c.kind(rhs) == "identifier" {
				if c.text(c.field(left, "object")) == "this" {
					if prop := c.text(c.field(left, "property")); prop != "" && !strings.HasPrefix(prop, "_") {
						out[c.text(rhs)] = true
					}
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(body)
}

func jsModuleKey(root, f string) string {
	for _, ext := range []string{".jsx", ".tsx", ".ts", ".js"} {
		if strings.HasSuffix(strings.ToLower(f), ext) {
			return moduleKey(root, f, ext)
		}
	}
	return moduleKey(root, f, "")
}

func (c *jsConv) loc(n *tree_sitter.Node) string {
	if isHTMLFile(strings.ToLower(c.file)) {
		return c.file + "#script.js:" + itoa(int(n.StartPosition().Row)+1)
	}
	return c.file + ":" + itoa(int(n.StartPosition().Row)+1)
}

func (c *jsConv) text(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	return string(c.src[n.StartByte():n.EndByte()])
}

func (c *jsConv) jsModuleContext(root *tree_sitter.Node) []nir.Stmt {
	if root == nil {
		return nil
	}
	loc := c.file + ":1"
	text := c.text(root)
	args := []nir.Expr{
		nir.Const{Loc: loc, Value: "lang=javascript"},
		nir.Const{Loc: loc, Value: text},
		nir.Const{Loc: loc, Value: strings.Join(strings.Fields(text), "")},
	}
	for _, tok := range c.jsStructuredContextTokens(root) {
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

// jsStructuredContextTokens walks root for the structured facts a binding can
// name through node.context.*. The extra roots are walked for the same facts
// but do not re-run the whole-text heuristics below, which read one function's
// prose and are anchored on root: jsFunctionContext passes a signature's
// default-parameter initializers there, and those are expressions, not prose.
func (c *jsConv) jsStructuredContextTokens(root *tree_sitter.Node, extra ...*tree_sitter.Node) []string {
	seen := map[string]bool{}
	secretConfigVars := c.jsSecretConfigObjectVars(root)
	var out []string
	add := func(tok string) {
		if tok == "" || seen[tok] || len(out) >= 512 {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	if restart, hiddenCall := c.jsLoopRestartFacts(root); restart {
		add("loop_restart_without_progress=true")
		if hiddenCall {
			add("loop_progress_hidden_in_call=true")
		}
	}
	if jsZeroStepSequenceRisk(c.text(root)) {
		add("zero_step_sequence_risk=true")
	}
	if jsConvertSvgMultiSvgSanitizerBypass(c.text(root)) {
		add("convert_svg_multi_svg_sanitizer_bypass=true")
	}
	if c.jsIncompleteGeneratedIdentifierReservedWords(root) {
		add("incomplete_generated_js_identifier_reserved_words=true")
	}
	if jsAjaxBackslashProtocolRelativeURLXSS(c.text(root)) {
		add("ajax_backslash_protocol_relative_url_xss=true")
	}
	if jsCryptoJSRandomFloatWordArrayRisk(c.text(root)) {
		add("cryptojs_random_float_wordarray_risk=true")
	}
	if jsEffectMixedSchedulerSharedRunner(c.text(root)) {
		add("effect_mixed_scheduler_shared_runner=true")
	}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil || len(out) >= 512 {
			return
		}
		switch c.kind(n) {
		case "assignment_expression":
			left, right := c.field(n, "left"), c.field(n, "right")
			if left != nil && c.kind(left) == "subscript_expression" {
				add("dynamic_property_write=true")
				rightText := jsContextCompact(c.text(right))
				objectLiteral, arrayLiteral := c.jsAllocatedContainerKinds(right)
				if objectLiteral {
					add("dynamic_property_write_object_literal=true")
				}
				if arrayLiteral {
					add("dynamic_property_write_array_literal=true")
				}
				if strings.Contains(rightText, "[") {
					add("dynamic_property_write_from_subscript=true")
				}
				if strings.Contains(rightText, "(") {
					add("dynamic_property_write_from_call=true")
				}
				if strings.Contains(rightText, "||{}") {
					add("dynamic_property_plain_object_fallback=true")
				}
			}
			if lhs := c.jsContextPath(left); lhs != "" {
				if rhs := jsContextValue(c.text(right)); rhs != "" {
					add("assign:" + lhs + "=" + rhs)
				}
				if jsRejectUnauthorizedPath(lhs) && jsRejectUnauthorizedDisabledDefault(right, c) {
					add("tls_reject_unauthorized_disabled_default=true")
				}
				if c.isJsPublicRuntimeConfigPath(lhs) {
					if ok, name := c.jsCallArgsContainSecretConfig(right, secretConfigVars); ok {
						add("public_runtime_secret_config")
						if name != "" {
							add("public_runtime_secret_config_var:" + name)
						}
					}
				}
			}
		case "augmented_assignment_expression":
			// A distinct node kind from a plain assignment, so the arm above
			// never sees one, and the operator it carries is the one fact the
			// kind adds: `fillPool((size -= 0))` collapses a caller-controlled
			// count to a single numeric read where `fillPool(size)` hands the
			// value on as it arrived. Recorded in its own family with the
			// operator verbatim -- which spellings are a reduction worth
			// naming is a judgement for definitions, not for the frontend.
			left, right := c.field(n, "left"), c.field(n, "right")
			op := c.text(c.field(n, "operator"))
			if lhs := c.jsContextPath(left); lhs != "" && op != "" {
				if rhs := jsContextValue(c.text(right)); rhs != "" {
					add("augassign:" + lhs + op + rhs)
				}
			}
		case "array":
			for _, tok := range c.jsGitCloneArgvTokens(n) {
				add(tok)
			}
		case "binary_expression":
			if expr := jsContextCompact(c.text(n)); expr != "" {
				add("expr:" + expr)
				if jsPrototypeKeyComparison(expr) {
					add("prototype_key_guard=true")
				}
			}
		case "pair":
			if key := jsContextCompact(c.keyName(c.field(n, "key"))); key != "" {
				if val := jsContextValue(c.text(c.field(n, "value"))); val != "" {
					add("prop:" + key + "=" + val)
					if key == "rejectUnauthorized" && jsRejectUnauthorizedPath(val) {
						add("tls_reject_unauthorized_propagated=true")
					}
				}
			}
		case "if_statement":
			if c.jsFoldedHeaderCurrentGuard(n) {
				add("folded_header_current_guard=true")
			}
			if c.jsPrototypeKeyGuard(n) {
				add("prototype_key_guard=true")
			}
			if c.jsPathSegmentTypeGuard(n) {
				add("path_segment_type_guard=true")
			}
			if c.jsOwnPropertyKeyGuard(n) {
				add("own_property_key_guard=true")
			}
			if c.jsFailOpenPolicyDeclarationGuard(n) {
				add("fail_open_policy_declaration_guard=true")
			}
			if c.jsPolkitSubjectGateNotConjunctive(n) {
				add("polkit_subject_gate_not_conjunctive=true")
			}
		case "for_in_statement":
			add("for_in=true")
		case "method_definition":
			// A shorthand method's name is a property_identifier, so the identifier case
			// below never sees it — the method's PARAMETERS were collected while the
			// method itself was invisible. Emit the name so a flag can key on it.
			if name := jsContextCompact(c.text(c.field(n, "name"))); name != "" {
				add("identifier:" + name)
			}
		case "member_expression":
			if sel := c.dotted(n); sel != "" && sel != "?" {
				add("selector:" + sel)
			}
		case "identifier":
			if ident := jsContextCompact(c.text(n)); ident != "" {
				add("identifier:" + ident)
			}
		case "subscript_expression":
			if idx := c.dotted(n); idx != "" && idx != "?" {
				add("index:" + idx)
			}
			if base := c.dotted(c.field(n, "object")); base != "" && base != "?" {
				add("index_base:" + base)
			}
			if key := c.jsContextPath(c.field(n, "index")); key != "" {
				add("index_key:" + key)
			}
			if sub := jsContextCompact(c.text(n)); sub != "" {
				add("subscript:" + sub)
			}
		case "call_expression", "new_expression":
			fn := c.field(n, "function")
			if c.kind(n) == "new_expression" {
				fn = c.field(n, "constructor")
			}
			if path := c.dotted(fn); path != "" && path != "?" {
				add("call_path:" + path)
				if m := lastSeg(path); m != "" {
					add("call:" + m)
				}
				if path == "Object.keys.forEach" {
					add("object_keys_for_each=true")
				}
			}
		case "string", "template_string":
			if lit := jsContextValue(c.text(n)); lit != "" {
				add("literal:" + lit)
			}
		case "regex":
			if lit := jsContextRegex(c.text(n)); lit != "" {
				add("regex:" + lit)
				add("literal:" + lit)
				if jsPrototypeNameGuard(lit) {
					add("prototype_name_guard=true")
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	for _, n := range extra {
		walk(n)
	}
	return out
}

// jsLoopRestartFacts reports a scanning loop that can restart without
// consuming from the buffer it scans — the CWE-835 weakness class — and
// whether the restart's path carries a call whose effect on the buffer the
// fact cannot interpret. A restart is uncovered when some `continue` bound
// to the loop is reachable from the loop head without passing any progress
// evidence for the variables the loop's exit reads: re-testing an unchanged
// exit takes the same branch again, so the cycle cannot reach the exit.
// while, do-while and update-less for loops carry the fact — `for(;;)`,
// whose `continue` runs no clause at all, and `for (;cond;)`, which re-tests
// its condition; a for-loop with an increment clause does not, because
// `continue` still runs it, and neither do for-in/for-of loops, whose
// iterator advances mechanically.
// Loops are attributed to the innermost function that owns them: the walk
// never crosses a function boundary in either direction, so a closure's
// loop reports on the closure and not on every enclosing function.
func (c *jsConv) jsLoopRestartFacts(root *tree_sitter.Node) (restart, hiddenCall bool) {
	var loops []*tree_sitter.Node
	var findLoops func(*tree_sitter.Node)
	findLoops = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "while_statement", "do_statement":
			loops = append(loops, n)
		case "for_statement":
			if c.jsForClause(n, "increment") == nil {
				loops = append(loops, n)
			}
		case "function_declaration", "function_expression", "arrow_function", "method_definition":
			return
		}
		for _, ch := range c.namedChildren(n) {
			findLoops(ch)
		}
	}
	findLoops(root)
	if len(loops) == 0 {
		return false, false
	}
	nested := c.jsNestedFunctionBodies(root)
	for _, loop := range loops {
		r, h := c.jsLoopRestart(loop, nested)
		if r {
			restart = true
			if h {
				hiddenCall = true
			}
		}
	}
	return restart, hiddenCall
}

// jsForClause returns a for-loop's optional clause, treating the empty
// statement the grammar inserts for an omitted clause (`for (;;)`) as
// absent.
func (c *jsConv) jsForClause(n *tree_sitter.Node, name string) *tree_sitter.Node {
	cl := c.field(n, name)
	if cl == nil || c.kind(cl) == "empty_statement" {
		return nil
	}
	return cl
}

// jsNestedFunctionBodies indexes, by name, every function defined anywhere
// inside the analyzed function: the closures its loops can call, whose
// bodies may carry the loop's progress (`function getArg() { argv.shift()
// }` advancing the very vector the loop's condition reads).
func (c *jsConv) jsNestedFunctionBodies(root *tree_sitter.Node) map[string]*tree_sitter.Node {
	out := map[string]*tree_sitter.Node{}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "function_declaration", "method_definition":
			if name := c.text(c.field(n, "name")); name != "" {
				if body := c.field(n, "body"); body != nil {
					out[name] = body
				}
			}
		case "variable_declarator":
			val := c.field(n, "value")
			if val != nil && (c.kind(val) == "arrow_function" || c.kind(val) == "function_expression") {
				if name := c.text(c.field(n, "name")); name != "" {
					if body := c.field(val, "body"); body != nil {
						out[name] = body
					}
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

// jsLoopRestart holds for a loop with an uncovered restart, and reports
// whether an uninterpretable call sits on that restart's dominating path.
// Exit variables are the condition's reads for while, do-while and
// condition-bearing update-less for loops, and the break guards' reads for
// `for(;;)`, whose only exits are breaks — a switch's break leaves the
// switch, so only if-arms guard a loop exit.
// Progress evidence is an assignment, augmented assignment or update
// writing an exit variable, a method call receiving one as its receiver —
// the mutating idiom (`it.next()`, `queue.shift()`) — or a call to a
// function defined inside the analyzed function whose body carries such
// evidence. Evidence covers a restart only where it dominates it, on the
// path every iteration to that `continue` takes: a sibling branch's
// progress step never executes on the restart it is supposed to cover. The
// body must carry evidence somewhere, so a loop whose exit is flipped
// elsewhere (`while (running)`) or reached only by break stays out. A
// condition that assigns (`while ((line = read()) != null)`) advances every
// iteration and never qualifies, nor does one that reads no variable
// (`while (true)`).
func (c *jsConv) jsLoopRestart(loop *tree_sitter.Node, nested map[string]*tree_sitter.Node) (restart, hiddenCall bool) {
	var body *tree_sitter.Node
	condVars := map[string]bool{}
	condAssign := false
	switch c.kind(loop) {
	case "while_statement", "do_statement":
		cond, b := c.field(loop, "condition"), c.field(loop, "body")
		if cond == nil || b == nil {
			return false, false
		}
		body = b
		c.jsReadExitIdentifiers(cond, condVars, &condAssign)
	case "for_statement":
		body = c.field(loop, "body")
		if body == nil {
			return false, false
		}
		if cond := c.jsForClause(loop, "condition"); cond != nil {
			c.jsReadExitIdentifiers(cond, condVars, &condAssign)
		} else {
			c.jsBreakGuardReads(body, condVars)
		}
	}
	if condAssign || len(condVars) == 0 || body == nil {
		return false, false
	}
	if _, anywhere := c.jsProgressEvidence(body, condVars, nested, 0); !anywhere {
		return false, false
	}
	var continues []*tree_sitter.Node
	var collectContinues func(*tree_sitter.Node)
	collectContinues = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "continue_statement":
			if c.field(n, "label") == nil {
				continues = append(continues, n)
			}
		case "while_statement", "do_statement", "for_statement", "for_in_statement", "for_of_statement",
			"function_declaration", "function_expression", "arrow_function", "method_definition":
			return
		}
		for _, ch := range c.namedChildren(n) {
			collectContinues(ch)
		}
	}
	collectContinues(body)
	for _, cont := range continues {
		covered, hidden := c.jsRestartCovered(body, cont, condVars, nested)
		if !covered {
			restart = true
			if hidden {
				hiddenCall = true
			}
		}
	}
	return restart, hiddenCall
}

// jsReadExitIdentifiers collects the identifiers a loop condition reads; an
// assignment inside the condition advances the loop every iteration.
func (c *jsConv) jsReadExitIdentifiers(n *tree_sitter.Node, out map[string]bool, assigned *bool) {
	if n == nil {
		return
	}
	switch c.kind(n) {
	case "assignment_expression":
		*assigned = true
	case "identifier":
		out[c.text(n)] = true
	}
	for _, ch := range c.namedChildren(n) {
		c.jsReadExitIdentifiers(ch, out, assigned)
	}
}

// jsBreakGuardReads collects the identifiers read by the conditions of
// if-arms that break out of this loop: `for(;;) { if (i >= limit) break; ...
// }` exits on those reads.
func (c *jsConv) jsBreakGuardReads(body *tree_sitter.Node, out map[string]bool) {
	var armBreaks func(n *tree_sitter.Node) bool
	armBreaks = func(n *tree_sitter.Node) bool {
		if n == nil {
			return false
		}
		switch c.kind(n) {
		case "break_statement":
			return c.field(n, "label") == nil
		case "while_statement", "do_statement", "for_statement", "for_in_statement", "for_of_statement",
			"function_declaration", "function_expression", "arrow_function", "method_definition", "switch_statement":
			return false
		}
		for _, ch := range c.namedChildren(n) {
			if armBreaks(ch) {
				return true
			}
		}
		return false
	}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "while_statement", "do_statement", "for_statement", "for_in_statement", "for_of_statement",
			"function_declaration", "function_expression", "arrow_function", "method_definition", "switch_statement":
			return
		case "if_statement":
			for _, arm := range []*tree_sitter.Node{c.field(n, "consequence"), c.field(n, "alternative")} {
				if arm != nil && armBreaks(arm) {
					c.jsReadExitIdentifiers(c.field(n, "condition"), out, new(bool))
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(body)
}

// jsIsProgressEvidence holds for a node that advances a loop exit variable:
// an assignment, augmented assignment or update writing one, a method call
// receiving one as its receiver, or a call to a nested function whose body
// carries such evidence (getArg() shifting the argument vector the loop's
// condition reads). Resolution is one hop deep inside the analyzed function;
// a function the file defines outside it is as opaque as an import.
func (c *jsConv) jsIsProgressEvidence(n *tree_sitter.Node, condVars map[string]bool, nested map[string]*tree_sitter.Node, depth int) bool {
	switch c.kind(n) {
	case "assignment_expression", "augmented_assignment_expression":
		return condVars[c.jsRootIdentifier(c.field(n, "left"))]
	case "update_expression":
		return condVars[c.jsRootIdentifier(c.field(n, "argument"))]
	case "call_expression":
		fn := c.unwrapJsTransparentExpr(c.field(n, "function"))
		if fn == nil {
			return false
		}
		if c.kind(fn) == "member_expression" {
			return condVars[c.jsRootIdentifier(c.field(fn, "object"))]
		}
		if c.kind(fn) == "identifier" && depth < 2 {
			if callee, ok := nested[c.text(fn)]; ok {
				_, any := c.jsProgressEvidence(callee, condVars, nested, depth+1)
				return any
			}
		}
	}
	return false
}

// jsProgressEvidence walks a subtree for progress evidence, crossing no
// function boundary: a closure contributes only through a call that
// resolves to it.
func (c *jsConv) jsProgressEvidence(n *tree_sitter.Node, condVars map[string]bool, nested map[string]*tree_sitter.Node, depth int) ([]uint, bool) {
	var pos []uint
	any := false
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "function_declaration", "function_expression", "arrow_function", "method_definition":
			return
		}
		if c.jsIsProgressEvidence(n, condVars, nested, depth) {
			pos = append(pos, n.StartByte())
			any = true
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(n)
	return pos, any
}

// jsIsHiddenProgressCall holds for a construct whose effect on a loop exit
// variable the fact cannot interpret: a call to a bare name the analyzed
// function does not define (an import, a parameter, a global); a call
// carrying a callback whose body advances an exit variable — the progress
// is real, but whether the callee invokes the callback, and on which path,
// is the callee's contract, not something the syntax shows; and a
// per-iteration declaration re-binding an exit variable from a call
// (`var L = e.exec(a)`), whose advance depends on the callee's state.
// Such a construct may advance the loop through effects the fact cannot
// see, which is a judgement for the rules, not the frontend.
func (c *jsConv) jsIsHiddenProgressCall(n *tree_sitter.Node, condVars map[string]bool, nested map[string]*tree_sitter.Node, depth int) bool {
	if n == nil {
		return false
	}
	if c.kind(n) == "variable_declarator" {
		return depth < 2 && condVars[c.text(c.field(n, "name"))] &&
			c.jsSubtreeContainsCall(c.field(n, "value"))
	}
	if c.kind(n) != "call_expression" {
		return false
	}
	fn := c.unwrapJsTransparentExpr(c.field(n, "function"))
	if fn == nil {
		return false
	}
	if c.kind(fn) == "identifier" {
		_, resolved := nested[c.text(fn)]
		return !resolved
	}
	if depth < 2 {
		if args := c.field(n, "arguments"); args != nil {
			for _, arg := range c.namedChildren(args) {
				if arg == nil || (c.kind(arg) != "arrow_function" && c.kind(arg) != "function_expression") {
					continue
				}
				if body := c.field(arg, "body"); body != nil {
					if _, any := c.jsProgressEvidence(body, condVars, nested, depth+1); any {
						return true
					}
				}
			}
		}
	}
	return false
}

// jsRestartCovered reports whether progress evidence dominates a continue —
// executes on every path from the loop body's start to it — and whether
// that dominating path carries an unresolved call. Only unconditional
// positions dominate: earlier statements of the same block, the condition
// of a branch whose arm contains the continue, the left operand of a
// short-circuit, the discriminant of a switch whose case contains it. A
// statement's own conditional arms, a short-circuit's right operand, and
// nested loop and function bodies never dominate what follows them, so a
// sibling branch's progress step does not cover a restart that branch never
// executes.
func (c *jsConv) jsRestartCovered(body, cont *tree_sitter.Node, condVars map[string]bool, nested map[string]*tree_sitter.Node) (covered, hidden bool) {
	target := cont.Id()
	var straight func(*tree_sitter.Node)
	straight = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "while_statement", "do_statement", "for_statement", "for_in_statement", "for_of_statement",
			"function_declaration", "function_expression", "arrow_function", "method_definition",
			"switch_statement", "try_statement":
			return
		case "if_statement", "conditional_expression":
			straight(c.field(n, "condition"))
			return
		case "binary_expression":
			if op := c.text(c.field(n, "operator")); op == "&&" || op == "||" {
				straight(c.field(n, "left"))
				return
			}
		}
		if c.jsIsProgressEvidence(n, condVars, nested, 0) {
			covered = true
		}
		if c.jsIsHiddenProgressCall(n, condVars, nested, 0) {
			hidden = true
		}
		for _, ch := range c.namedChildren(n) {
			straight(ch)
		}
	}
	contains := func(n *tree_sitter.Node) bool {
		return n != nil && cont.StartByte() >= n.StartByte() && cont.EndByte() <= n.EndByte()
	}
	var descend func(*tree_sitter.Node) bool
	descend = func(n *tree_sitter.Node) bool {
		if n == nil {
			return false
		}
		if n.Id() == target {
			return true
		}
		kids := c.namedChildren(n)
		for i, ch := range kids {
			if !contains(ch) {
				continue
			}
			switch c.kind(n) {
			case "if_statement", "conditional_expression":
				// The condition precedes both arms; one arm never precedes
				// the other.
				straight(c.field(n, "condition"))
			case "binary_expression":
				if op := c.text(c.field(n, "operator")); op == "&&" || op == "||" {
					if i > 0 {
						straight(kids[0])
					}
				} else {
					for _, earlier := range kids[:i] {
						straight(earlier)
					}
				}
			case "switch_body":
				// Case tests evaluate in order until one matches; case
				// bodies do not run.
				for _, earlier := range kids[:i] {
					straight(c.field(earlier, "value"))
				}
			default:
				for _, earlier := range kids[:i] {
					straight(earlier)
				}
			}
			return descend(ch)
		}
		return false
	}
	descend(body)
	return covered, hidden
}

// jsSubtreeContainsCall reports whether an expression calls anything at
// any depth.
func (c *jsConv) jsSubtreeContainsCall(n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	if c.kind(n) == "call_expression" || c.kind(n) == "new_expression" {
		return true
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if c.jsSubtreeContainsCall(n.NamedChild(i)) {
			return true
		}
	}
	return false
}

// jsRootIdentifier returns the base identifier of a member or subscript
// chain: `a` for `a.b.c` and `a[i].d`.
func (c *jsConv) jsRootIdentifier(n *tree_sitter.Node) string {
	for n != nil {
		switch c.kind(n) {
		case "identifier":
			return c.text(n)
		case "member_expression", "subscript_expression":
			n = c.field(n, "object")
		default:
			return ""
		}
	}
	return ""
}

func jsZeroStepSequenceRisk(text string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(text)), "")
	return strings.Contains(compact, "Math.abs(numeric(") &&
		strings.Contains(compact, "[2]") &&
		strings.Contains(compact, "for(") &&
		strings.Contains(compact, "+=") &&
		!strings.Contains(compact, "Math.max(Math.abs(numeric(")
}

func jsConvertSvgMultiSvgSanitizerBypass(text string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(text)), "")
	return strings.Contains(compact, "cheerio.default.html(") &&
		strings.Contains(compact, "this[_sanitize](") &&
		strings.Contains(compact, "cheerio.load(") &&
		strings.Contains(compact, "('svg')") &&
		strings.Contains(compact, "<body>${svg}</body>") &&
		strings.Contains(compact, "this[_getPage](html)") &&
		!strings.Contains(compact, "svg:first")
}

func jsAjaxBackslashProtocolRelativeURLXSS(text string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(text)), "")
	if !strings.Contains(compact, "$.ajax") ||
		!strings.Contains(compact, "url:") ||
		!strings.Contains(compact, "location") ||
		!strings.Contains(compact, ".replace(") {
		return false
	}
	if strings.Contains(compact, "startsWith(\"/\\\\\")") ||
		strings.Contains(compact, "startsWith('/\\\\')") ||
		strings.Contains(compact, "[1]=='\\\\'") ||
		strings.Contains(compact, "[1]==\"\\\\\"") ||
		strings.Contains(compact, "[1]==='\\\\'") ||
		strings.Contains(compact, "[1]===\"\\\\\"") ||
		strings.Contains(compact, "newURL(") {
		return false
	}
	firstSlashGuard := strings.Contains(compact, "[0]!='/'") || strings.Contains(compact, "[0]!=\"/\"") ||
		strings.Contains(compact, "[0]!=='/'") || strings.Contains(compact, "[0]!==\"/\"")
	secondSlashGuard := strings.Contains(compact, "[1]=='/'") || strings.Contains(compact, "[1]==\"/\"") ||
		strings.Contains(compact, "[1]==='/'") || strings.Contains(compact, "[1]===\"/\"")
	return firstSlashGuard && secondSlashGuard
}

func jsCryptoJSRandomFloatWordArrayRisk(text string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(text)), "")
	if !strings.Contains(compact, "words.push(") ||
		!(strings.Contains(compact, "*0x100000000") || strings.Contains(compact, "*4294967296")) {
		return false
	}
	hasNativeRandom := strings.Contains(compact, ".randomBytes(") ||
		strings.Contains(compact, ".getRandomValues(")
	hasFloatConversion := strings.Contains(compact, "Number('0.'+") ||
		strings.Contains(compact, "Number(\"0.\"+")
	hasNativeRandomRead := strings.Contains(compact, ".readUIntBE(") ||
		strings.Contains(compact, ".readUIntLE(") ||
		strings.Contains(compact, ".getRandomValues(")
	return hasNativeRandom && hasFloatConversion && hasNativeRandomRead
}

func jsEffectMixedSchedulerSharedRunner(text string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(text)), "")
	if strings.Contains(compact, "SchedulerRunner.cached(") ||
		strings.Contains(compact, "getRunner(fiber).scheduleTask") ||
		strings.Contains(compact, "newWeakMap<RuntimeFiber") {
		return false
	}
	return strings.Contains(compact, "classMixedScheduler") &&
		strings.Contains(compact, "implementsScheduler") &&
		strings.Contains(compact, "running=false") &&
		strings.Contains(compact, "tasks=newPriorityBuckets") &&
		strings.Contains(compact, "starveInternal") &&
		strings.Contains(compact, "this.tasks.buckets") &&
		strings.Contains(compact, "Promise.resolve(void0).then") &&
		strings.Contains(compact, "setTimeout(") &&
		strings.Contains(compact, "scheduleTask(task:Task,priority:number)") &&
		strings.Contains(compact, "this.tasks.scheduleTask(task,priority)") &&
		strings.Contains(compact, "this.starve()")
}

func (c *jsConv) jsIncompleteGeneratedIdentifierReservedWords(root *tree_sitter.Node) bool {
	if root == nil {
		return false
	}
	incompleteSets := map[string]bool{}
	hasIdentifierRegex := false
	hasGeneratedPropertyTemplate := false

	var collect func(*tree_sitter.Node)
	collect = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "variable_declarator":
			name := c.field(n, "name")
			value := c.field(n, "value")
			if name != nil && c.kind(name) == "identifier" && jsIncompleteReservedWordSet(c, value) {
				incompleteSets[c.text(name)] = true
			}
		case "regex":
			if jsIdentifierRegex(c.text(n)) {
				hasIdentifierRegex = true
			}
		case "template_string":
			if jsGeneratedPropertyTemplate(c.text(n)) {
				hasGeneratedPropertyTemplate = true
			}
		case "binary_expression":
			if jsGeneratedPropertyConcat(c.text(n)) {
				hasGeneratedPropertyTemplate = true
			}
		}
		for _, ch := range c.namedChildren(n) {
			collect(ch)
		}
	}
	collect(root)
	usesIncompleteSet := false
	var findUse func(*tree_sitter.Node)
	findUse = func(n *tree_sitter.Node) {
		if n == nil || usesIncompleteSet {
			return
		}
		if c.kind(n) == "call_expression" && jsSetHasCallUses(n, incompleteSets, c) {
			usesIncompleteSet = true
			return
		}
		for _, ch := range c.namedChildren(n) {
			findUse(ch)
		}
	}
	findUse(root)
	return len(incompleteSets) > 0 && hasIdentifierRegex && hasGeneratedPropertyTemplate && usesIncompleteSet
}

func jsIncompleteReservedWordSet(c *jsConv, n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	words := map[string]bool{}
	var walk func(*tree_sitter.Node)
	walk = func(cur *tree_sitter.Node) {
		if cur == nil {
			return
		}
		if c.kind(cur) == "string" {
			if v := strings.ToLower(jsContextValue(c.text(cur))); v != "" {
				words[v] = true
			}
		}
		for _, ch := range c.namedChildren(cur) {
			walk(ch)
		}
	}
	walk(n)
	if words["eval"] || words["arguments"] || !words["enum"] {
		return false
	}
	core := 0
	for _, word := range []string{"class", "function", "return", "await", "yield", "this", "var", "let", "const"} {
		if words[word] {
			core++
		}
	}
	return core >= 3
}

func jsIdentifierRegex(raw string) bool {
	raw = strings.ReplaceAll(raw, "\\", "")
	return strings.Contains(raw, "[a-zA-Z_$]") && strings.Contains(raw, "[a-zA-Z0-9_$]")
}

func jsGeneratedPropertyTemplate(raw string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(raw)), "")
	return strings.Contains(compact, ".${")
}

func jsGeneratedPropertyConcat(raw string) bool {
	compact := strings.Join(strings.Fields(strings.TrimSpace(raw)), "")
	return strings.Contains(compact, "+'.'+") || strings.Contains(compact, "+\".\"+")
}

func jsSetHasCallUses(n *tree_sitter.Node, sets map[string]bool, c *jsConv) bool {
	if n == nil || len(sets) == 0 {
		return false
	}
	fn := c.field(n, "function")
	if fn == nil || c.kind(fn) != "member_expression" {
		return false
	}
	if c.text(c.field(fn, "property")) != "has" {
		return false
	}
	obj := c.field(fn, "object")
	return obj != nil && c.kind(obj) == "identifier" && sets[c.text(obj)]
}

func (c *jsConv) jsGitCloneArgvTokens(n *tree_sitter.Node) []string {
	if n == nil || c.kind(n) != "array" {
		return nil
	}
	var elems []string
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "string", "template_string":
			if v := jsContextValue(c.text(ch)); v != "" {
				elems = append(elems, v)
			}
		case "identifier":
			if v := jsContextCompact(c.text(ch)); v != "" {
				elems = append(elems, v)
			}
		default:
			if v := jsContextCompact(c.text(ch)); v != "" {
				elems = append(elems, v)
			}
		}
	}
	cloneIndex := -1
	for i, elem := range elems {
		if elem == "clone" {
			cloneIndex = i
			break
		}
	}
	if cloneIndex < 0 {
		return nil
	}
	remoteIndex := -1
	for i := cloneIndex + 1; i < len(elems); i++ {
		if jsGitRemoteArgName(elems[i]) {
			remoteIndex = i
			break
		}
	}
	if remoteIndex < 0 {
		return nil
	}
	hasDelimiter := false
	for i := cloneIndex + 1; i < remoteIndex; i++ {
		if elems[i] == "--" {
			hasDelimiter = true
			break
		}
	}
	seq := jsContextCompact(strings.Join(elems, " "))
	out := []string{"git_clone_argv_sequence=" + seq}
	if hasDelimiter {
		out = append(out, "git_clone_argv_delimited=true")
	} else {
		out = append(out, "git_clone_argv_missing_delimiter=true")
	}
	return out
}

func jsGitRemoteArgName(s string) bool {
	s = strings.ToLower(jsContextCompact(s))
	if s == "" || strings.HasPrefix(s, "--") {
		return false
	}
	for _, part := range []string{"url", "uri", "repo", "repository", "remote", "origin", "giturl", "git"} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

func jsRejectUnauthorizedPath(s string) bool {
	s = jsContextCompact(s)
	return s == "rejectUnauthorized" || strings.HasSuffix(s, ".rejectUnauthorized")
}

func jsRejectUnauthorizedDisabledDefault(n *tree_sitter.Node, c *jsConv) bool {
	if n == nil {
		return false
	}
	expr := jsContextCompact(c.text(n))
	if !strings.Contains(expr, "rejectUnauthorized") || !strings.Contains(expr, "===undefined?") {
		return false
	}
	return strings.Contains(expr, "?null:") || strings.Contains(expr, "?false:")
}

func (c *jsConv) jsFoldedHeaderCurrentGuard(n *tree_sitter.Node) bool {
	if n == nil || c.kind(n) != "if_statement" {
		return false
	}
	txt := jsContextCompact(c.text(n))
	hasGuard := strings.Contains(txt, "if(h)") ||
		strings.Contains(txt, "if(h!==undefined)") ||
		strings.Contains(txt, "if(h!=null)") ||
		strings.Contains(txt, "if(h!==null)")
	if !hasGuard {
		return false
	}
	return strings.Contains(txt, "this.header[h]") && strings.Contains(txt, "lines[i]")
}

func (c *jsConv) jsPrototypeKeyGuard(n *tree_sitter.Node) bool {
	if n == nil || c.kind(n) != "if_statement" {
		return false
	}
	txt := jsContextCompact(c.text(n))
	return jsPrototypeKeyComparison(txt)
}

// jsAllocatedContainerKinds reports whether the value a computed-key write
// stores is a freshly allocated container literal, and which kinds it can be.
// The value of a ternary is one of its branches, so
// `root[path] = deep ? [] : {}` allocates a container on every path exactly as
// `root[path] = {}` does and reports both kinds, while a ternary with a
// non-container branch can store a computed value and reports neither.
func (c *jsConv) jsAllocatedContainerKinds(n *tree_sitter.Node) (object, array bool) {
	if n == nil {
		return false, false
	}
	switch c.kind(n) {
	case "object":
		return true, false
	case "array":
		return false, true
	case "ternary_expression":
		objThen, arrThen := c.jsAllocatedContainerKinds(c.field(n, "consequence"))
		objElse, arrElse := c.jsAllocatedContainerKinds(c.field(n, "alternative"))
		if !(objThen || arrThen) || !(objElse || arrElse) {
			return false, false
		}
		return objThen || objElse, arrThen || arrElse
	}
	return false, false
}

func jsPrototypeKeyComparison(expr string) bool {
	if !strings.Contains(expr, "==") && !strings.Contains(expr, "!=") {
		return false
	}
	return strings.Contains(expr, "__proto__") ||
		strings.Contains(expr, "constructor") && strings.Contains(expr, "prototype")
}

func (c *jsConv) jsPathSegmentTypeGuard(n *tree_sitter.Node) bool {
	if n == nil || c.kind(n) != "if_statement" {
		return false
	}
	txt := jsContextCompact(c.text(n))
	return strings.Contains(txt, ".constructor!==String") ||
		strings.Contains(txt, ".constructor!==Number") ||
		strings.Contains(txt, "typeof") && strings.Contains(txt, "String(")
}

func (c *jsConv) jsOwnPropertyKeyGuard(n *tree_sitter.Node) bool {
	if n == nil || c.kind(n) != "if_statement" {
		return false
	}
	txt := jsContextCompact(c.text(n))
	return strings.Contains(txt, "hasOwnProperty") ||
		strings.Contains(txt, "hasOwn(") ||
		strings.Contains(txt, "Object.getOwnPropertyNames") ||
		strings.Contains(txt, ".includes(") && strings.Contains(txt, "continue")
}

// jsFailOpenPolicyDeclarationGuard reports an `&&` chain that consults a
// declared requirement only as a conjunct of the guard that enforces it: one
// conjunct is the bare read X of a declared field, another conjunct of the same
// chain is a negated membership call over some collection whose element is
// compared against X — `if (token && ep.meta.kind && !token.permission.some(p
// => p === ep.meta.kind))` — and no operand of the enclosing condition tests
// X's absence. The chain is then true, and the check it guards skipped,
// wherever X was never set, which is the shape of an authorization that fails
// open on an undeclared requirement instead of denying. The fact is keyed on
// the relation between the sibling conjuncts rather than on X's spelling, so a
// binding can pair it with a documented collection API without knowing what
// any application calls its requirement field.
func (c *jsConv) jsFailOpenPolicyDeclarationGuard(n *tree_sitter.Node) bool {
	if n == nil || c.kind(n) != "if_statement" {
		return false
	}
	ops := c.jsBooleanOperands(c.field(n, "condition"), nil)
	if len(ops) < 2 {
		return false
	}
	declared := map[string]bool{}
	for _, op := range ops {
		if txt := c.jsDeclaredFieldRead(op); strings.Contains(txt, ".") {
			declared[txt] = true
		}
	}
	if len(declared) == 0 {
		return false
	}
	for _, op := range ops {
		for _, x := range c.jsNegatedMembershipOperands(op) {
			if declared[x] && !c.jsDeniesAbsentDeclaration(ops, x) {
				return true
			}
		}
	}
	return false
}

// jsBooleanOperands flattens one condition's `&&`/`||` tree into its operands,
// so a denial spelled in a sibling branch (`... || (!X && deny)`) stays visible
// to the caller instead of hiding inside a nested expression.
func (c *jsConv) jsBooleanOperands(n *tree_sitter.Node, acc []*tree_sitter.Node) []*tree_sitter.Node {
	if n == nil {
		return acc
	}
	n = c.unwrapJsTransparentExpr(n)
	if c.kind(n) == "binary_expression" {
		if op := c.text(c.field(n, "operator")); op == "&&" || op == "||" {
			acc = c.jsBooleanOperands(c.field(n, "left"), acc)
			return c.jsBooleanOperands(c.field(n, "right"), acc)
		}
	}
	return append(acc, n)
}

// jsDeclaredFieldRead returns the dotted text of a bare member read — a field
// of some object, with no call, subscript, comparison or negation around it —
// or "" for anything else.
func (c *jsConv) jsDeclaredFieldRead(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	n = c.unwrapJsTransparentExpr(n)
	switch c.kind(n) {
	case "identifier", "property_identifier":
		return c.text(n)
	case "this":
		return "this"
	case "member_expression":
		prop := c.field(n, "property")
		if prop == nil || c.kind(prop) != "property_identifier" {
			return ""
		}
		base := c.jsDeclaredFieldRead(c.field(n, "object"))
		if base == "" {
			return ""
		}
		return base + "." + c.text(prop)
	}
	return ""
}

// jsPolkitSubjectGateNotConjunctive reports a polkit authorization gate whose
// subject test is OR-ed beside the actions it was written to guard instead of
// conjoined with them: the condition of an if that decides an authorization
// (returns a polkit.Result.*) has one `||` arm testing an action and the
// subject together — `action.id == … && subject.user == …` — and another arm
// testing an action alone, so the decision is reachable for that action with
// no subject test on any path. That is the regression CVE-2025-27512
// introduced in zincati's rule: adding an action to `(deploy || finalize) &&
// subject.user == "zincati"` reflowed the `&&` onto the new arm alone —
// `(deploy || finalize) || cleanup && subject.user == "zincati"` — so, `&&`
// binding tighter than `||`, deploy and finalize were granted to every local
// account with no subject test at all. The fact is the RELATION between
// sibling arms — which disjunct the subject test binds to — not a property of
// any one operand: the repaired spellings test the same operands with the
// subject bound to every action (`(deploy || finalize) && subject.user == …`,
// or the action if nesting a subject if) and carry no token, so no binding
// keyed on the fix's own spelling can imitate it. Emitted the way
// fail_open_policy_declaration_guard is, as a context token that states the
// sibling relation before any binding can read it.
func (c *jsConv) jsPolkitSubjectGateNotConjunctive(n *tree_sitter.Node) bool {
	if n == nil || c.kind(n) != "if_statement" {
		return false
	}
	if !c.jsReturnsPolkitResult(c.field(n, "consequence")) {
		return false
	}
	bound, escaped := false, false
	for _, dis := range c.jsOrOperands(c.field(n, "condition"), nil) {
		if !c.jsPolkitGateTests(dis, "action") {
			continue
		}
		if c.jsPolkitGateTests(dis, "subject") {
			bound = true
		} else {
			escaped = true
		}
	}
	return bound && escaped
}

// jsOrOperands flattens a condition's `||` tree into its arms while leaving
// each arm's `&&` structure intact. Which disjunct a conjunct binds to is the
// fact under observation, so unlike jsBooleanOperands this must not flatten
// both operators into one list.
func (c *jsConv) jsOrOperands(n *tree_sitter.Node, acc []*tree_sitter.Node) []*tree_sitter.Node {
	if n == nil {
		return acc
	}
	n = c.unwrapJsTransparentExpr(n)
	if c.kind(n) == "binary_expression" && c.text(c.field(n, "operator")) == "||" {
		acc = c.jsOrOperands(c.field(n, "left"), acc)
		return c.jsOrOperands(c.field(n, "right"), acc)
	}
	return append(acc, n)
}

// jsReturnsPolkitResult reports whether a branch decides an authorization:
// some return inside it yields a polkit.Result.* value. Any result value
// counts — the observation is about the gate's wiring, and the polarity a
// binding needs to pair with it is already visible to one as the branch's own
// tokens (selector:polkit.Result.YES and kin).
func (c *jsConv) jsReturnsPolkitResult(n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	if c.kind(n) == "return_statement" {
		// The grammar leaves the returned expression unlabelled, so its named
		// children are the value (plus anything the expression nests).
		for _, ch := range c.namedChildren(n) {
			if strings.HasPrefix(c.dotted(ch), "polkit.Result.") {
				return true
			}
		}
	}
	for _, ch := range c.namedChildren(n) {
		if c.jsReturnsPolkitResult(ch) {
			return true
		}
	}
	return false
}

// jsPolkitGateTests reports whether an arm of a gate's condition mentions the
// rule callback's action or subject parameter at all — as a comparison operand
// (`action.id == "…"`), a bare guard (`subject.active`), or a call receiver
// (`subject.isInGroup(…)`). In a polkit rule, naming the parameter is testing
// it; the observation is which DISJUNCT the test lands in, not its operator.
func (c *jsConv) jsPolkitGateTests(n *tree_sitter.Node, param string) bool {
	if n == nil {
		return false
	}
	if read := c.jsDeclaredFieldRead(n); read == param || strings.HasPrefix(read, param+".") {
		return true
	}
	for _, ch := range c.namedChildren(n) {
		if c.jsPolkitGateTests(ch, param) {
			return true
		}
	}
	return false
}

// jsMembershipPredicates are the call names that answer "is this element in
// that collection" with a boolean.
var jsMembershipPredicates = map[string]bool{
	"some": true, "includes": true, "has": true, "contains": true,
}

// jsNegatedMembershipOperands returns the declared-field texts a negated
// membership call compares its element against: the argument itself for
// `!coll.includes(X)`, and the declared-field side of each comparison inside
// the predicate for `!coll.some(p => p === X)`.
func (c *jsConv) jsNegatedMembershipOperands(op *tree_sitter.Node) []string {
	if op == nil || c.kind(op) != "unary_expression" || c.text(c.field(op, "operator")) != "!" {
		return nil
	}
	call := c.unwrapJsTransparentExpr(c.field(op, "argument"))
	if call == nil || c.kind(call) != "call_expression" {
		return nil
	}
	fn := c.unwrapJsTransparentExpr(c.field(call, "function"))
	if fn == nil || c.kind(fn) != "member_expression" || c.field(fn, "property") == nil {
		return nil
	}
	if !jsMembershipPredicates[c.text(c.field(fn, "property"))] {
		return nil
	}
	args := c.field(call, "arguments")
	if args == nil || len(c.namedChildren(args)) == 0 {
		return nil
	}
	arg := c.unwrapJsTransparentExpr(c.namedChildren(args)[0])
	if arg == nil {
		return nil
	}
	switch c.kind(arg) {
	case "arrow_function", "function_expression", "function_declaration":
		var out []string
		c.jsCollectMembershipComparisons(c.field(arg, "body"), &out)
		return out
	}
	if txt := c.jsDeclaredFieldRead(arg); strings.Contains(txt, ".") {
		return []string{txt}
	}
	return nil
}

// jsCollectMembershipComparisons walks a membership predicate's body for
// `p === X` style comparisons and records the declared-field side of each. A
// non-null assertion wrapper is not descended into: the grammar binds
// `p === X!.f` as `(p === X)!.f`, so the comparison inside it names a shorter
// operand than the source reads.
func (c *jsConv) jsCollectMembershipComparisons(n *tree_sitter.Node, out *[]string) {
	if n == nil || c.kind(n) == "non_null_expression" {
		return
	}
	n = c.unwrapJsTransparentExpr(n)
	if c.kind(n) == "binary_expression" {
		if op := c.text(c.field(n, "operator")); op == "==" || op == "===" || op == "!=" || op == "!==" {
			for _, side := range []*tree_sitter.Node{c.field(n, "left"), c.field(n, "right")} {
				if txt := c.jsDeclaredFieldRead(side); strings.Contains(txt, ".") {
					*out = append(*out, txt)
				}
			}
		}
	}
	for _, ch := range c.namedChildren(n) {
		c.jsCollectMembershipComparisons(ch, out)
	}
}

// jsDeniesAbsentDeclaration reports whether any operand of the same condition
// is a test that holds exactly when X is absent — `!X`, `X == null`,
// `X === undefined`, `typeof X === 'undefined'` — which is the remediation
// shape: the guard then names the undeclared case instead of skipping it. A
// presence test (`X != null`, `typeof X !== 'undefined'`) is deliberately not
// one of these, because conjoining it with the membership test leaves the
// chain failing open in exactly the same way.
func (c *jsConv) jsDeniesAbsentDeclaration(ops []*tree_sitter.Node, x string) bool {
	for _, op := range ops {
		op = c.unwrapJsTransparentExpr(op)
		if op == nil {
			continue
		}
		if c.kind(op) == "unary_expression" && c.text(c.field(op, "operator")) == "!" {
			if c.jsDeclaredFieldRead(c.field(op, "argument")) == x {
				return true
			}
			continue
		}
		if c.kind(op) != "binary_expression" {
			continue
		}
		l, r := c.field(op, "left"), c.field(op, "right")
		cmp := c.text(c.field(op, "operator"))
		if cmp != "==" && cmp != "===" {
			continue
		}
		if c.jsTypeofFieldRead(l) == x && c.jsUndefinedLiteral(r) {
			return true
		}
		if c.jsTypeofFieldRead(r) == x && c.jsUndefinedLiteral(l) {
			return true
		}
		if c.jsNullishText(r) && c.jsDeclaredFieldRead(l) == x {
			return true
		}
		if c.jsNullishText(l) && c.jsDeclaredFieldRead(r) == x {
			return true
		}
	}
	return false
}

// jsTypeofFieldRead returns the declared-field text a `typeof X` operand reads,
// or "" for anything else.
func (c *jsConv) jsTypeofFieldRead(n *tree_sitter.Node) string {
	if n == nil || c.kind(n) != "unary_expression" || c.text(c.field(n, "operator")) != "typeof" {
		return ""
	}
	return c.jsDeclaredFieldRead(c.field(n, "argument"))
}

// jsUndefinedLiteral reports whether a comparison operand is the undefined
// literal rather than a value the program computed. Bare `undefined` is its own
// node kind in both grammars, not an identifier.
func (c *jsConv) jsUndefinedLiteral(n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	n = c.unwrapJsTransparentExpr(n)
	switch c.kind(n) {
	case "undefined":
		return true
	case "identifier":
		return jsContextCompact(c.text(n)) == "undefined"
	case "string":
		return jsContextCompact(c.text(n)) == "'undefined'" || jsContextCompact(c.text(n)) == "\"undefined\""
	}
	return false
}

// jsNullishText reports whether a comparison operand is the null or undefined
// literal rather than a value the program computed. Bare `undefined` is its own
// node kind in both grammars, not an identifier.
func (c *jsConv) jsNullishText(n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	n = c.unwrapJsTransparentExpr(n)
	switch c.kind(n) {
	case "null", "undefined":
		return true
	case "identifier":
		return jsContextCompact(c.text(n)) == "undefined"
	}
	return false
}

func (c *jsConv) jsSecretConfigObjectVars(root *tree_sitter.Node) map[string]bool {
	out := map[string]bool{}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		if c.kind(n) == "variable_declarator" {
			name := c.field(n, "name")
			val := c.unwrapJsTransparentExpr(c.field(n, "value"))
			if name != nil && c.kind(name) == "identifier" && c.jsObjectHasSecretConfigPair(val) {
				out[c.text(name)] = true
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

func (c *jsConv) jsObjectHasSecretConfigPair(n *tree_sitter.Node) bool {
	n = c.unwrapJsTransparentExpr(n)
	if n == nil || c.kind(n) != "object" {
		return false
	}
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "pair":
			key := strings.ToLower(c.keyName(c.field(ch, "key")))
			val := strings.ToLower(c.text(c.field(ch, "value")))
			if jsSecretConfigKey(key) && jsSecretConfigValue(val) {
				return true
			}
		case "object":
			if c.jsObjectHasSecretConfigPair(ch) {
				return true
			}
		}
	}
	return false
}

func jsSecretConfigKey(key string) bool {
	if key == "" {
		return false
	}
	for _, part := range []string{"token", "secret", "password", "passwd", "credential", "apikey", "api_key", "accesskey"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

func jsSecretConfigValue(val string) bool {
	if val == "" || val == "undefined" || val == "null" {
		return false
	}
	return strings.Contains(val, "process.env") ||
		strings.Contains(val, "token") ||
		strings.Contains(val, "secret") ||
		strings.Contains(val, "password") ||
		strings.Contains(val, "credential") ||
		strings.Contains(val, "key")
}

func (c *jsConv) isJsPublicRuntimeConfigPath(path string) bool {
	return strings.Contains(path, "runtimeConfig.public")
}

func (c *jsConv) jsCallArgsContainSecretConfig(n *tree_sitter.Node, secretVars map[string]bool) (bool, string) {
	n = c.unwrapJsTransparentExpr(n)
	if n == nil || c.kind(n) != "call_expression" {
		return false, ""
	}
	fn := c.dotted(c.field(n, "function"))
	if fn != "defu" && !strings.HasSuffix(fn, ".defu") && fn != "Object.assign" {
		return false, ""
	}
	args := c.field(n, "arguments")
	if args == nil {
		return false, ""
	}
	for _, a := range c.namedChildren(args) {
		a = c.unwrapJsTransparentExpr(a)
		if a == nil {
			continue
		}
		if c.kind(a) == "identifier" {
			name := c.text(a)
			if secretVars[name] {
				return true, name
			}
		}
		if c.jsObjectHasSecretConfigPair(a) {
			return true, ""
		}
	}
	return false, ""
}

func (c *jsConv) jsContextPath(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	if p := c.dotted(n); p != "" && p != "?" {
		return p
	}
	return jsContextCompact(c.text(n))
}

func jsContextValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if q := s[0]; (q == '\'' || q == '"' || q == '`') && s[len(s)-1] == q {
			s = s[1 : len(s)-1]
		}
	}
	return jsContextCompact(s)
}

func jsContextRegex(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "/") {
		if i := strings.LastIndex(s[1:], "/"); i >= 0 {
			s = s[1 : i+1]
		}
	}
	return jsContextCompact(s)
}

func jsRegexMayBacktrack(raw string) bool {
	pat := jsRegexPattern(raw)
	if pat == "" {
		return false
	}
	return regexambig.Ambiguous(pat) || hasAmbiguousAdjacentRegexQuantifiers(pat)
}

func jsRegexPattern(raw string) string {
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

type jsRegexAtom struct {
	key     string
	quant   byte
	bounded bool
	group   bool
	body    string
	look    bool
}

func hasAmbiguousAdjacentRegexQuantifiers(pat string) bool {
	return hasAmbiguousAdjacentRegexQuantifiersStrand(pat, false)
}

// hasAmbiguousAdjacentRegexQuantifiersStrand carries whether a division a pair
// in this sequence divides can be stranded by what follows the sequence: false
// for a top-level branch that ends on the pair itself, and for a group body
// whatever the outer sequence puts after the group.
func hasAmbiguousAdjacentRegexQuantifiersStrand(pat string, strandAfter bool) bool {
	for _, branch := range splitTopLevelRegexBranches(pat) {
		if hasAmbiguousAdjacentRegexQuantifiersInSeq(branch, strandAfter || jsRegexEndsInDollarAnchor(branch)) {
			return true
		}
		atoms := jsRegexAtoms(branch)
		for k, a := range atoms {
			if !a.group {
				continue
			}
			strand := jsRegexSeqHasMandatoryFollower(atoms, k+1) ||
				k == len(atoms)-1 && jsRegexEndsInDollarAnchor(branch)
			if hasAmbiguousAdjacentRegexQuantifiersStrand(a.body, strand) {
				return true
			}
		}
	}
	return false
}

// jsRegexEndsInDollarAnchor reports a branch whose last character is an
// unescaped `$`. The atom parser carries the anchor as a plain mandatory atom,
// so a pair at the top level already sees it; this covers the body-level call,
// where the anchor sits outside the body the pair lives in.
func jsRegexEndsInDollarAnchor(branch string) bool {
	return strings.HasSuffix(branch, "$") && !isEscaped(branch, len(branch)-1)
}

// jsRegexRun is the run of input one atom hands its neighbour: the alphabet it
// consumes, named the way regexAtomKey names alphabets, how often it may consume
// it, and whether that repeat carries a finite ceiling.
type jsRegexRun struct {
	key     string
	quant   byte
	bounded bool
}

// hasAmbiguousAdjacentRegexQuantifiersInSeq reports two unbounded repeats over an
// intersecting alphabet sitting next to each other with nothing mandatory between
// them. The pair is read off the runs the atoms start and end with, so a repeat
// one grouping over is still a neighbour: `(.*)?` next to `[^\s;]+` competes with
// it for the same characters even though the `*` sits inside the group.
//
// The left run has to name a bounded alphabet, and neither repeat may carry a
// finite ceiling. A `.` matches everything, so a repeat that ends in one is not a
// run to divide — `X*.*` is every ordinary regex's tail — and the run-split report
// draws the same line; a ceilinged repeat can only give back so much, so
// `\d{4}\d{2}` divides its digits one way however the match fails.
func hasAmbiguousAdjacentRegexQuantifiersInSeq(pat string, strandAfter bool) bool {
	atoms := jsRegexAtoms(pat)
	for i, a := range atoms {
		run, ok := jsRegexTailRun(a, 0)
		if !ok || run.bounded || run.key == regexAtomKey(".") {
			continue
		}
		for j := i + 1; j < len(atoms); j++ {
			b := atoms[j]
			if next, ok := jsRegexHeadRun(b, 0); ok && !next.bounded && regexAtomsOverlap(run.key, next.key) {
				// The division is only worth retrying when the match can fail
				// after it: a mandatory atom after the neighbour strands every
				// division the engine tries. A pair the sequence ends on always
				// has a division that completes the match, so `\w+\s*\w+` alone
				// stays linear and only `\w+\s*\w+;` divides under failure.
				// The enclosing sequence can strand the division too: a group
				// body whose group is followed by a mandatory atom divides
				// under failure even though the body itself ends on the pair.
				if strandAfter || jsRegexSeqHasMandatoryFollower(atoms, j+1) {
					return true
				}
			}
			if b.group || b.look || !(b.quant == '*' || b.quant == '?') {
				break // a group boundary, or mandatory material, pins the division
			}
		}
	}
	return false
}

// jsRegexSeqHasMandatoryFollower reports a mandatory atom at or after index i: one
// the match cannot skip. It is what makes a divided run strand — with nothing
// mandatory after the second repeat, some division always completes the match
// and the retry cost stays linear.
func jsRegexSeqHasMandatoryFollower(atoms []jsRegexAtom, from int) bool {
	for _, b := range atoms[from:] {
		if b.look {
			return true // a lookaround can fail without consuming, stranding the division
		}
		if b.quant != '*' && b.quant != '?' {
			return true
		}
	}
	return false
}

// jsRegexHeadRun returns the run an atom starts with, reading through a plain
// grouping the way the shared analysis does. A branch-selecting group keeps its
// runs to itself.
func jsRegexHeadRun(a jsRegexAtom, depth int) (jsRegexRun, bool) {
	if !a.group {
		return jsRegexRun{key: a.key, quant: a.quant, bounded: a.bounded}, isBacktrackingRepeat(a.quant)
	}
	if a.look || depth > jsRegexAtomDepth {
		return jsRegexRun{}, false
	}
	atoms, ok := jsRegexSingleBranchAtoms(a.body)
	if !ok {
		return jsRegexRun{}, false
	}
	for _, b := range atoms {
		if run, ok := jsRegexHeadRun(b, depth+1); ok {
			return run, true
		}
		if b.quant != '*' && b.quant != '?' {
			return jsRegexRun{}, false
		}
	}
	return jsRegexRun{}, false
}

// jsRegexTailRun is jsRegexHeadRun read from the other end: the run an atom ends
// with. It is what lets `[^\s;]+` inside `([^\/\s]+\/[^\s;]+)` be seen as the run
// the following `(.*)?` competes with.
func jsRegexTailRun(a jsRegexAtom, depth int) (jsRegexRun, bool) {
	if !a.group {
		return jsRegexRun{key: a.key, quant: a.quant, bounded: a.bounded}, isBacktrackingRepeat(a.quant)
	}
	if a.look || depth > jsRegexAtomDepth {
		return jsRegexRun{}, false
	}
	atoms, ok := jsRegexSingleBranchAtoms(a.body)
	if !ok {
		return jsRegexRun{}, false
	}
	for i := len(atoms) - 1; i >= 0; i-- {
		if run, ok := jsRegexTailRun(atoms[i], depth+1); ok {
			return run, true
		}
		if atoms[i].quant != '*' && atoms[i].quant != '?' {
			return jsRegexRun{}, false
		}
	}
	return jsRegexRun{}, false
}

// jsRegexSingleBranchAtoms returns the atoms of a group body that is one
// alternation branch. A body that selects between branches reports false: which
// branch runs is the run-split report's business, and it already declines to read
// a run out of a group head.
func jsRegexSingleBranchAtoms(body string) ([]jsRegexAtom, bool) {
	branches := splitTopLevelRegexBranches(body)
	if len(branches) != 1 {
		return nil, false
	}
	return jsRegexAtoms(branches[0]), true
}

// jsRegexAtomDepth bounds how far a run is read through nestings of plain groups.
const jsRegexAtomDepth = 8

func jsRegexAtoms(pat string) []jsRegexAtom {
	var out []jsRegexAtom
	for i := 0; i < len(pat); {
		if isEscaped(pat, i) {
			i++
			continue
		}
		switch pat[i] {
		case '^', '$':
			i++
			continue
		case '|':
			i++
			continue
		case '[':
			end := regexCharClassEnd(pat, i)
			if end <= i {
				i++
				continue
			}
			key := regexAtomKey(pat[i : end+1])
			quant, next, bounded := jsRegexQuantifier(pat, end+1)
			out = append(out, jsRegexAtom{key: key, quant: quant, bounded: bounded})
			i = next
			continue
		case '(':
			end := regexGroupEnd(pat, i)
			if end <= i {
				i++
				continue
			}
			quant, next, bounded := jsRegexQuantifier(pat, end+1)
			body, look := jsRegexGroupBody(pat[i+1 : end])
			out = append(out, jsRegexAtom{key: "group", quant: quant, bounded: bounded, group: true, body: body, look: look})
			i = next
			continue
		case '\\':
			if i+1 >= len(pat) {
				i++
				continue
			}
			key := regexAtomKey(pat[i : i+2])
			quant, next, bounded := jsRegexQuantifier(pat, i+2)
			out = append(out, jsRegexAtom{key: key, quant: quant, bounded: bounded})
			i = next
			continue
		default:
			// A `.` stays an atom: it is the alphabet every other run intersects,
			// and an adjacency that turns on it (`[^\s;]+` beside `(.*)?`) is
			// invisible if the any-character key never reaches the pair.
			if pat[i] != '.' && strings.ContainsRune("*+?{}]", rune(pat[i])) {
				i++
				continue
			}
			key := regexAtomKey(pat[i : i+1])
			quant, next, bounded := jsRegexQuantifier(pat, i+1)
			out = append(out, jsRegexAtom{key: key, quant: quant, bounded: bounded})
			i = next
		}
	}
	return out
}

func splitTopLevelRegexBranches(pat string) []string {
	var out []string
	start := 0
	depth := 0
	inClass := false
	for i := 0; i < len(pat); i++ {
		if isEscaped(pat, i) {
			continue
		}
		switch pat[i] {
		case '[':
			if !inClass {
				inClass = true
			}
		case ']':
			inClass = false
		case '(':
			if !inClass {
				depth++
			}
		case ')':
			if !inClass && depth > 0 {
				depth--
			}
		case '|':
			if !inClass && depth == 0 {
				out = append(out, pat[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, pat[start:])
	return out
}

// jsRegexGroupBody strips a group's leading construct marker, reporting whether the
// group is a lookaround — one that matches without consuming input.
func jsRegexGroupBody(inner string) (string, bool) {
	switch {
	case strings.HasPrefix(inner, "?:"):
		return inner[2:], false
	case strings.HasPrefix(inner, "?="), strings.HasPrefix(inner, "?!"):
		return inner[2:], true
	case strings.HasPrefix(inner, "?<="), strings.HasPrefix(inner, "?<!"):
		return inner[3:], true
	case strings.HasPrefix(inner, "?<"):
		if close := strings.IndexByte(inner, '>'); close >= 0 {
			return inner[close+1:], false
		}
	}
	return inner, false
}

func regexCharClassEnd(pat string, start int) int {
	for i := start + 1; i < len(pat); i++ {
		if pat[i] == ']' && !isEscaped(pat, i) {
			return i
		}
	}
	return -1
}

func regexGroupEnd(pat string, start int) int {
	depth := 0
	inClass := false
	for i := start; i < len(pat); i++ {
		if isEscaped(pat, i) {
			continue
		}
		switch pat[i] {
		case '[':
			if !inClass {
				inClass = true
			}
		case ']':
			inClass = false
		case '(':
			if !inClass {
				depth++
			}
		case ')':
			if !inClass {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

func jsRegexQuantifier(pat string, start int) (byte, int, bool) {
	if start >= len(pat) {
		return 0, start, false
	}
	switch pat[start] {
	case '*', '+', '?':
		return pat[start], start + 1, false
	case '{':
		end := strings.IndexByte(pat[start:], '}')
		if end < 0 {
			return 0, start, false
		}
		body := strings.ReplaceAll(strings.TrimSpace(pat[start+1:start+end]), " ", "")
		next := start + end + 1
		switch body {
		case "1":
			return 0, next, false
		case "0,1":
			return '?', next, false
		default:
			// `{3}` and `{2,5}` can only give back so much; `{2,}` has no ceiling.
			return '*', next, !strings.HasSuffix(body, ",")
		}
	default:
		return 0, start, false
	}
}

func isBacktrackingRepeat(q byte) bool {
	return q == '*' || q == '+'
}

func regexAtomKey(atom string) string {
	switch atom {
	case "\\d", "[0-9]", "[\\d]":
		return "digit"
	case ".":
		return "any"
	}
	return atom
}

func regexAtomsOverlap(a, b string) bool {
	return a == b || a == "any" || b == "any"
}

func jsPrototypeNameGuard(pattern string) bool {
	return strings.Contains(pattern, "__proto__") &&
		strings.Contains(pattern, "prototype") &&
		strings.Contains(pattern, "constructor")
}

func jsContextCompact(raw string) string {
	s := strings.Join(strings.Fields(strings.TrimSpace(raw)), "")
	if len(s) > 160 {
		return ""
	}
	return s
}

func (c *jsConv) imports(root *tree_sitter.Node) []nir.Import {
	var out []nir.Import
	var walk func(n *tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		switch c.kind(n) {
		case "import_statement":
			// import x from 'm'  /  import {a,b} from 'm'  /  import * as x from 'm'
			src := c.text(c.field(n, "source"))
			// normalize the specifier to the module key the lowering registers (the same path
			// resolution require() uses) — otherwise a relative ES import never resolves.
			mod := c.resolveRequire(strings.Trim(src, "'\"`"))
			clause := c.field(n, "import_clause")
			if clause == nil {
				for _, ch := range c.namedChildren(n) {
					if c.kind(ch) == "import_clause" {
						clause = ch
						break
					}
				}
			}
			if clause == nil {
				clause = n
			}
			for _, ch := range c.namedChildren(clause) {
				switch c.kind(ch) {
				case "identifier": // default import
					out = append(out, nir.Import{Local: c.text(ch), Module: mod, IsModule: true})
				case "namespace_import":
					if id := c.lastIdent(ch); id != nil {
						out = append(out, nir.Import{Local: c.text(id), Module: mod, IsModule: true})
					}
				case "named_imports":
					for _, spec := range c.namedChildren(ch) {
						if c.kind(spec) == "import_specifier" {
							name := c.text(orSelf(c.field(spec, "name"), spec))
							alias := c.field(spec, "alias")
							local := name
							if alias != nil {
								local = c.text(alias)
							}
							out = append(out, nir.Import{Local: local, Module: mod, Symbol: name})
						}
					}
				}
			}
		case "variable_declarator":
			// const x = require('m')
			// const x = require('m').member
			val := c.field(n, "value")
			requireCall := val
			member := ""
			if val != nil && c.kind(val) == "member_expression" {
				requireCall = c.field(val, "object")
				member = c.text(c.field(val, "property"))
			}
			if requireCall != nil && c.kind(requireCall) == "call_expression" {
				fn := c.field(requireCall, "function")
				if fn != nil && c.text(fn) == "require" {
					if args := c.field(requireCall, "arguments"); args != nil {
						for _, a := range c.namedChildren(args) {
							if c.kind(a) == "string" {
								mod := c.resolveRequire(strings.Trim(c.text(a), "'\"`"))
								name := c.field(n, "name")
								if name != nil && c.kind(name) == "identifier" {
									if member != "" {
										out = append(out, nir.Import{Local: c.text(name), Module: mod, Symbol: member})
									} else {
										out = append(out, nir.Import{Local: c.text(name), Module: mod, IsModule: true})
									}
								}
							}
						}
					}
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

func (c *jsConv) blockChildren(n *tree_sitter.Node) []nir.Stmt {
	var out []nir.Stmt
	for _, st := range c.namedChildren(n) {
		out = append(out, c.stmt(st)...)
	}
	return out
}

func (c *jsConv) stmt(n *tree_sitter.Node) []nir.Stmt {
	L := c.loc(n)
	switch c.kind(n) {
	case "function_declaration", "generator_function_declaration", "method_definition":
		name := c.text(c.field(n, "name"))
		exported := c.exported[name]
		params := c.exportedFuncParams(n, exported, c.funcParams(n))
		paramTypes := c.funcParamTypes(n)
		body := c.funcBody(n)
		// a TypeScript constructor parameter property runs `this.<name> = <name>` before
		// the body; emit that store like the hand-written one (see paramPropertyStores).
		if pre := c.paramPropertyStores(n); len(pre) > 0 {
			body = append(pre, body...)
		}
		decorators := c.jsDecoratorTokens(n)
		out := []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: body, Loc: L, ContextTokens: c.jsFunctionContext(name, n), Decorators: decorators, ParamEntries: c.jsParamEntries(name, params, decorators), Exported: exported}}
		// A factory function returns its API as an object literal of shorthand
		// methods, e.g. `function Email(opts){ return { async send(p){…} } }`.
		// c.expr's object case lowers only pairs, so those method bodies are dead
		// code unless the same walk the object-valued declaration paths already use
		// runs here too.
		return append(out, c.returnedObjectMethodFuncDefs(n, exported)...)
	case "class_declaration", "abstract_class_declaration":
		return []nir.Stmt{nir.ClassDef{Name: c.text(c.field(n, "name")), Body: c.body(c.field(n, "body")), Loc: L}}
	case "field_definition", "public_field_definition":
		// a class field whose value is an object literal of methods, e.g.
		// `static events = { paste(event){ … } }` (input-handler maps, the common
		// "handler dictionary" pattern). Lower each method so its body is analyzed —
		// otherwise the whole object, and any source→sink flow inside it, is dead code.
		val := c.field(n, "value")
		if val == nil {
			for _, ch := range namedChildren(n) {
				if c.kind(ch) == "object" || c.isJsFuncNode(ch) {
					val = ch
					break
				}
			}
		}
		// a class field whose value is a function, e.g. `run = (cmd) => { … }`
		// (the class-property arrow, how a method that must keep `this` bound is
		// written). The grammar gives it a field_definition rather than a
		// method_definition, so without this it is not a function definition at all
		// and the calls in its body never reach the graph.
		if c.isJsFuncNode(val) {
			name := c.keyName(c.field(n, "name"))
			exported := c.exported[name]
			params := c.exportedFuncParams(val, exported, c.funcParams(val))
			decorators := c.jsDecoratorTokens(n)
			return []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: c.funcParamTypes(val),
				Body: c.funcBody(val), Loc: L, ContextTokens: c.jsFunctionContext(name, val),
				Decorators: decorators, ParamEntries: c.jsParamEntries(name, params, decorators), Exported: exported}}
		}
		if val != nil && c.kind(val) == "object" {
			var out []nir.Stmt
			for _, pr := range namedChildren(val) {
				switch c.kind(pr) {
				case "method_definition":
					out = append(out, c.stmt(pr)...)
				case "pair":
					if v := c.field(pr, "value"); c.isJsFuncNode(v) {
						out = append(out, nir.FuncDef{Name: c.keyName(c.field(pr, "key")),
							Params: c.funcParams(v), ParamTypes: c.funcParamTypes(v),
							Body: c.funcBody(v), Loc: c.loc(pr)})
					}
				}
			}
			return out
		}
		return nil
	case "lexical_declaration", "variable_declaration":
		var out []nir.Stmt
		for _, d := range c.namedChildren(n) {
			if c.kind(d) == "variable_declarator" {
				name := c.field(d, "name")
				val := c.field(d, "value")
				if name != nil && c.kind(name) == "identifier" && (c.isJsFuncNode(val) || c.isFunctionLikeDeclarator(d)) {
					fnName := c.text(name)
					params := c.funcParams(val)
					paramTypes := c.funcParamTypes(val)
					if len(params) == 0 {
						params = c.paramsFromFunctionText(d)
					}
					params = c.exportedFuncParams(val, c.exported[fnName], params)
					body := c.funcBody(val)
					out = append(out, nir.FuncDef{Name: fnName, Params: params, ParamTypes: paramTypes, Body: body, Loc: L, ContextTokens: c.jsFunctionContext(fnName, val), ParamEntries: c.jsParamEntries(fnName, params, nil), Exported: c.exported[fnName]})
					continue
				}
				var v nir.Expr = nir.Const{Loc: L}
				if val != nil {
					v = c.expr(val)
				}
				if name != nil && c.kind(name) == "identifier" {
					out = append(out, nir.Assign{Targets: []string{c.text(name)}, Value: v, Decl: true})
					// `const handlers = {…} as/satisfies T`: the assertion wraps the
					// literal, so unwrap before the object test or its methods are
					// dead code.
					if obj := c.unwrapJsTransparentExpr(val); c.kind(obj) == "object" {
						out = append(out, c.objectMethodFuncDefs(obj, false)...)
					}
					if val != nil && c.kind(val) == "call_expression" {
						out = append(out, c.callArgObjectMethodFuncDefs(val)...)
					}
					if val != nil {
						out = append(out, c.classExpressionFuncDefs(val)...)
					}
				} else if targets := c.bindingNames(name); len(targets) > 0 {
					for _, target := range targets {
						out = append(out, nir.Assign{Targets: []string{target}, Value: v, Decl: true})
					}
				} else {
					out = append(out, nir.ExprStmt{Value: v})
				}
			}
		}
		return out
	case "expression_statement":
		kids := c.namedChildren(n)
		if len(kids) == 0 {
			return nil
		}
		return c.exprStmt(kids[0], L)
	case "return_statement":
		kids := c.namedChildren(n)
		if len(kids) > 0 {
			return []nir.Stmt{nir.Return{Value: c.expr(kids[0])}}
		}
		return []nir.Stmt{nir.Return{}}
	case "if_statement":
		// separate Then/Else branches so the join-merge keeps a value tainted on the live
		// path even when the other arm overwrites it, and a constant condition prunes.
		var cond nir.Expr
		cn := c.field(n, "condition")
		if cn != nil {
			cond = c.expr(cn)
		}
		thenBody := c.branchBody(c.field(n, "consequence"))
		out := make([]nir.Stmt, 0, 2)
		if jsRejectingCommandRegexGuard(c, cn) && jsBranchReturns(thenBody) {
			out = append(out, nir.ExprStmt{Value: nir.Call{
				Callee: nir.Name{ID: "analysis.javascript.command_argument_regex_guard", Loc: L},
				Path:   "analysis.javascript.command_argument_regex_guard",
				Method: "command_argument_regex_guard",
				Loc:    L,
			}})
		}
		out = append(out, nir.If{Cond: cond, Then: thenBody, Else: c.branchBody(c.field(n, "alternative"))})
		return out
	case "while_statement", "for_statement":
		var cond nir.Expr
		body := c.collectStatementBlocks(n)
		if cn := c.field(n, "condition"); cn != nil {
			if target, val, ok := c.jsAssignmentExpr(cn); ok {
				body = append([]nir.Stmt{nir.Assign{Targets: []string{target}, Value: val}}, body...)
			}
			cond = c.expr(cn)
		}
		return []nir.Stmt{nir.Loop{Cond: cond, Body: body}}
	case "for_in_statement":
		loop := nir.Loop{Body: c.collectStatementBlocks(n)}
		if right := c.field(n, "right"); right != nil {
			loop.Iter = c.expr(right)
		}
		if left := c.field(n, "left"); left != nil {
			loop.Vars = c.bindingNames(left)
		}
		return []nir.Stmt{loop}
	case "switch_statement":
		return []nir.Stmt{c.switchStmt(n)}
	case "try_statement":
		return []nir.Stmt{c.tryStmt(n, L)}
	case "statement_block":
		return []nir.Stmt{nir.Block{Stmts: c.collectStatementBlocks(n)}}
	case "export_statement":
		// unwrap `export [default] <decl>` / `export async function …` so the
		// declaration inside is analyzed (Next.js route handlers are all exports).
		var out []nir.Stmt
		for _, ch := range c.namedChildren(n) {
			if c.kind(ch) == "call_expression" {
				out = append(out, c.exprStmt(ch, L)...)
				continue
			}
			// `export default {…} as RouteHandlers` / `… satisfies T` wraps the
			// literal in an assertion node, so unwrap before the object test or the
			// handler object's methods never reach the graph.
			if obj := c.unwrapJsTransparentExpr(ch); c.kind(obj) == "object" {
				out = append(out, c.objectMethodFuncDefs(obj, true)...)
				continue
			}
			if c.isJsFuncNode(ch) {
				name := c.text(c.field(ch, "name"))
				if name == "" {
					name = "__default_export__"
				}
				params := c.funcParams(ch)
				paramTypes := c.funcParamTypes(ch)
				if len(params) == 0 {
					params = c.paramsFromFunctionText(n)
				}
				params = c.exportedFuncParams(ch, true, params)
				out = append(out, nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: c.funcBody(ch), Loc: L, ContextTokens: c.jsFunctionContext(name, ch), Exported: true})
				continue
			}
			out = append(out, c.stmt(ch)...)
		}
		return out
	}
	return nil
}

func (c *jsConv) jsAssignmentExpr(n *tree_sitter.Node) (string, nir.Expr, bool) {
	for n != nil && isJsTransparentExpr(c.kind(n)) {
		kids := c.namedChildren(n)
		if len(kids) == 0 {
			return "", nil, false
		}
		n = kids[0]
	}
	if n == nil || c.kind(n) != "assignment_expression" {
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

func jsBranchReturns(stmts []nir.Stmt) bool {
	for _, st := range stmts {
		switch v := st.(type) {
		case nir.Return:
			return true
		case nir.Block:
			if jsBranchReturns(v.Stmts) {
				return true
			}
		}
	}
	return false
}

func jsRejectingCommandRegexGuard(c *jsConv, n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	if c.kind(n) == "parenthesized_expression" {
		kids := c.namedChildren(n)
		if len(kids) == 1 {
			return jsRejectingCommandRegexGuard(c, kids[0])
		}
	}
	if c.kind(n) == "binary_expression" {
		text := c.text(c.field(n, "operator"))
		if text == "||" || text == "&&" {
			return jsRejectingCommandRegexGuard(c, c.field(n, "left")) ||
				jsRejectingCommandRegexGuard(c, c.field(n, "right"))
		}
	}
	if c.kind(n) != "call_expression" {
		return false
	}
	fn := c.field(n, "function")
	if fn == nil || c.kind(fn) != "member_expression" || c.text(c.field(fn, "property")) != "test" {
		return false
	}
	if args := c.field(n, "arguments"); args == nil || len(c.namedChildren(args)) == 0 {
		return false
	}
	return safeJSCommandRejectRegex(c.text(c.field(fn, "object")))
}

func safeJSCommandRejectRegex(lit string) bool {
	inner := jsRegexPattern(lit)
	if inner == "" {
		return false
	}
	start := strings.Index(inner, "[")
	end := strings.LastIndex(inner, "]")
	if start < 0 || end <= start+1 {
		return false
	}
	body := inner[start+1 : end]
	if strings.HasPrefix(body, "^") {
		return false
	}
	for _, required := range []rune{'`', '$', '&', ';', '|'} {
		if !strings.ContainsRune(body, required) {
			return false
		}
	}
	return true
}

// callArgObjectMethodFuncDefs lowers methods defined inside object literals that are
// passed straight to a call, e.g. `$.extend(defaults, {opts: {onCellHtmlData() {…}}})`.
// Handing a config object to a call is ordinary JS, but only object literals bound to
// a variable are otherwise scanned, so these methods contribute no function at all and
// anything keyed on the method name can never match. objectMethodFuncDefs already
// recurses through nested pairs, and ignores arguments that are not object literals.
func (c *jsConv) callArgObjectMethodFuncDefs(call *tree_sitter.Node) []nir.Stmt {
	args := c.field(call, "arguments")
	if args == nil {
		return nil
	}
	var out []nir.Stmt
	for _, a := range c.namedChildren(args) {
		out = append(out, c.objectMethodFuncDefs(a, false)...)
	}
	return out
}

func (c *jsConv) objectMethodFuncDefs(obj *tree_sitter.Node, exported bool) []nir.Stmt {
	if obj == nil || c.kind(obj) != "object" {
		return nil
	}
	var out []nir.Stmt
	for _, pr := range c.namedChildren(obj) {
		switch c.kind(pr) {
		case "method_definition":
			name := c.text(c.field(pr, "name"))
			params := c.exportedFuncParams(pr, exported, c.funcParams(pr))
			out = append(out, nir.FuncDef{Name: name, Params: params,
				ParamTypes: c.funcParamTypes(pr), Body: c.funcBody(pr), Loc: c.loc(pr), ContextTokens: c.jsFunctionContext(name, pr), ParamEntries: c.jsParamEntries(name, params, nil), Exported: exported})
			out = append(out, c.returnedObjectMethodFuncDefs(pr, exported)...)
		case "pair":
			v := c.field(pr, "value")
			if c.isJsFuncNode(v) {
				name := c.keyName(c.field(pr, "key"))
				params := c.funcParams(v)
				paramTypes := c.funcParamTypes(v)
				if len(params) == 0 {
					params = c.paramsFromFunctionText(pr)
				}
				params = c.exportedFuncParams(v, exported, params)
				out = append(out, nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes,
					Body: c.funcBody(v), Loc: c.loc(pr), ContextTokens: c.jsFunctionContext(name, v), ParamEntries: c.jsParamEntries(name, params, nil), Exported: exported})
				out = append(out, c.returnedObjectMethodFuncDefs(v, exported)...)
			}
			out = append(out, c.objectMethodFuncDefs(v, exported)...)
		}
	}
	return out
}

func (c *jsConv) returnedObjectMethodFuncDefs(fn *tree_sitter.Node, exported bool) []nir.Stmt {
	body := c.field(fn, "body")
	if body == nil {
		for _, ch := range c.namedChildren(fn) {
			if c.kind(ch) == "statement_block" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return nil
	}
	var out []nir.Stmt
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		if c.kind(n) == "return_statement" {
			for _, ch := range c.namedChildren(n) {
				if c.kind(ch) == "object" {
					out = append(out, c.objectMethodFuncDefs(ch, exported)...)
				}
			}
			return
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(body)
	return out
}

func (c *jsConv) classExpressionFuncDefs(root *tree_sitter.Node) []nir.Stmt {
	var out []nir.Stmt
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "class", "class_declaration", "abstract_class_declaration":
			out = append(out, c.body(c.field(n, "body"))...)
			return
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

// resolveRequire normalizes a relative require/import specifier to the dotted,
// root-relative module key the lowering registers modules under (matching
// jsModuleKey). Bare specifiers (node_modules) are returned unchanged.
func (c *jsConv) resolveRequire(spec string) string {
	if !strings.HasPrefix(spec, ".") {
		return spec
	}
	p := filepath.Clean(filepath.Join(filepath.Dir(c.file), spec))
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json"} {
		p = strings.TrimSuffix(p, ext)
	}
	p = strings.TrimSuffix(p, string(filepath.Separator)+"index")
	return strings.ReplaceAll(p, string(filepath.Separator), ".")
}

func (c *jsConv) isJsFuncNode(n *tree_sitter.Node) bool {
	if n == nil {
		return false
	}
	switch c.kind(n) {
	case "function_expression", "arrow_function", "function", "generator_function":
		return true
	}
	return false
}

// isModuleExports reports whether a member_expression is `module.exports`.
func (c *jsConv) isModuleExports(n *tree_sitter.Node) bool {
	return n != nil && c.kind(n) == "member_expression" &&
		c.text(c.field(n, "object")) == "module" && c.text(c.field(n, "property")) == "exports"
}

// exportFuncName returns the exported function name for `exports.NAME` or
// `module.exports.NAME` member targets ("" if it is neither).
// memberRootIdent returns the root identifier of a member chain (the object at the base
// of `A.b.c`), or "". Used to tie a prototype/static method back to an exported
// constructor/class.
func (c *jsConv) memberRootIdent(m *tree_sitter.Node) string {
	for m != nil && c.kind(m) == "member_expression" {
		m = c.field(m, "object")
	}
	if m != nil && c.kind(m) == "identifier" {
		return c.text(m)
	}
	return ""
}

func (c *jsConv) exportFuncName(left *tree_sitter.Node) string {
	obj := c.field(left, "object")
	name := c.text(c.field(left, "property"))
	if obj == nil || name == "" {
		return ""
	}
	if c.kind(obj) == "identifier" && c.text(obj) == "exports" {
		return name
	}
	if c.isModuleExports(obj) {
		return name
	}
	return ""
}

// scanNamespaces walks the statements that run at module load — the module top level, the
// branches of its ifs, and the bodies of the IIFEs a module wraps itself in — and records
// the namespaces it builds there: the dotted paths assigned an object literal (`var Ns = {}`,
// `Ns = Ns || {}`, `Ns.Sub = {}`), and the function expressions a member assignment on such a
// path attaches (`Ns.fn = function …`), keyed by the RHS node's start byte so exprStmt can
// register them as function definitions. Only load-time statements count: a member store
// inside a function body writes some runtime object, not the module's namespace surface, and
// keeps the plain-write lowering it has always had.
func (c *jsConv) scanNamespaces(root *tree_sitter.Node) {
	c.namespacePaths = map[string]bool{}
	c.namespaceFuncSites = map[uint]bool{}
	for _, st := range c.namedChildren(root) {
		c.scanNamespaceStmt(st)
	}
}

func (c *jsConv) scanNamespaceStmt(n *tree_sitter.Node) {
	switch c.kind(n) {
	case "expression_statement":
		for _, k := range c.namedChildren(n) {
			c.scanNamespaceExpr(k)
		}
	case "statement_block":
		for _, k := range c.namedChildren(n) {
			c.scanNamespaceStmt(k)
		}
	case "if_statement":
		c.scanNamespaceBranch(c.field(n, "consequence"))
		c.scanNamespaceBranch(c.field(n, "alternative"))
	case "lexical_declaration", "variable_declaration":
		for _, d := range c.namedChildren(n) {
			if c.kind(d) != "variable_declarator" {
				continue
			}
			if name := c.field(d, "name"); name != nil && c.kind(name) == "identifier" &&
				c.namespaceObjectInit(c.field(d, "value")) {
				c.namespacePaths[c.text(name)] = true
			}
		}
	}
}

// scanNamespaceBranch flattens one if-branch the way branchBody does (a block, an else_clause
// wrapper, or a brace-less statement) so a guarded prologue —
// `if (typeof Ns === 'undefined') { Ns = {} }` — counts as building the namespace.
func (c *jsConv) scanNamespaceBranch(n *tree_sitter.Node) {
	if n == nil {
		return
	}
	switch c.kind(n) {
	case "statement_block":
		for _, k := range c.namedChildren(n) {
			c.scanNamespaceStmt(k)
		}
	case "else_clause":
		for _, k := range c.namedChildren(n) {
			c.scanNamespaceBranch(k)
		}
	default:
		c.scanNamespaceStmt(n)
	}
}

func (c *jsConv) scanNamespaceExpr(n *tree_sitter.Node) {
	switch c.kind(n) {
	case "parenthesized_expression":
		for _, k := range c.namedChildren(n) {
			c.scanNamespaceExpr(k)
		}
	case "unary_expression":
		if arg := c.unaryArg(n); arg != nil {
			c.scanNamespaceExpr(arg)
		}
	case "call_expression":
		// a module wrapped in an IIFE runs the wrapped statements at load, so the IIFE's
		// body is module-level for namespace purposes
		if fn := c.namespaceIIFEFunc(n); fn != nil {
			if body := c.iifeBody(fn); body != nil {
				for _, k := range c.namedChildren(body) {
					c.scanNamespaceStmt(k)
				}
			}
		}
	case "assignment_expression":
		c.scanNamespaceAssign(n)
	}
}

// namespaceIIFEFunc returns the function node an IIFE call invokes, unwrapping the same
// parenthesized-expression chain iife does, or nil when the call invokes anything else.
func (c *jsConv) namespaceIIFEFunc(call *tree_sitter.Node) *tree_sitter.Node {
	fn := c.field(call, "function")
	if fn != nil && c.kind(fn) == "parenthesized_expression" {
		if kids := c.namedChildren(fn); len(kids) > 0 {
			fn = kids[0]
		}
	}
	if c.isJsFuncNode(fn) {
		return fn
	}
	return nil
}

// iifeBody returns a function node's statement_block body wherever the grammar put it —
// the body field, or the first statement_block child (funcBody's lookup, without lowering).
func (c *jsConv) iifeBody(fn *tree_sitter.Node) *tree_sitter.Node {
	if body := c.field(fn, "body"); body != nil {
		return body
	}
	for _, ch := range c.namedChildren(fn) {
		if c.kind(ch) == "statement_block" {
			return ch
		}
	}
	return nil
}

func (c *jsConv) scanNamespaceAssign(assign *tree_sitter.Node) {
	target := c.unwrapJsTransparentExpr(c.field(assign, "left"))
	rhs := c.field(assign, "right")
	if target == nil || rhs == nil {
		return
	}
	switch c.kind(target) {
	case "assignment_expression": // `a = b = …` binds rightward first
		c.scanNamespaceAssign(target)
		return
	case "identifier", "member_expression":
	default:
		return
	}
	if c.namespaceObjectInit(rhs) {
		c.namespacePaths[c.dotted(target)] = true
		return
	}
	// `Ns.fn = function …` attaches a helper to a namespace the module built (the DIRECT
	// parent path was assigned an object literal), so exprStmt registers the body.
	if c.isJsFuncNode(rhs) {
		if p := c.dotted(target); strings.Count(p, ".") > 0 {
			if i := strings.LastIndex(p, "."); c.namespacePaths[p[:i]] {
				c.namespaceFuncSites[rhs.StartByte()] = true
			}
		}
	}
}

// namespaceObjectInit reports whether an initialiser builds a namespace object: an EMPTY
// object literal, or a default/guard around one (`Ns || {}`, `Ns ?? {}`, `cond ? Ns : {}`).
// Empty is the whole test: `{}` says "an object whose members all arrive later, by member
// assignment", which is what a namespace is, while a populated literal (`X.prototype =
// {method: function …}`) describes a complete record whose members are already in place —
// registering the member assignments a library layers onto such a record (jQuery.fn) would
// resolve every application `.load()`/`.index()` into the library's internals.
func (c *jsConv) namespaceObjectInit(v *tree_sitter.Node) bool {
	v = c.unwrapJsTransparentExpr(v)
	if v == nil {
		return false
	}
	switch c.kind(v) {
	case "object":
		return len(c.namedChildren(v)) == 0
	case "binary_expression":
		switch c.text(c.field(v, "operator")) {
		case "||", "&&", "??":
			return c.namespaceObjectInit(c.field(v, "left")) || c.namespaceObjectInit(c.field(v, "right"))
		}
	case "ternary_expression":
		return c.namespaceObjectInit(c.field(v, "consequence")) || c.namespaceObjectInit(c.field(v, "alternative"))
	case "assignment_expression":
		return c.namespaceObjectInit(c.field(v, "right"))
	}
	return false
}

func (c *jsConv) exprStmt(inner *tree_sitter.Node, L string) []nir.Stmt {
	switch c.kind(inner) {
	case "parenthesized_expression":
		if kids := c.namedChildren(inner); len(kids) > 0 && c.kind(kids[0]) == "call_expression" {
			if body := c.iife(kids[0], L); len(body) > 0 {
				return body
			}
		}
		return []nir.Stmt{nir.ExprStmt{Value: c.expr(inner)}}
	case "call_expression":
		if body := c.iife(inner, L); len(body) > 0 {
			return body
		}
		return append([]nir.Stmt{nir.ExprStmt{Value: c.expr(inner)}}, c.callArgObjectMethodFuncDefs(inner)...)
	case "unary_expression":
		if arg := c.unaryArg(inner); arg != nil && c.kind(arg) == "call_expression" {
			if body := c.iife(arg, L); len(body) > 0 {
				return body
			}
		}
		return []nir.Stmt{nir.ExprStmt{Value: c.expr(inner)}}
	case "assignment_expression":
		left := c.field(inner, "left")
		rhs := c.field(inner, "right")
		// CommonJS function exports become named FuncDefs so cross-file calls
		// resolve: `exports.f = function…`, `module.exports.f = …`, and
		// `module.exports = { f: function… }`.
		if left != nil && c.isModuleExports(left) && c.isJsFuncNode(rhs) {
			name := c.text(c.field(rhs, "name"))
			if name == "" {
				name = "__default_export__"
			}
			params := c.funcParams(rhs)
			paramTypes := c.funcParamTypes(rhs)
			if len(params) == 0 {
				params = c.paramsFromFunctionText(inner)
			}
			params = c.exportedFuncParams(rhs, true, params)
			return []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: c.funcBody(rhs), Loc: L, ContextTokens: c.jsFunctionContext(name, rhs), ParamEntries: c.jsParamEntries(name, params, nil), Exported: true}}
		}
		if left != nil && c.kind(left) == "member_expression" && c.isJsFuncNode(rhs) {
			if name := c.exportFuncName(left); name != "" {
				params := c.funcParams(rhs)
				paramTypes := c.funcParamTypes(rhs)
				if len(params) == 0 {
					params = c.paramsFromFunctionText(inner)
				}
				params = c.exportedFuncParams(rhs, true, params)
				return []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: c.funcBody(rhs), Loc: L, ContextTokens: c.jsFunctionContext(name, rhs), ParamEntries: c.jsParamEntries(name, params, nil), Exported: true}}
			}
			// `Ctor.prototype.method = function` / `Ctor.method = function` on an EXPORTED
			// constructor/class. Always emit a FuncDef so the method is REGISTERED (calls to
			// it resolve → interprocedural taint flows through internal helpers). Mark it an
			// entry point (Exported) only if it's public by convention: a `_name` method is
			// internal and is reached by propagation from the public methods, not directly.
			if root := c.memberRootIdent(left); root != "" && c.exported[root] {
				name := c.text(c.field(left, "property"))
				if name != "" {
					params := c.funcParams(rhs)
					paramTypes := c.funcParamTypes(rhs)
					if len(params) == 0 {
						params = c.paramsFromFunctionText(inner)
					}
					exported := !strings.HasPrefix(name, "_")
					params = c.exportedFuncParams(rhs, exported, params)
					return []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: c.funcBody(rhs), Loc: L, ContextTokens: c.jsFunctionContext(name, rhs), ParamEntries: c.jsParamEntries(name, params, nil), Exported: exported}}
				}
			}
			// `Ns.fn = function …` — a member assignment attaching a helper to a namespace
			// object this module built (`var Ns = {}` / `Ns = Ns || {}` / `Ns.Sub = {}` at
			// load). Emit the FuncDef the exports and constructor spellings above already
			// emit for their forms, named by the property, so a dotted call `Ns.fn(x)` /
			// `Ns.Sub.fn(x)` resolves to the body; without it the call has no callee body
			// and the argument's taint terminates at the call site. scanNamespaces holds
			// the qualifying sites (a member store anywhere else writes some runtime
			// object and keeps the plain-write lowering it has always had).
			if c.namespaceFuncSites[rhs.StartByte()] {
				if name := c.text(c.field(left, "property")); name != "" {
					params := c.funcParams(rhs)
					paramTypes := c.funcParamTypes(rhs)
					if len(params) == 0 {
						params = c.paramsFromFunctionText(inner)
					}
					return []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: c.funcBody(rhs), Loc: L, ContextTokens: c.jsFunctionContext(name, rhs), ParamEntries: c.jsParamEntries(name, params, nil)}}
				}
			}
		}
		if left != nil && c.isModuleExports(left) && rhs != nil && c.kind(rhs) == "object" {
			out := c.objectMethodFuncDefs(rhs, true)
			if len(out) > 0 {
				return out
			}
		}
		// A plain name bound to a function value by an assignment statement rather than
		// by the name's own declaring initialiser: `let load; load = (id) => …` inside the
		// setter that wires it. Every other spelling of "this name names a function" above
		// and in the declarator case lowers to a FuncDef, and a call through the name
		// resolves to that body; this spelling left the call carrying only the local name,
		// so its arguments' taint stopped at the call site.
		if left != nil && c.kind(left) == "identifier" && c.isJsFuncNode(rhs) {
			name := c.text(left)
			params := c.funcParams(rhs)
			paramTypes := c.funcParamTypes(rhs)
			if len(params) == 0 {
				params = c.paramsFromFunctionText(inner)
			}
			return []nir.Stmt{nir.FuncDef{Name: name, Params: params, ParamTypes: paramTypes, Body: c.funcBody(rhs), Loc: L, ContextTokens: c.jsFunctionContext(name, rhs), ParamEntries: c.jsParamEntries(name, params, nil)}}
		}
		var prefix []nir.Stmt
		if rhs != nil && c.kind(rhs) == "assignment_expression" {
			prefix = append(prefix, c.exprStmt(rhs, L)...)
		}
		if target, val, ok := c.jsAssignmentExpr(inner); ok {
			return append(prefix, nir.Assign{Targets: []string{target}, Value: val})
		}
		if v, ok := c.jsSelfDefaultAssignmentValue(left, rhs); ok {
			right := c.expr(v)
			if left != nil && c.kind(left) == "member_expression" {
				p := c.dotted(left)
				right = c.markBrowserGlobalAssignmentParamEntries(left, right, L)
				return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: c.expr(left), Args: []nir.Expr{right}, Path: p, Method: "", Loc: L}}}
			}
			if left != nil && c.kind(left) == "subscript_expression" {
				base := c.field(left, "object")
				key := c.field(left, "index")
				right = c.markBrowserGlobalAssignmentParamEntries(left, right, L)
				return []nir.Stmt{
					nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{c.expr(key)}, Path: "__js_dynamic_property_write", Method: "", Loc: L}},
					nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{right}, Path: c.dotted(base), Method: "", Loc: L}},
				}
			}
		}
		right := c.expr(rhs)
		// member-property write (e.g. obj.prop = x): model as a path call so binding
		// mappings can reason about the assigned value.
		// Method is empty so it can never collide with method-name mappings.
		if left != nil && c.kind(left) == "member_expression" {
			p := c.dotted(left)
			right = c.markBrowserGlobalAssignmentParamEntries(left, right, L)
			return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: c.expr(left), Args: []nir.Expr{right}, Path: p, Method: "", Loc: L}}}
		}
		// subscript write (obj[key] = v): model as a write to the base's path so the
		// same path mappings fire as for a dotted member write.
		if left != nil && c.kind(left) == "subscript_expression" {
			base := c.field(left, "object")
			key := c.field(left, "index")
			right = c.markBrowserGlobalAssignmentParamEntries(left, right, L)
			return []nir.Stmt{
				// Preserve dynamic property-name flow separately from value flow.
				nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{c.expr(key)}, Path: "__js_dynamic_property_write", Method: "", Loc: L}},
				nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{right}, Path: c.dotted(base), Method: "", Loc: L}},
			}
		}
		// other assignment: still evaluate RHS for effect
		return append(prefix, nir.ExprStmt{Value: right})
	case "augmented_assignment_expression":
		left := c.field(inner, "left")
		right := c.expr(c.field(inner, "right"))
		if left != nil && c.kind(left) == "member_expression" {
			p := c.dotted(left)
			return []nir.Stmt{nir.ExprStmt{Value: nir.Call{Callee: c.expr(left), Args: []nir.Expr{right}, Path: p, Method: "", Loc: L}}}
		}
		if left != nil && c.kind(left) == "subscript_expression" {
			base := c.field(left, "object")
			key := c.field(left, "index")
			return []nir.Stmt{
				nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{c.expr(key)}, Path: "__js_dynamic_property_write", Method: "", Loc: L}},
				nir.ExprStmt{Value: nir.Call{Callee: c.expr(base), Args: []nir.Expr{right}, Path: c.dotted(base), Method: "", Loc: L}},
			}
		}
		if left != nil && c.kind(left) == "identifier" {
			return []nir.Stmt{nir.AugAssign{Target: c.text(left), Value: right, Loc: L}}
		}
		return []nir.Stmt{nir.ExprStmt{Value: right}}
	}
	return []nir.Stmt{nir.ExprStmt{Value: c.expr(inner)}}
}

// jsCallArgNodes lists a call's argument expressions. tree-sitter treats a comment
// as a named child of the argument list, so `import(/* @vite-ignore */ path)` and
// `exec(/* nosemgrep */ cmd)` would otherwise shift every argument one place to the
// right and a binding emitting at args[0] would label the comment instead of the
// value. Inline argument annotations are ordinary in bundler and linter directives,
// so the shift silently deletes the sink.
func (c *jsConv) jsCallArgNodes(call *tree_sitter.Node) []*tree_sitter.Node {
	args := c.field(call, "arguments")
	if args == nil {
		return nil
	}
	kids := c.namedChildren(args)
	out := make([]*tree_sitter.Node, 0, len(kids))
	for _, a := range kids {
		if a == nil || c.kind(a) == "comment" {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (c *jsConv) iife(call *tree_sitter.Node, L string) []nir.Stmt {
	fn := c.field(call, "function")
	if fn != nil && c.kind(fn) == "parenthesized_expression" {
		if kids := c.namedChildren(fn); len(kids) > 0 {
			fn = kids[0]
		}
	}
	if !c.isJsFuncNode(fn) {
		return nil
	}
	body := c.funcBody(fn)
	ps := c.funcParams(fn)
	var as []*tree_sitter.Node
	if args := c.field(call, "arguments"); args != nil {
		as = c.namedChildren(args)
	}
	for i, p := range ps {
		if i >= len(as) {
			break
		}
		body = append([]nir.Stmt{nir.Assign{Targets: []string{p}, Value: c.expr(as[i])}}, body...)
	}
	return body
}

func (c *jsConv) unaryArg(n *tree_sitter.Node) *tree_sitter.Node {
	if n == nil {
		return nil
	}
	if arg := c.field(n, "argument"); arg != nil {
		return arg
	}
	for _, ch := range c.namedChildren(n) {
		if c.kind(ch) != "comment" {
			return ch
		}
	}
	return nil
}

// branchBody flattens one if-branch body: a `{}` block, an else_clause wrapper, or a
// brace-less single statement / nested control statement.
func (c *jsConv) branchBody(n *tree_sitter.Node) []nir.Stmt {
	if n == nil {
		return nil
	}
	switch c.kind(n) {
	case "statement_block":
		return c.blockChildren(n)
	case "else_clause":
		var out []nir.Stmt
		for _, ch := range c.namedChildren(n) {
			out = append(out, c.branchBody(ch)...)
		}
		return out
	default:
		return c.stmt(n)
	}
}

// switchStmt lowers a switch into separate case branches with labels (consecutive
// fall-through labels merge into the next body), so a constant subject prunes to its arm.
func (c *jsConv) switchStmt(n *tree_sitter.Node) nir.Stmt {
	var cases [][]nir.Stmt
	var labels [][]nir.Expr
	var deflt []nir.Stmt
	var pending []nir.Expr
	if b := c.field(n, "body"); b != nil {
		for _, sc := range c.namedChildren(b) {
			switch c.kind(sc) {
			case "switch_case":
				lv := c.field(sc, "value")
				var stmts []nir.Stmt
				for _, ch := range c.namedChildren(sc) {
					if lv != nil && ch.StartByte() == lv.StartByte() {
						continue // the label expr, not a body statement
					}
					stmts = append(stmts, c.stmt(ch)...)
				}
				if lv != nil {
					pending = append(pending, c.expr(lv))
				}
				if len(stmts) > 0 {
					cases = append(cases, stmts)
					labels = append(labels, pending)
					pending = nil
				}
			case "switch_default":
				for _, ch := range c.namedChildren(sc) {
					deflt = append(deflt, c.stmt(ch)...)
				}
			}
		}
	}
	return nir.Switch{Subject: c.expr(c.field(n, "value")), Cases: cases, Labels: labels, Default: deflt}
}

// tryStmt lowers a try_statement into nir.Try's separate control regions, the way
// java.go's tryStmt and csharp.go's csTry already do: the guarded body, the catch
// body as a Handler (the lowering gives it its own try<b>.h<i> region), and the
// finalizer (which the lowering runs in the region the statement sits in, on every
// path out). Flattening the clauses into Body via collectStatementBlocks collapsed
// the try body and the exception handler into ONE control region, so no rule could
// tell a statement that runs only when the try body succeeded from one that runs on
// both paths — and the catch's statements flowed into the try's own exception node,
// an exception none of them can be caught by.
//
// Loc reaches the lowering as the exception node's location: a loc-less
// analysis.exception node is dropped by the presence matcher's same-file guard, so
// a binding could not pair a call with its try's containment.
//
// HandlerParams is deliberately left empty. The lowering binds a handler parameter
// to the try's exception node, which every guarded call's receiver, arguments and
// result flow into — a handler answering with `e.message` would carry the guarded
// body's taint out through the parameter. No shipped JavaScript rule consumes that
// fact, and the specs pinned on this frontend treat a handler that echoes an error
// message as silent, so the parameter stays unbound the way it was under the
// flattening until a rule asks for it.
func (c *jsConv) tryStmt(n *tree_sitter.Node, L string) nir.Try {
	tr := nir.Try{Loc: L}
	tr.Body = c.branchBody(c.field(n, "body"))
	if h := c.field(n, "handler"); h != nil {
		tr.Handlers = [][]nir.Stmt{c.branchBody(c.field(h, "body"))}
	}
	if f := c.field(n, "finalizer"); f != nil {
		tr.Finally = c.branchBody(c.field(f, "body"))
	}
	return tr
}

// collectStatementBlocks gathers statements from nested statement_blocks and
// clause bodies (flow-approximate).
func (c *jsConv) collectStatementBlocks(n *tree_sitter.Node) []nir.Stmt {
	var out []nir.Stmt
	// jsBodyHandled reports whether a body-position node is already collected by the walk
	// below (a `{}` block or a nested clause wrapper) — used to avoid double-lowering when
	// picking up brace-less bodies.
	jsBodyHandled := func(k string) bool {
		switch k {
		case "statement_block", "else_clause", "finally_clause", "catch_clause":
			return true
		}
		return false
	}
	var walk func(m *tree_sitter.Node)
	walk = func(m *tree_sitter.Node) {
		for _, ch := range children(m) {
			switch c.kind(ch) {
			case "statement_block":
				out = append(out, c.blockChildren(ch)...)
			case "else_clause", "finally_clause", "catch_clause":
				walk(ch)
			}
		}
		// brace-less single-statement bodies (`if (x) foo();` with no `{}`): the
		// consequence/body field points straight at the statement. The else branch is an
		// else_clause wrapper (walked above), so also lower its bare statement child.
		for _, f := range []string{"consequence", "body"} {
			if b := c.field(m, f); b != nil && !jsBodyHandled(c.kind(b)) {
				out = append(out, c.stmt(b)...)
			}
		}
		switch c.kind(m) {
		case "else_clause", "catch_clause", "finally_clause":
			for _, ch := range c.namedChildren(m) {
				if !jsBodyHandled(c.kind(ch)) {
					out = append(out, c.stmt(ch)...)
				}
			}
		}
	}
	if c.kind(n) == "statement_block" {
		return c.blockChildren(n)
	}
	walk(n)
	return out
}

func (c *jsConv) body(n *tree_sitter.Node) []nir.Stmt {
	if n == nil {
		return nil
	}
	// statement_block (function body) and class_body (members) are both lists of
	// statements/definitions — extract each (so class methods become FuncDefs).
	if c.kind(n) == "statement_block" || c.kind(n) == "class_body" {
		return c.blockChildren(n)
	}
	// expression-bodied arrow: treat as a return
	return []nir.Stmt{nir.Return{Value: c.expr(n)}}
}

// paramsFieldOf returns a function-like node's parameter list node, or nil when
// the node carries none (an expression-bodied arrow binds its single parameter
// in place, which jsConv.params reads off the node itself).
func (c *jsConv) paramsFieldOf(n *tree_sitter.Node) *tree_sitter.Node {
	params := c.field(n, "parameters")
	if params == nil {
		params = c.field(n, "parameter")
	}
	if params == nil {
		for _, ch := range children(n) {
			switch c.kind(ch) {
			case "formal_parameters", "parameters":
				params = ch
			}
			if params != nil {
				break
			}
		}
	}
	return params
}

func (c *jsConv) funcParams(n *tree_sitter.Node) []string {
	if n == nil {
		return nil
	}
	if out := c.params(c.paramsFieldOf(n)); len(out) > 0 {
		return out
	}
	return c.paramsFromFunctionText(n)
}

func (c *jsConv) funcParamTypes(n *tree_sitter.Node) map[string]string {
	if n == nil {
		return nil
	}
	params := c.paramsFieldOf(n)
	out := c.paramTypes(params)
	if len(out) == 0 {
		return jsParamTypesFromText(c.text(n))
	}
	return out
}

func (c *jsConv) funcBody(n *tree_sitter.Node) []nir.Stmt {
	if n == nil {
		return nil
	}
	body := c.field(n, "body")
	if body == nil {
		for _, ch := range c.namedChildren(n) {
			if c.kind(ch) == "statement_block" {
				body = ch
				break
			}
		}
	}
	out := c.body(body)
	if pre := c.defaultParamInits(n); len(pre) > 0 {
		out = append(pre, out...)
	}
	if pre := c.patternParamBindings(n); len(pre) > 0 {
		out = append(pre, out...)
	}
	return out
}

// defaultParamInits lowers the initializer each defaulted parameter carries:
// `generate(seed = new Uint8Array(32))` evaluates that initializer at entry, on
// the invocations that pass nothing for the slot, so it is code the function
// runs and belongs in the graph — the same nodes it would have lowered to had
// the author written the `if (seed === undefined) seed = new Uint8Array(32);`
// the signature abbreviates. Without it the initializer reaches no node at all,
// and a binding for the signature's call has nothing to attach to.
//
// The assignment sits behind a guard so the parameter KEEPS the value a caller
// does pass: the branch merge yields a value that is either the argument or the
// initializer, never the initializer alone. A destructuring pattern carrying a
// default (`{a, b} = {}`) names no single slot to bind, so it is left to
// patternParamBindings.
func (c *jsConv) defaultParamInits(fn *tree_sitter.Node) []nir.Stmt {
	params := c.paramsFieldOf(fn)
	if params == nil || c.kind(params) == "identifier" {
		return nil
	}
	var out []nir.Stmt
	for _, ch := range c.namedChildren(params) {
		pat, init := c.paramDefault(ch)
		if init == nil || pat == nil || c.kind(pat) != "identifier" {
			continue
		}
		name := c.text(pat)
		L := c.loc(init)
		out = append(out, nir.If{
			Cond: nir.BinOp{Op: "==", Left: nir.Name{ID: name, Loc: L}, Right: nir.Const{Value: "undefined", Loc: L}, Loc: L},
			Then: []nir.Stmt{nir.Assign{Targets: []string{name}, Value: c.expr(init), Loc: L}},
			Loc:  L,
		})
	}
	return out
}

// paramDefault returns the binding pattern and the initializer of a parameter
// that carries a default value. JavaScript spells the form `assignment_pattern`
// (left/right); TypeScript wraps it in `required_parameter`/`optional_parameter`
// (pattern/value). The initializer is nil when the parameter has no default.
func (c *jsConv) paramDefault(ch *tree_sitter.Node) (*tree_sitter.Node, *tree_sitter.Node) {
	switch c.kind(ch) {
	case "assignment_pattern":
		return c.field(ch, "left"), c.field(ch, "right")
	case "required_parameter", "optional_parameter":
		return c.field(ch, "pattern"), c.field(ch, "value")
	}
	return nil, nil
}

// patternParamBindings lowers the names a destructuring parameter introduces
// beyond its positional slot: each binds to the slot's value, the same reading
// the `const { a, b } = v` declaration lowering gives, so an argument passed at
// the pattern's position reaches every name the pattern binds.
func (c *jsConv) patternParamBindings(fn *tree_sitter.Node) []nir.Stmt {
	params := c.paramsFieldOf(fn)
	if params == nil || c.kind(params) == "identifier" {
		return nil
	}
	var out []nir.Stmt
	for _, ch := range c.namedChildren(params) {
		pat := c.paramPattern(ch)
		if pat == nil || (c.kind(pat) != "object_pattern" && c.kind(pat) != "array_pattern") {
			continue
		}
		slot, rest := c.patternSlot(pat)
		if len(rest) == 0 {
			continue
		}
		loc := c.loc(pat)
		out = append(out, nir.Assign{Targets: rest, Value: nir.Name{ID: slot, Loc: loc}, Decl: true, Loc: loc})
	}
	return out
}

// paramPropertyStores lowers the implicit member stores a TypeScript constructor parameter
// property makes: `constructor(private toolExecutor: Fn) {}` runs `this.toolExecutor =
// toolExecutor` before the body does. The store is what makes the property a real field the
// class's other methods see -- without it the parameter is a plain local, and the value a
// construction site passed for it exists nowhere on the object.
func (c *jsConv) paramPropertyStores(fn *tree_sitter.Node) []nir.Stmt {
	params := c.paramsFieldOf(fn)
	if params == nil {
		return nil
	}
	var out []nir.Stmt
	for _, ch := range c.namedChildren(params) {
		field := c.paramPropertyName(ch)
		if field == "" {
			continue
		}
		L := c.loc(ch)
		// the member-write lowering of `this.<field> = <field>` (see exprStmt): a path
		// call with no method, so the store is spelled exactly as a hand-written one.
		out = append(out, nir.ExprStmt{Value: nir.Call{
			Callee: nir.Attr{Base: nir.Name{ID: "this", Loc: L}, Attr: field, Path: "this." + field, Loc: L},
			Args:   []nir.Expr{nir.Name{ID: field, Loc: L}},
			Path:   "this." + field,
			Loc:    L,
		}})
	}
	return out
}

// paramPropertyName returns the property a constructor parameter declares when it is a
// TypeScript parameter property -- a parameter whose accessibility (`private`/`public`/
// `protected`) or `readonly` modifier makes it bind `this.<name> = <name>` on construction.
// "" when the parameter is a plain one. The modifiers precede the pattern in the grammar, and
// `readonly` is an anonymous token, so the prefix is read off the raw children.
func (c *jsConv) paramPropertyName(ch *tree_sitter.Node) string {
	switch c.kind(ch) {
	case "required_parameter", "optional_parameter":
	default:
		return ""
	}
	pat := c.field(ch, "pattern")
	if pat == nil || c.kind(pat) != "identifier" {
		return ""
	}
	for _, mod := range children(ch) {
		if sameTSNode(mod, pat) {
			return "" // the pattern ends the modifier prefix: none was present
		}
		switch c.kind(mod) {
		case "accessibility_modifier", "readonly":
			return c.text(pat)
		}
	}
	return ""
}

func (c *jsConv) exportedFuncParams(fn *tree_sitter.Node, exported bool, params []string) []string {
	if !exported || !c.functionUsesArguments(fn) {
		return params
	}
	for _, p := range params {
		if p == nir.JSArgumentsParam {
			return params
		}
	}
	out := append([]string{}, params...)
	return append(out, nir.JSArgumentsParam)
}

func (c *jsConv) functionUsesArguments(fn *tree_sitter.Node) bool {
	if fn == nil {
		return false
	}
	body := c.field(fn, "body")
	if body == nil {
		for _, ch := range c.namedChildren(fn) {
			if c.kind(ch) == "statement_block" {
				body = ch
				break
			}
		}
	}
	var walk func(*tree_sitter.Node) bool
	walk = func(n *tree_sitter.Node) bool {
		if n == nil {
			return false
		}
		if n != body && c.isJsFuncNode(n) {
			return false
		}
		if c.kind(n) == "identifier" && c.text(n) == "arguments" {
			return true
		}
		for _, ch := range c.namedChildren(n) {
			if walk(ch) {
				return true
			}
		}
		return false
	}
	return walk(body)
}

func (c *jsConv) jsFunctionContext(name string, n *tree_sitter.Node) []string {
	if n == nil {
		return nil
	}
	body := c.jsFuncBodyNode(n)
	if body == nil {
		return nil
	}
	bodyText := c.text(body)
	tokens := []string{
		"lang=javascript\x00name=" + name,
		"function_name:" + name,
		bodyText,
		strings.Join(strings.Fields(bodyText), ""),
	}
	tokens = append(tokens, c.jsStructuredContextTokens(body, c.defaultParamInitNodes(n)...)...)
	tokens = append(tokens, c.jsDelegatedContextTokens(name, c.funcParams(n), body)...)
	return tokens
}

// defaultParamInitNodes returns the initializer expression each defaulted
// parameter carries. jsFunctionContext reads the body alone by construction,
// and a signature's initializer is code the function runs on entry — the same
// code defaultParamInits lowers into its graph — so a binding naming what the
// function calls has to see it. The nodes are the initializer expressions
// themselves, never the parameter's pattern: a defaulted parameter is not a
// call the function makes, and reading it as one would let a binding mistake
// the signature's shape for its behaviour.
func (c *jsConv) defaultParamInitNodes(fn *tree_sitter.Node) []*tree_sitter.Node {
	params := c.paramsFieldOf(fn)
	if params == nil || c.kind(params) == "identifier" {
		return nil
	}
	var out []*tree_sitter.Node
	for _, ch := range c.namedChildren(params) {
		_, init := c.paramDefault(ch)
		if init != nil {
			out = append(out, init)
		}
	}
	return out
}

// jsFuncBodyNode returns the node a function's facts are collected from: the
// `body` field for both statement-block and expression-bodied forms, falling
// back to a statement_block child for the grammars that do not label it.
func (c *jsConv) jsFuncBodyNode(n *tree_sitter.Node) *tree_sitter.Node {
	if n == nil {
		return nil
	}
	if body := c.field(n, "body"); body != nil {
		return body
	}
	for _, ch := range c.namedChildren(n) {
		if c.kind(ch) == "statement_block" {
			return ch
		}
	}
	return nil
}

// Bounds on delegated attribution. One hop, a handful of helpers, a handful of
// facts each: a function that calls twenty helpers gets the first few, not a
// transitive summary of the module.
const (
	jsDelegatedCalleeLimit    = 8
	jsDelegatedCalleeFacts    = 24
	jsDelegatedTokenLimit     = 64
	jsDelegatedCalleeBodyMaxB = 8192
)

// jsSiblingFunctionBodies indexes the file's function definitions by the name a
// call site would spell, so a check delegated to a sibling helper can be
// attributed back to the caller (jsDelegatedContextTokens). Declarations and
// `const helper = (x) => ...` bindings both count. A name defined more than
// once in the file is dropped: the hop has to resolve to exactly one body, and
// a shadowed name resolves to none.
func (c *jsConv) jsSiblingFunctionBodies(root *tree_sitter.Node) map[string]*tree_sitter.Node {
	if root == nil {
		return nil
	}
	out := map[string]*tree_sitter.Node{}
	ambiguous := map[string]bool{}
	record := func(name string, fn *tree_sitter.Node) {
		if name == "" || ambiguous[name] {
			return
		}
		body := c.jsFuncBodyNode(fn)
		if body == nil {
			return
		}
		if _, dup := out[name]; dup {
			delete(out, name)
			ambiguous[name] = true
			return
		}
		out[name] = body
	}
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil {
			return
		}
		switch c.kind(n) {
		case "function_declaration", "generator_function_declaration":
			record(c.text(c.field(n, "name")), n)
		case "variable_declarator":
			if name := c.field(n, "name"); name != nil && c.kind(name) == "identifier" {
				if val := c.unwrapJsTransparentExpr(c.field(n, "value")); c.isJsFuncNode(val) {
					record(c.text(name), val)
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(root)
	return out
}

// jsDelegatedContextTokens attributes what the sibling helpers a function calls
// by name do to that function's own presence context, one hop deep.
//
// A check or an escape a function delegates -- `if (isSSRUnsafeAttr(name))`,
// `escapeAttr(value)` -- leaves nothing behind in the caller's context but the
// helper's name, because the context is collected from the caller's own body
// subtree. Nothing can then require that the helper is the one performing the
// validation the weakness turns on, and the caller of a helper that checks
// reads identically to the caller of a helper that does not.
//
// Only what the helper does crosses the hop: the calls it makes, the regexes it
// matches with and the literals it names. Its identifiers and expressions stay
// behind, because a helper's local variable names describe the incident it was
// written for rather than the behaviour anything can require of it.
//
// Delegated facts are re-keyed under one `callee:` prefix (`callee:call=test`),
// never merged into the caller's own families, so nothing that asks what this
// function does can be satisfied by what a helper it calls does instead.
func (c *jsConv) jsDelegatedContextTokens(self string, params []string, body *tree_sitter.Node) []string {
	if body == nil || len(c.siblings) == 0 {
		return nil
	}
	var out []string
	// The index is keyed by name over the whole file, so a callee this function
	// received as a parameter is not the sibling that name happens to hold at
	// file scope. Neither is the function itself.
	seenCallee := map[string]bool{self: true}
	for _, p := range params {
		seenCallee[p] = true
	}
	seenTok := map[string]bool{}
	callees := 0
	var walk func(*tree_sitter.Node)
	walk = func(n *tree_sitter.Node) {
		if n == nil || len(out) >= jsDelegatedTokenLimit || callees >= jsDelegatedCalleeLimit {
			return
		}
		if c.kind(n) == "call_expression" {
			// A bare identifier callee is the sibling-helper form; a member call
			// (`obj.escape(x)`) needs a receiver resolved, which this does not do.
			if fn := c.unwrapJsTransparentExpr(c.field(n, "function")); fn != nil && c.kind(fn) == "identifier" {
				name := c.text(fn)
				if !seenCallee[name] {
					seenCallee[name] = true
					// A name that resolves to nothing -- an import, a parameter, a
					// callee defined in another file -- spends no budget: only a
					// helper whose body was actually read counts against it.
					if facts := c.jsCalleeFacts(name); len(facts) > 0 {
						callees++
						for _, tok := range facts {
							if len(out) >= jsDelegatedTokenLimit {
								break
							}
							if seenTok[tok] {
								continue
							}
							seenTok[tok] = true
							out = append(out, tok)
						}
					}
				}
			}
		}
		for _, ch := range c.namedChildren(n) {
			walk(ch)
		}
	}
	walk(body)
	return out
}

// jsCalleeFacts is the `callee:`-keyed view of one sibling helper's own facts,
// computed once per file. The helper's facts are its body subtree's alone: the
// hop never recurses, so a chain of helpers contributes only its first link.
func (c *jsConv) jsCalleeFacts(name string) []string {
	if facts, ok := c.calleeFacts[name]; ok {
		return facts
	}
	facts := c.jsCalleeFactsUncached(name)
	if c.calleeFacts == nil {
		c.calleeFacts = map[string][]string{}
	}
	c.calleeFacts[name] = facts
	return facts
}

func (c *jsConv) jsCalleeFactsUncached(name string) []string {
	body := c.siblings[name]
	if body == nil || body.EndByte()-body.StartByte() > jsDelegatedCalleeBodyMaxB {
		return nil
	}
	var facts []string
	for _, tok := range c.jsStructuredContextTokens(body) {
		key, value, ok := strings.Cut(tok, ":")
		if !ok || value == "" {
			continue
		}
		switch key {
		case "call", "call_path", "literal", "regex":
		default:
			continue
		}
		facts = append(facts, "callee:"+key+"="+value)
		if len(facts) >= jsDelegatedCalleeFacts {
			break
		}
	}
	return facts
}

func (c *jsConv) isFunctionLikeDeclarator(n *tree_sitter.Node) bool {
	txt := c.text(n)
	if i := strings.IndexByte(txt, '='); i >= 0 {
		txt = strings.TrimSpace(txt[i+1:])
	}
	return strings.HasPrefix(txt, "function") ||
		strings.HasPrefix(txt, "async function") ||
		isJSArrowFunctionText(txt)
}

func isJSArrowFunctionText(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "async ") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "async "))
	}
	if isJSIdentPrefixArrow(s) {
		return true
	}
	if !strings.HasPrefix(s, "(") {
		return false
	}
	depth, end := 0, -1
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' {
			inQuote = ch
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
				i = len(s)
			}
		}
	}
	return end > 0 && strings.HasPrefix(strings.TrimSpace(s[end+1:]), "=>")
}

func (c *jsConv) paramsFromFunctionText(n *tree_sitter.Node) []string {
	txt := c.text(n)
	start := strings.IndexByte(txt, '(')
	if start < 0 {
		return nil
	}
	depth, end := 0, -1
	for i := start; i < len(txt); i++ {
		switch txt[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
				i = len(txt)
			}
		}
	}
	if end <= start {
		return nil
	}
	var out []string
	for _, p := range strings.Split(txt[start+1:end], ",") {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "...")
		if i := strings.IndexByte(p, '='); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if isJSIdent(p) {
			out = append(out, p)
		}
	}
	return out
}

func isJSIdentPrefixArrow(s string) bool {
	i := strings.Index(s, "=>")
	if i < 0 {
		return false
	}
	return isJSIdent(strings.TrimSpace(s[:i]))
}

func isJSIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == '_' || r == '$' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

func (c *jsConv) markCallLambdaParams(path string, lam nir.Lambda, L string) nir.Lambda {
	method := lastSeg(path)
	lam.ContextTokens = append(lam.ContextTokens,
		"call_path:"+path,
		"call:"+method,
		"call_method:"+method,
		"param_count:"+itoa(len(lam.Params)),
	)
	for i, p := range lam.Params {
		if p == "" || p == "_" {
			continue
		}
		tokens := []string{
			"entry_kind:call_lambda_param",
			"call_path:" + path,
			"call_method:" + method,
			"param_count:" + itoa(len(lam.Params)),
			"param_name:" + p,
			"param_index:" + itoa(i),
		}
		lam.ParamEntries = append(lam.ParamEntries, nir.ParamEntry{Param: p, Tokens: tokens})
	}
	return lam
}

// markCallPropertyLambdaParams records parameter-entry facts for the handlers a
// call receives as values of an object-literal argument's properties:
// `webView.addMultipleEventsListeners({web_app_open_link: ({url}) => …})`.
// markCallLambdaParams above sees only lambdas that are themselves direct
// arguments, so a handler registered under a property carried no fact at all
// and no source binding could label the message data the dispatch delivers
// into it. Nested registry objects ({on: {event: fn}}) mark the same way, and
// carry the property path from the registry's root so two channels that end in
// the same leaf name stay distinguishable.
func (c *jsConv) markCallPropertyLambdaParams(path, prefix string, arg nir.Expr) nir.Expr {
	seq, ok := arg.(nir.Seq)
	if !ok {
		return arg
	}
	for i, part := range seq.Parts {
		pair, ok := part.(nir.Pair)
		if !ok || pair.DynamicKey || !jsLiteralPropertyKey(pair.Key) {
			continue
		}
		property := pair.Key
		if prefix != "" {
			property = prefix + "." + pair.Key
		}
		pair.Value = c.markCallPropertyLambdaParams(path, property, pair.Value)
		if lam, ok := jsLambdaValue(pair.Value); ok {
			pair.Value = c.markCallPropertyLambda(path, property, lam)
		}
		seq.Parts[i] = pair
	}
	return seq
}

// jsLiteralPropertyKey holds off a computed key (`{[ev]: fn}`): keyName carries
// its source text with the brackets, which names no property of the object, so
// a handler under it reaches the call through no channel the data can name.
func jsLiteralPropertyKey(key string) bool {
	return key != "" && !strings.ContainsAny(key, "[]()")
}

func (c *jsConv) markCallPropertyLambda(path, property string, lam nir.Lambda) nir.Lambda {
	method := lastSeg(path)
	for i, p := range lam.Params {
		if p == "" || p == "_" {
			continue
		}
		tokens := []string{
			"entry_kind:call_property_lambda_param",
			"call_path:" + path,
			"call_method:" + method,
			"call_property:" + property,
			"param_count:" + itoa(len(lam.Params)),
			"param_name:" + p,
			"param_index:" + itoa(i),
		}
		lam.ParamEntries = append(lam.ParamEntries, nir.ParamEntry{Param: p, Tokens: tokens})
	}
	return lam
}

// jsLambdaValue unwraps the transparent wrappers around an inline lambda, the
// same chain the lowering's calleeLambda walks.
func jsLambdaValue(e nir.Expr) (nir.Lambda, bool) {
	for {
		switch v := e.(type) {
		case nir.Thru:
			e = v.Inner
		case nir.Lambda:
			return v, true
		default:
			return nir.Lambda{}, false
		}
	}
}

func (c *jsConv) markBrowserGlobalAssignmentParamEntries(left *tree_sitter.Node, right nir.Expr, L string) nir.Expr {
	lam, ok := right.(nir.Lambda)
	if !ok {
		return right
	}
	root, target, ok := c.browserGlobalAssignmentTarget(left)
	if !ok {
		return right
	}
	for i, p := range lam.Params {
		if p == "" || p == "_" {
			continue
		}
		tokens := []string{
			"entry_kind:global_function_assignment",
			"global_object:" + root,
			"global_target:" + target,
			"param_count:" + itoa(len(lam.Params)),
			"param_name:" + p,
			"param_index:" + itoa(i),
		}
		lam.ParamEntries = append(lam.ParamEntries, nir.ParamEntry{Param: p, Tokens: tokens})
	}
	return lam
}

func (c *jsConv) browserGlobalAssignmentTarget(left *tree_sitter.Node) (string, string, bool) {
	switch {
	case left == nil:
		return "", "", false
	case c.kind(left) == "member_expression":
		base := c.unwrapJsTransparentExpr(c.field(left, "object"))
		root := c.dotted(base)
		if !isBrowserGlobalObject(root) {
			return "", "", false
		}
		return root, c.dotted(left), true
	case c.kind(left) == "subscript_expression":
		base := c.unwrapJsTransparentExpr(c.field(left, "object"))
		root := c.dotted(base)
		if !isBrowserGlobalObject(root) {
			return "", "", false
		}
		key := c.keyName(c.unwrapJsTransparentExpr(c.field(left, "index")))
		target := root + "[]"
		if key != "" {
			target = root + "." + key
		}
		return root, target, true
	}
	return "", "", false
}

func (c *jsConv) jsDecoratorTokens(n *tree_sitter.Node) []string {
	seen := map[string]bool{}
	var out []string
	add := func(tok string) {
		if tok == "" || seen[tok] {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	for _, ch := range c.namedChildren(n) {
		if c.kind(ch) != "decorator" {
			continue
		}
		path := c.jsDecoratorPath(ch)
		add("decorator_path:" + path)
		if i := strings.LastIndex(path, "."); i >= 0 {
			add("decorator_method:" + path[i+1:])
		} else {
			add("decorator_method:" + path)
		}
	}
	return out
}

func (c *jsConv) jsParamEntries(name string, params []string, base []string) []nir.ParamEntry {
	if len(base) == 0 {
		if strings.EqualFold(name, "resolve") || strings.Contains(strings.ToLower(name), "resolver") {
			base = []string{"entry_kind:function_param"}
		} else {
			return nil
		}
	}
	var out []nir.ParamEntry
	for i, p := range params {
		tokens := append([]string{}, base...)
		tokens = append(tokens, "function_name:"+name, "param_name:"+p, "param_index:"+itoa(i))
		out = append(out, nir.ParamEntry{Param: p, Tokens: tokens})
	}
	return out
}

func (c *jsConv) jsDecoratorPath(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	switch c.kind(n) {
	case "decorator", "call_expression":
		if p := c.jsDecoratorPath(c.field(n, "function")); p != "" {
			return p
		}
	case "member_expression":
		base := c.jsDecoratorPath(c.field(n, "object"))
		prop := c.text(c.field(n, "property"))
		if base == "" {
			return prop
		}
		if prop == "" {
			return base
		}
		return base + "." + prop
	case "identifier":
		return c.text(n)
	}
	for _, ch := range c.namedChildren(n) {
		if p := c.jsDecoratorPath(ch); p != "" {
			return p
		}
	}
	return ""
}

// jsEmptyPatternParam is the positional slot a destructuring parameter occupies
// when the pattern binds no name at all (`function f(a, {})`), so the parameters
// after it keep their positions.
const jsEmptyPatternParam = "__pattern__"

// patternSlot names the positional slot a destructuring parameter occupies and
// returns the names it introduces beyond that slot. The slot is the first bound
// name, so the argument passed at the pattern's position flows into it and the
// remaining names bind to the whole of it — the same whole-value reading the
// `const { a, b } = v` declaration lowering gives each bound name.
func (c *jsConv) patternSlot(pat *tree_sitter.Node) (string, []string) {
	names := c.bindingNames(pat)
	if len(names) == 0 {
		return jsEmptyPatternParam, nil
	}
	return names[0], names[1:]
}

// paramPattern returns the binding pattern a parameter node declares, unwrapping
// the TypeScript and default-value forms that carry it in a field. A rest
// parameter (`...args`) carries the pattern it spreads into as its one child —
// an identifier, or an object/array pattern — directly under formal_parameters
// in JS and inside a required_parameter in TS, so both spellings unwrap here
// and the trailing arguments a call passes reach the name the pattern binds.
func (c *jsConv) paramPattern(ch *tree_sitter.Node) *tree_sitter.Node {
	pat := ch
	switch c.kind(ch) {
	case "required_parameter", "optional_parameter":
		pat = c.field(ch, "pattern")
	case "assignment_pattern":
		pat = c.field(ch, "left")
	}
	if c.kind(pat) == "rest_pattern" {
		if kids := c.namedChildren(pat); len(kids) > 0 {
			pat = kids[0]
		}
	}
	return pat
}

func (c *jsConv) params(params *tree_sitter.Node) []string {
	if params == nil {
		return nil
	}
	// single-identifier arrow param: x => ...
	if c.kind(params) == "identifier" {
		return []string{c.text(params)}
	}
	var out []string
	for _, ch := range c.namedChildren(params) {
		pat := c.paramPattern(ch)
		if pat == nil {
			continue
		}
		switch c.kind(pat) {
		case "identifier":
			out = append(out, c.text(pat))
		case "object_pattern", "array_pattern":
			slot, _ := c.patternSlot(pat)
			out = append(out, slot)
		}
	}
	return out
}

func (c *jsConv) paramTypes(params *tree_sitter.Node) map[string]string {
	out := map[string]string{}
	if params == nil {
		return out
	}
	if c.kind(params) == "identifier" {
		return out
	}
	for _, ch := range c.namedChildren(params) {
		switch c.kind(ch) {
		case "identifier":
			if typ := jsTypeAnnotationAfter(c, params, ch); typ != "" {
				putParamType(out, c.text(ch), typ)
			}
		case "required_parameter", "optional_parameter":
			if pat := c.field(ch, "pattern"); pat != nil && c.kind(pat) == "identifier" {
				putParamType(out, c.text(pat), paramTypeFromField(c, ch))
			}
		case "assignment_pattern":
			if l := c.field(ch, "left"); l != nil && c.kind(l) == "identifier" {
				putParamType(out, c.text(l), paramTypeFromField(c, ch))
			}
		}
	}
	return out
}

func jsTypeAnnotationAfter(c *jsConv, parent, id *tree_sitter.Node) string {
	if parent == nil || id == nil {
		return ""
	}
	seen := false
	for _, ch := range c.namedChildren(parent) {
		if sameTSNode(ch, id) {
			seen = true
			continue
		}
		if !seen {
			continue
		}
		switch c.kind(ch) {
		case "type_annotation":
			return c.text(ch)
		case "identifier", "required_parameter", "optional_parameter", "assignment_pattern":
			return ""
		}
	}
	return ""
}

func jsParamTypesFromText(s string) map[string]string {
	out := map[string]string{}
	start := strings.Index(s, "(")
	end := strings.Index(s, ")")
	if start < 0 || end <= start {
		return out
	}
	for _, part := range strings.Split(s[start+1:end], ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eq := strings.Index(part, "="); eq >= 0 {
			part = strings.TrimSpace(part[:eq])
		}
		colon := strings.Index(part, ":")
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(part[:colon])
		name = strings.TrimPrefix(name, "...")
		typ := strings.TrimSpace(part[colon+1:])
		putParamType(out, name, typ)
	}
	return out
}

func sameTSNode(a, b *tree_sitter.Node) bool {
	return a != nil && b != nil && a.StartByte() == b.StartByte() && a.EndByte() == b.EndByte()
}

func (c *jsConv) expr(n *tree_sitter.Node) nir.Expr {
	if n == nil {
		return nir.Const{Loc: "?:0"}
	}
	L := c.loc(n)
	switch c.kind(n) {
	case "identifier", "shorthand_property_identifier", "property_identifier":
		return nir.Name{ID: c.text(n), Loc: L}
	case "this", "super":
		// model `this`/`super` as a Name so `this.method()` resolves to the enclosing class's
		// method (interprocedural taint through `this.helper(x)`), incl. inside arrow callbacks.
		return nir.Name{ID: "this", Loc: L}
	case "number":
		return nir.Const{Loc: L, Value: c.text(n)} // carry value for constant-folding
	case "regex":
		if jsRegexMayBacktrack(c.text(n)) {
			return nir.Call{
				Callee: nir.Name{ID: "__regex.match", Loc: L},
				Args:   []nir.Expr{nir.Const{Loc: L, Value: c.text(n)}},
				Path:   "__regex.match",
				Method: "match",
				Loc:    L,
			}
		}
		// carry the literal `/pattern/flags` so a `filter` directive can analyze the
		// output alphabet of x.replace(/…/g, repl).
		return nir.Const{Loc: L, Value: c.text(n)}
	case "true", "false", "null", "undefined":
		// carry the literal text so value-matching can inspect boolean/null constants.
		return nir.Const{Loc: L, Value: c.text(n)}
	case "member_expression":
		return nir.Attr{Base: c.expr(c.field(n, "object")), Attr: c.text(c.field(n, "property")), Path: c.dotted(n), Loc: L}
	case "subscript_expression":
		return nir.Index{Base: c.expr(c.field(n, "object")), Key: c.expr(c.field(n, "index")), Path: c.dotted(c.field(n, "object")), Loc: L}
	case "call_expression":
		fn := c.field(n, "function")
		path := c.dotted(fn)
		if path == "?" && strings.HasPrefix(strings.TrimSpace(c.text(n)), "import(") {
			path = "import"
		}
		var arglist []nir.Expr
		for _, a := range c.jsCallArgNodes(n) {
			arglist = append(arglist, c.expr(a))
		}
		for i, a := range arglist {
			if lam, ok := a.(nir.Lambda); ok {
				arglist[i] = c.markCallLambdaParams(path, lam, L)
				continue
			}
			arglist[i] = c.markCallPropertyLambdaParams(path, "", a)
		}
		if c.isExpressRouteRegistration(path) {
			for i, a := range arglist {
				if lam, ok := a.(nir.Lambda); ok {
					arglist[i] = c.typeExpressLambda(lam)
				}
			}
		}
		method := path
		if i := strings.LastIndex(path, "."); i >= 0 {
			method = path[i+1:]
		}
		callee := c.expr(fn)
		if fn == nil && path == "import" {
			callee = nir.Name{ID: "import", Loc: L}
		}
		return nir.Call{Callee: callee, Args: arglist, Path: path, Method: method, Loc: L}
	case "new_expression":
		ctor := c.field(n, "constructor")
		path := c.dotted(ctor)
		var arglist []nir.Expr
		for _, a := range c.jsCallArgNodes(n) {
			arglist = append(arglist, c.expr(a))
		}
		method := path
		if i := strings.LastIndex(path, "."); i >= 0 {
			method = path[i+1:]
		}
		return nir.Call{Callee: c.expr(ctor), Args: arglist, Path: path, Method: method, Loc: L}
	case "jsx_attribute":
		name := c.jsxAttributeName(n)
		if name == "dangerouslySetInnerHTML" {
			arg := c.jsxDangerouslySetInnerHTMLArg(c.jsxAttributeValue(n))
			return nir.Call{Callee: nir.Name{ID: name, Loc: L}, Args: []nir.Expr{arg}, Path: name, Method: name, Loc: L}
		}
		if jsJsxRawMarkupAttribute[name] {
			// innerHTML/outerHTML parse the value as markup rather than
			// setting text, so the attribute is the same DOM property write
			// the imperative `el.innerHTML = v` form is; React's
			// dangerouslySetInnerHTML above is the same write in its own
			// spelling.
			arg := c.jsxExpressionArg(c.jsxAttributeValue(n))
			return nir.Call{Callee: nir.Name{ID: name, Loc: L}, Args: []nir.Expr{arg}, Path: name, Method: name, Loc: L}
		}
		if val := c.jsxAttributeValue(n); val != nil {
			return c.expr(val)
		}
		return nir.Name{ID: name, Loc: L}
	case "jsx_expression":
		if kids := c.namedChildren(n); len(kids) > 0 {
			return nir.Thru{Inner: c.expr(kids[0])}
		}
		return nir.Const{Loc: L}
	case "await_expression", "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression", "instantiation_expression", "type_assertion":
		if kids := c.namedChildren(n); len(kids) > 0 {
			return nir.Thru{Inner: c.expr(kids[0])}
		}
	case "arrow_function", "function_expression", "function":
		// a single bare arrow param `v => …` is under the `parameter` field, not `parameters`.
		// A function expression binds a `this` of its own at every call; an arrow keeps the
		// lexical one, so only the former reports BindsThis (see nir.Lambda).
		return nir.Lambda{Params: c.funcParams(n), ParamTypes: c.funcParamTypes(n), Body: c.funcBody(n), Loc: L, ContextTokens: c.jsFunctionContext("<lambda>", n), BindsThis: c.kind(n) != "arrow_function"}
	case "binary_expression":
		op := c.text(c.field(n, "operator"))
		left, right := c.expr(c.field(n, "left")), c.expr(c.field(n, "right"))
		if op == "+" {
			return nir.Format{Parts: []nir.Expr{left, right}, Loc: L} // string concat / add
		}
		return nir.BinOp{Op: op, Left: left, Right: right, Loc: L}
	case "unary_expression":
		arg := c.field(n, "argument")
		if arg == nil {
			for _, ch := range c.namedChildren(n) {
				if c.kind(ch) != "comment" {
					arg = ch
					break
				}
			}
		}
		return nir.Unary{Op: c.text(c.field(n, "operator")), Operand: c.expr(arg), Loc: L}
	case "ternary_expression":
		return nir.Ternary{Cond: c.expr(c.field(n, "condition")), Then: c.expr(c.field(n, "consequence")), Else: c.expr(c.field(n, "alternative")), Loc: L}
	case "template_string":
		var parts []nir.Expr
		for _, ch := range c.namedChildren(n) {
			if c.kind(ch) == "template_substitution" {
				if kids := c.namedChildren(ch); len(kids) > 0 {
					parts = append(parts, c.expr(kids[0]))
				}
			}
		}
		if len(parts) > 0 {
			return nir.Format{Parts: parts, Text: jsContextValue(c.text(n)), Loc: L}
		}
		return nir.Const{Loc: L}
	case "string":
		return nir.Const{Loc: L, Value: c.text(n)}
	case "array", "arguments", "sequence_expression":
		var parts []nir.Expr
		for _, ch := range c.namedChildren(n) {
			parts = append(parts, c.expr(ch))
		}
		return nir.Seq{Parts: parts, Loc: L}
	case "object":
		var parts []nir.Expr
		for _, ch := range c.namedChildren(n) {
			switch c.kind(ch) {
			case "pair":
				parts = append(parts, nir.Pair{Key: c.keyName(c.field(ch, "key")), Value: c.expr(c.field(ch, "value")), Loc: L})
			case "shorthand_property_identifier", "shorthand_property_identifier_pattern":
				// `{ filter }` === `{ filter: filter }` — the property carries the variable's taint.
				nm := c.text(ch)
				parts = append(parts, nir.Pair{Key: nm, Value: nir.Name{ID: nm, Loc: L}, Loc: L})
			case "spread_element":
				if k := c.namedChildren(ch); len(k) > 0 {
					parts = append(parts, c.expr(k[len(k)-1]))
				}
			}
		}
		return nir.Seq{Parts: parts, Loc: L}
	}
	var parts []nir.Expr
	for _, ch := range c.namedChildren(n) {
		parts = append(parts, c.expr(ch))
	}
	return nir.Seq{Parts: parts, Loc: L}
}

func (c *jsConv) jsxAttributeName(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	if name := c.field(n, "name"); name != nil {
		return c.text(name)
	}
	for _, ch := range c.namedChildren(n) {
		switch c.kind(ch) {
		case "property_identifier", "identifier", "jsx_identifier":
			return c.text(ch)
		}
	}
	return ""
}

func (c *jsConv) jsxAttributeValue(n *tree_sitter.Node) *tree_sitter.Node {
	if n == nil {
		return nil
	}
	if val := c.field(n, "value"); val != nil {
		return val
	}
	name := c.jsxAttributeName(n)
	for _, ch := range c.namedChildren(n) {
		if c.text(ch) == name {
			continue
		}
		switch c.kind(ch) {
		case "jsx_expression", "string", "object", "member_expression", "identifier", "call_expression":
			return ch
		}
	}
	return nil
}

func (c *jsConv) jsxDangerouslySetInnerHTMLArg(n *tree_sitter.Node) nir.Expr {
	n = c.unwrapJSXExpression(n)
	if n == nil {
		return nir.Const{Loc: "?:0"}
	}
	if c.kind(n) == "object" {
		for _, ch := range c.namedChildren(n) {
			if c.kind(ch) == "pair" && c.keyName(c.field(ch, "key")) == "__html" {
				return c.expr(c.field(ch, "value"))
			}
		}
	}
	return c.expr(n)
}

// jsxExpressionArg lowers a JSX attribute value to the expression it carries,
// unwrapping the `{ ... }` container so the value's own nodes survive.
func (c *jsConv) jsxExpressionArg(n *tree_sitter.Node) nir.Expr {
	n = c.unwrapJSXExpression(n)
	if n == nil {
		return nir.Const{Loc: "?:0"}
	}
	return c.expr(n)
}

// jsJsxRawMarkupAttribute lists the DOM properties a JSX attribute can set
// whose value is parsed as markup rather than treated as text.
var jsJsxRawMarkupAttribute = map[string]bool{
	"innerHTML": true,
	"outerHTML": true,
}

func (c *jsConv) unwrapJSXExpression(n *tree_sitter.Node) *tree_sitter.Node {
	for n != nil {
		switch c.kind(n) {
		case "jsx_expression", "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression", "instantiation_expression", "type_assertion":
			kids := c.namedChildren(n)
			if len(kids) == 0 {
				return n
			}
			n = kids[0]
		default:
			return n
		}
	}
	return nil
}

var jsExpressRouteMethods = map[string]bool{
	"all": true, "delete": true, "get": true, "head": true, "options": true,
	"patch": true, "post": true, "put": true, "use": true,
}

func (c *jsConv) isExpressRouteRegistration(path string) bool {
	i := strings.LastIndex(path, ".")
	if i < 0 {
		return false
	}
	return jsExpressRouteMethods[path[i+1:]]
}

func (c *jsConv) typeExpressLambda(lam nir.Lambda) nir.Lambda {
	if len(lam.Params) == 0 {
		return lam
	}
	if lam.ParamTypes == nil {
		lam.ParamTypes = map[string]string{}
	}
	offset := 0
	if len(lam.Params) >= 4 {
		offset = 1
	}
	if offset < len(lam.Params) {
		lam.ParamTypes[lam.Params[offset]] = "express.Request"
	}
	if offset+1 < len(lam.Params) {
		lam.ParamTypes[lam.Params[offset+1]] = "express.Response"
	}
	if offset+2 < len(lam.Params) {
		lam.ParamTypes[lam.Params[offset+2]] = "express.NextFunction"
	}
	return lam
}

func (c *jsConv) bindingNames(n *tree_sitter.Node) []string {
	var out []string
	var walk func(*tree_sitter.Node)
	walk = func(cur *tree_sitter.Node) {
		if cur == nil {
			return
		}
		switch c.kind(cur) {
		case "identifier", "shorthand_property_identifier_pattern":
			name := c.text(cur)
			if name != "" {
				out = append(out, name)
			}
			return
		}
		for _, ch := range c.namedChildren(cur) {
			walk(ch)
		}
	}
	walk(n)
	return out
}

// keyName returns the bare name of an object-pair key — an identifier as-is, or a
// quoted string key with its surrounding quotes stripped.
func (c *jsConv) keyName(n *tree_sitter.Node) string {
	if n == nil {
		return ""
	}
	t := c.text(n)
	if c.kind(n) == "string" && len(t) >= 2 {
		t = t[1 : len(t)-1]
	}
	return t
}

func isJsTransparentExpr(kind string) bool {
	switch kind {
	case "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression", "instantiation_expression", "type_assertion":
		return true
	}
	return false
}

func (c *jsConv) unwrapJsTransparentExpr(n *tree_sitter.Node) *tree_sitter.Node {
	for n != nil && isJsTransparentExpr(c.kind(n)) {
		kids := c.namedChildren(n)
		if len(kids) == 0 {
			return n
		}
		n = kids[0]
	}
	return n
}

func (c *jsConv) jsSelfDefaultAssignmentValue(left, rhs *tree_sitter.Node) (*tree_sitter.Node, bool) {
	left = c.unwrapJsTransparentExpr(left)
	rhs = c.unwrapJsTransparentExpr(rhs)
	if left == nil || rhs == nil || c.kind(rhs) != "binary_expression" || c.text(c.field(rhs, "operator")) != "||" {
		return nil, false
	}
	lhs := c.unwrapJsTransparentExpr(c.field(rhs, "left"))
	def := c.unwrapJsTransparentExpr(c.field(rhs, "right"))
	if lhs == nil || def == nil || c.dotted(left) == "?" || c.dotted(left) != c.dotted(lhs) {
		return nil, false
	}
	return def, true
}

func isBrowserGlobalObject(path string) bool {
	switch path {
	case "window", "globalThis", "self":
		return true
	}
	return false
}

func (c *jsConv) dotted(n *tree_sitter.Node) string {
	if n == nil {
		return "?"
	}
	n = c.unwrapJsTransparentExpr(n)
	switch c.kind(n) {
	case "identifier", "property_identifier":
		return c.text(n)
	case "this":
		return "this"
	case "member_expression":
		return c.dotted(c.field(n, "object")) + "." + c.text(c.field(n, "property"))
	case "call_expression":
		return c.dotted(c.field(n, "function"))
	case "subscript_expression":
		return c.dotted(c.field(n, "object")) + "[]"
	}
	return "?"
}

func (c *jsConv) lastIdent(n *tree_sitter.Node) *tree_sitter.Node {
	for _, ch := range c.namedChildren(n) {
		if c.kind(ch) == "identifier" {
			return ch
		}
	}
	return nil
}
