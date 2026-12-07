// Package lowering is the shared, language-AGNOSTIC tier (docs/20): it lowers
// NIR into the shared graph, owning the function/class registries,
// per-file import tables, the type map (self, constructors, class/static
// receivers), call resolution (import -> type -> guarded unique-name fallback),
// and dataflow construction (scopes, assignments, FLOWS edges).
//
// None of this is duplicated per language. A frontend's only job is to translate
// its parser's tree into NIR; resolution and dataflow live here, once. This is
// what lets the project add a language — or swap a parser (tree-sitter, native,
// LSP/SCIP) — without touching resolution or rules. The algorithm is
// docs/10 §"Call resolution" generalized over NIR.
package lowering

import (
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/vyprai/vyql/internal/extract/nir"
	"github.com/vyprai/vyql/internal/extract/regexambig"
	"github.com/vyprai/vyql/internal/usg"
)

type funcInfo struct {
	paramNames    []string
	params        map[string]string // name -> param node id
	paramTypes    map[string]string // name -> declared/inferred receiver type
	ret           string            // return node id
	retType       string            // declared result type name ("" when the language/declaration says nothing)
	module        string
	cls           string
	name          string
	paramEntries  []nir.ParamEntry
	resultEntries []nir.ResultEntry
	abstract      bool   // an interface/abstract method (empty body) — dispatch to concrete impls
	static        bool   // a class-level method (Ruby `def self.x` / `class << self`), not an instance one
	selfNode      string // stable `this` node for the DECLARING CLASS (alias target for the receiver); "" if none
	ctor          bool   // the class's constructor: a call naming the class runs this body on a new object
}

type importEntry struct {
	kind   string // "mod" or "sym"
	module string
	symbol string // for "sym"
}

type lowerer struct {
	prog     nir.Program
	selfName string
	// curStatic is set while lowering the body of a CLASS-LEVEL declaration, where a call with no
	// receiver names the class's own class-level method. See callNamesClassLevel.
	curStatic      bool
	resolveImports bool
	ctorTypes      map[string]string // constructor callee-path -> returned type name
	// fieldCtorWrites holds the class-field writes collectFieldCtorTypes walked past, and
	// fieldCtorTypes the one constructor type each field's writes agree on
	// ("modkey::Class\x1ffield" -> type, or fieldCtorConflict when they do not agree).
	// See receiver_field_type.go.
	fieldCtorWrites []fieldCtorWrite
	fieldCtorTypes  map[string]string
	// ctorParamFields holds, per class, the constructor parameters the constructor stores
	// into a this.<field> ("modkey::Class" -> pairs), and ctorFieldArgs the per-(class,
	// field) node the construction sites and the this.<field>(...) dispatches are joined
	// on ("modkey::Class\x1ffield" -> node id). See ctor_param_field.go.
	ctorParamFields map[string][]ctorParamField
	ctorFieldArgs   map[string]string
	// globalCtorTypes holds the one constructor type each module-level variable's writes
	// agree on ("ns\x1fname" -> type, or globalCtorConflict when they do not agree), for the
	// languages whose module globals resolve to a slot node rather than to the construction
	// that filled them. See module_global_type.go.
	globalCtorTypes map[string]string
	// phiOperands holds, per control-flow merge node, the values that merge joins.
	// A merge's FLOWS in-edges are not the same set: a later mutator call or an
	// alias can add an edge into the same node, so the operands are captured where
	// mergeDeltas builds the merge and nowhere else.
	phiOperands map[string][]string
	g           usg.Store
	// storeErr holds the FIRST graph-write failure. Every node and edge the
	// lowering produces goes through the two call sites that set it, and neither
	// can report upward -- they are called from deep inside expression lowering,
	// which returns node ids rather than errors. An in-memory store never fails,
	// but a disk-backed one can, and dropping a node there yields a graph that is
	// quietly missing part of the program. run() surfaces this.
	storeErr error
	modCtr   map[string]int // per-module node-id counter (stable, module-local ids)

	funcQual      map[string]*funcInfo         // "modkey::qual" -> info (last declaration wins)
	funcOverloads map[string][]*funcInfo       // "modkey::qual" -> EVERY declaration, in source order
	funcShort     map[string][]*funcInfo       // short name -> infos
	globalTypes   map[string]string            // "modkey::global" -> declared type name
	classQual     map[string]bool              // "modkey::Class"
	classDefs     map[string]map[string]bool   // bare class name -> SET of modules that define it
	classExported map[string]bool              // "modkey::Class" -> declared part of the public API surface
	classFields   map[string]map[string]string // "modkey::Class" -> field -> declared class type
	importTables  map[string]map[string]importEntry
	aliasTables   map[string]map[string]calleeAlias // module key -> name bound by a declaration to a callable
	moduleTech    map[string]string
	moduleGlobals map[string]map[string]string // JS/TS module-level binding name -> stable slot node
	// globalPkgRoots holds the package a module's own top-level variable was built from
	// ("ns\x1fname" -> package root), so a call on that variable is attributed to the package
	// its import came from (see receiver_global_package.go).
	globalPkgRoots map[string]string
	classStatics   map[string]string // "Class::$prop" -> the one node standing for that static property
	staticDeclMemo map[string]string // memoized "class-as-written\x00$prop" -> declaring class
	ivarSlots      map[string]string // "Class\x1f@ivar" -> the one node standing for that Ruby instance variable

	// mutGlobals holds the module-level variables the module currently being lowered assigns
	// from inside one of its own function bodies. Rebuilt per module by lowerModuleBody.
	mutGlobals map[string]bool

	// inheritance-aware dispatch and implicit-`this` member resolution (populated by frontends
	// that set ClassDef.Bases/Members). directMembers: "modkey::Class" -> declared member set;
	// classBaseNames: "modkey::Class" -> base SHORT names; membersOfShort: short class name ->
	// union of declared members (for resolving inherited members by name across files).
	directMembers   map[string]map[string]bool
	classBaseNames  map[string][]string
	derivedChildren map[string][]string // base short name -> child class quals
	// overrideFamilies memoizes overrideFamily by "<tech>\x00<method name>".
	overrideFamilies map[string][]*funcInfo
	membersOfShort   map[string]map[string]bool
	allMembersMemo   map[string]map[string]bool // memoized transitive member set per "modkey::Class"
	dynCallbackMemo  map[string][]*funcInfo     // memoized dynamic-callback target set, keyed by current module tech
	addrTaken        map[string]bool            // short names referenced as a VALUE anywhere (candidate dynamic-callback targets)
	addrTakenReady   bool                       // true once addrTaken has been collected for the whole program
	lexSrc           map[string]string          // lexical-binding slot -> the binding it was promoted from (see ensureLexicalBinding)
	// memberHooks is the lazily-built index of the class members a framework invokes, keyed
	// "modkey::Class" (see parameterMemberAnalysisEvents). nil means not built yet; a non-nil
	// empty map means built and empty.
	memberHooks map[string][]paramMemberHook

	curModule     string   // resolution key (may be "" for languages with a flat namespace, e.g. PHP)
	curNS         string   // per-FILE node-id namespace (unique even when curModule is "") — see ModuleNS
	curFile       string   // the module's display path; curNS is a hash, so language sniffs read THIS
	curClass      string   // "" = none
	classNest     []string // the enclosing class names, outermost first; last element is curClass
	curDecorators []string // syntax annotations/decorators on the enclosing function

	// curFunc is the resolution key of the function whose body is being lowered ("" at
	// module level), and recursion the module-local call graph keyed by it. A call that
	// re-enters a function already on the stack is what recursion IS, and nothing else in
	// the lowering relates a call site to the function it was written in. A closure body is
	// attributed to the function it was written in, like curDecorators: a call written
	// inside one still runs where the enclosing function runs. See recursion.go.
	curFunc   string
	recursion *recursionScan

	// B1 structured-CFG metadata. `region` is the current control-region path, namespaced by
	// module key (e.g. "app/utils.go/fn3/loop5"); every node is stamped with it plus a
	// per-module monotonic `order`. For goto-free structured control flow this encodes the
	// dominator tree directly: G dominates S iff region(G) is an ancestor of region(S) and
	// order(G) < order(S) (see solvers.Dominates). order and the branch counter are MODULE-
	// LOCAL (keyed by curModule) and regions are module-namespaced, so a module's CFG metadata
	// is deterministic from its own content alone — the same whether it is lowered in
	// isolation (incremental) or alongside others (full). Pure metadata until a rule reads it.
	region    string
	modOrder  map[string]int
	modBranch map[string]int

	// lexScope overrides the lexical scope nodes lowered inside it report, when that
	// scope is not the region they sit in: a try's catch and finally clauses run in
	// their own control region (an alternative arm of the try) while still being
	// WRITTEN in the try statement, and a scope predicate read from one of their
	// nodes — node.scopeCall, a rule's sameScope coverage — must see the try's own
	// calls. Empty means no override: the node's region is its lexical scope. See
	// inClauseScope/inFinallyScope.
	lexScope string

	// funcRoot is the region root of the function body being lowered — the region a
	// `return` written at the top level of that body sits in. A return written anywhere
	// deeper is a CONDITIONAL exit: the path it takes leaves the function without
	// reaching the statements that follow the branch, which is what an exit marker
	// records (see exitMarker).
	funcRoot string

	// branchCond is the node the condition of the innermost `if` currently being lowered
	// evaluated to, or "" outside one. An exit marker records it, because the branch a
	// `return` sits in is what says WHY the function leaves there: an acquisition that
	// hands back a status is followed by `if (status != OK) return;`, and that path
	// releases nothing because the acquisition failed. Nothing else in the encoding
	// relates a control region to the value its branch tested.
	branchCond string

	// unwind counts the cleanup bodies (a `finally`, a flushed `defer`) currently being
	// lowered. A call emitted inside one runs on every path out of the region it was
	// registered in, the abrupt ones included, so it is stamped usg.UnwindProp and no exit
	// marker is read as skipping it.
	unwind int

	// deferred is a stack of the nir.Defer registrations seen in each function body
	// currently being lowered — one frame per function, so a nested function's defers
	// never escape into its parent's. Each frame is emitted at the end of its function
	// body; see flushDeferred for why placement is deferred rather than in-place.
	deferred [][]deferredCall

	// container element-sensitivity: per-container-node taint of individual constant
	// keys/indices, so `m.put("kB", tainted); m.get("kA")` reads a clean element rather
	// than the whole (over-approximated) container. Keyed by container node id.
	containers map[string]*containerInfo
	// pendingReads holds field reads made on a node that is not (yet) a tracked container, keyed
	// by node then by key. A read does not itself create the container — `l.containers[x] != nil`
	// is what marks x as one everywhere else — so a getter's `this.X`, lowered before any call
	// site puts a value in that slot, has nothing to attach to without a record.
	// Recording it keeps it live: cinfo folds these into the containerInfo the moment one
	// exists, and elemNode wires the slot to them when the slot appears.
	pendingReads map[string]map[string][]string
	templates    map[string]templateInfo

	// structFields holds one taint slot per DECLARED struct field — "module::Type.Field" —
	// shared by every value of that type. See structFieldSlot for why the object-sensitive
	// slots above cannot serve a Go struct field.
	structFields map[string]string
	// importStoreSlots holds one taint slot per IMPORTED type's keyed store —
	// "pkg::Type\x00key" — the setter/getter pair a request-scoped library object carries.
	// See importStoreSlot for why the object-sensitive slots above cannot serve it.
	importStoreSlots map[string]string
	// paramDeclType maps a parameter node to the type that declaration annotated it with, so a
	// container call on a parameter can ask for it without reading the node back off the graph
	// (a real decode on a disk-backed store, and the lowering already knows the fact).
	paramDeclType map[string]string
	// goRecv is the receiver binding of the Go method being lowered: {variable name, type}.
	// Go declares the receiver outside the parameter list, so nothing in scope types it, and
	// structFieldOwner is the only thing that reads this.
	goRecv [2]string

	// modStr maps a module-level (top-level) variable name to its string-constant value, so a
	// regex call `re.match(PATTERN, x)` referring to a `PATTERN = r"..."` module constant can be
	// resolved to its literal for catastrophic-backtracking (ReDoS) detection even from inside a
	// function body that does not inherit the module scope's const map.
	modStr map[string]string

	// dynSQLVar tracks variables assigned a dynamically-built string (f-string/concat/format), so a
	// later `execute(q)` on such a variable is recognised as dynamic SQL even when the query is
	// built one statement earlier (`q = f"..."; cur.execute(q)`).
	dynSQLVar map[string]bool

	// debugPayloadVar tracks variables assigned a response payload that leaks internal config —
	// `payload = {"module": os.environ.get(...), "base": str(BASE_DIR)}` — so a later
	// `JsonResponse(payload)` is recognised as debug-info exposure (CWE-215).
	debugPayloadVar map[string]bool

	// lambdaParams maps a lowered function-value node (a passed callback) to its parameter
	// node ids, so a higher-order call (arr.map(cb), p.then(cb)) can route the receiver's
	// taint into the callback's parameters.
	lambdaParams map[string][]string

	// lambdaThis maps a lowered function-value node to the stable `this` node its body
	// reads — minted only for a callback that binds a `this` of its own (a JS function
	// expression; an arrow keeps the lexical one) AND is an inline argument of an
	// each/forEach call, the invocation that carries the iterated element as `this`. An
	// iteration helper routes the element there, so a zero-parameter callback that reads
	// `this` still receives the element.
	lambdaThis map[string]string

	// fnThis is the this-node the body being lowered inherited from an enclosing inline
	// iteration callback's mint ("" when none): the one `this` binding a nested function
	// expression's own `this` must shadow rather than resolve to, since the language gives
	// the nested body a `this` of its own at every call.
	fnThis string

	// classSelf is the stable implicit-`this` node of a class, keyed by "ns\x1fClass" — one
	// node for the whole class, not one per method, so a field one method writes through
	// `this` and another method reads through `this` land on the SAME element slot.
	classSelf map[string]string
	// classCtors maps "modkey::Class" to the resolution key of the class's constructor, so
	// `new T(a)` (or, in languages with no `new`, `T(a)`) routes its arguments into that body.
	// The key, not the declaration: a class may declare several constructors, and the call
	// site's own argument count is what picks between them (selectOverloads).
	classCtors map[string]string
	// paramObjects marks the signature nodes a value enters a function through (parameters and
	// the implicit `this`). A field read through one of them materializes its element slot
	// even when no write has been lowered yet: the write is in another function, and lowering
	// order is source order, not execution order. See the nir.Attr arm of eval.
	paramObjects map[string]bool

	// p1, when non-nil, captures the symbol-table contributions of the module currently being
	// registered (pass 1), so they can be cached and replayed without re-reading the module's
	// NIR. nil on the full (non-incremental) path — zero cost there.
	p1 *pass1Delta
	// parseCache, when set, lets bodyOf and eachDeferred decode module/function NIR on demand.
	// Incremental scans use the persistent parse cache; bounded cache-off scans use a transient
	// append-only spool. nil only when all NIR is inline.
	parseCache BodyCache

	tryExceptionTargets []string
}

type containerInfo struct {
	elems map[string]string // constant key/index -> element node id holding that slot's taint
	// reads are the nodes that READ each key — the other half of elems. A read can be lowered
	// long before the write it must see (they sit in two method bodies, and only a call site
	// ties the two objects together), so the read is recorded rather than resolved on the spot;
	// elemNode and aliasReceiverSelf connect it to the slot whenever the slot turns up.
	reads map[string][]string
	// modelsWrites is set once a WRITE recorded a slot on this record. The element-sensitive
	// reads conclude that a key they cannot find is CLEAN, which holds only if every write to
	// the object is in the record; a record built by readFieldSlot alone carries no such claim,
	// because the write it is waiting for is in another function.
	modelsWrites bool
	dirty        bool // a write with a NON-constant key happened (any key may be tainted)
	nextIdx      int  // append counter for add()/append()/push()
	// composite marks a two-part-key container — `cfg.set(section, key, val)` /
	// `cfg.get(section, key)` (configparser and friends). Only a 3-arg keyed write sets
	// it, which a dict/list never performs, so plain `d.get(key, default)` is unaffected.
	composite bool
}

// branchRegion is the region string inRegion(seg) opens from the region currently open —
// the name a merge records for the branch that segment lowered.
func (l *lowerer) branchRegion(seg string) string {
	return l.region + "/" + seg
}

// inRegion lowers f inside a nested control region (then/else/loop/case/handler).
//
// branchCond is cleared for the duration: the condition that opened the ENCLOSING
// branch is not the condition of this one, and an exit written here would otherwise
// be attributed to it. The `if` lowering sets it again inside each arm.
func (l *lowerer) inRegion(seg string, f func()) {
	save, saveCond := l.region, l.branchCond
	l.region, l.branchCond = save+"/"+seg, ""
	f()
	l.region, l.branchCond = save, saveCond
}

// inClauseScope lowers a try's catch body in its own control region while keeping
// the lexical scope the try statement gives it, and inFinallyScope does the same
// for the finalizer in the region the statement itself sits in. Control region and
// lexical scope are different facts: the handler is an alternative arm of the try
// (its own region, so a rule can tell a statement that runs only when the body
// succeeded from one that runs on the exception path), while the clause is still
// WRITTEN in the try statement — the scope a `node.scopeCall` predicate reads and a
// rule's sameScope coverage pairs on. Nodes lowered under the override carry it in
// usg.Node.Scope; everything else leaves Scope empty and falls back to its region.
func (l *lowerer) inClauseScope(lexicalScope, seg string, f func()) {
	save := l.lexScope
	l.lexScope = lexicalScope
	l.inRegion(seg, f)
	l.lexScope = save
}

// inFinallyScope runs f for the finalizer with the try's lexical scope overriding
// the enclosing region's, for the same reason as inClauseScope: the clause is part
// of the try statement, and a scope predicate read from it must see the try's
// calls, not the whole region the statement happens to sit in.
func (l *lowerer) inFinallyScope(lexicalScope string, f func()) {
	save := l.lexScope
	l.lexScope = lexicalScope
	f()
	l.lexScope = save
}

// nodeLoc returns a node's source location, empty when the id names nothing.
func (l *lowerer) nodeLoc(id string) string {
	if id == "" {
		return ""
	}
	if n, ok, _ := l.g.GetNode(id); ok {
		return n.Loc
	}
	return ""
}

// exitMarker records a `return`/`raise` written inside a control region: a point where the
// function leaves without reaching whatever follows the branch it sits in.
//
// The structured encoding (region + order) says which statements are nested inside which
// branch, but nothing in it says that a branch ENDS the function, so a release written
// after the branch reads as running on every path when the early exit skips it — the
// question solvers.PostDominates is asked. One marker node per conditional exit is what
// makes those paths visible; a return at the top level of the body needs none, since
// nothing after it runs at all.
// The marker carries the condition of the branch it sits in (usg.ExitGuardProp) when
// there is one, so a solver can tell an exit taken because the acquisition itself
// failed from one that abandons a resource the acquisition handed back.
func (l *lowerer) exitMarker(loc string) {
	if l.region == l.funcRoot {
		return
	}
	var props map[string]string
	if l.branchCond != "" {
		props = map[string]string{usg.ExitGuardProp: l.branchCond}
	}
	l.node("Exit", loc, props)
}

// functionRegion opens the region root for a function body.
//
// A function declared at module level gets a fresh root, so structural dominance
// never spans functions. A function written INSIDE another one — an inline
// callback — hangs off the region that encloses it, joined with "#". The
// dominance tests read only "/" as nesting, so a guard inside a callback still
// does not dominate the code around it, and a release inside one still does not
// post-dominate it. Reaches does read "#", because a callback body does execute
// somewhere after the code that passes it: that is what lets an order rule
// sequence a check made in a callback against a use in the enclosing function.
func (l *lowerer) functionRegion() string {
	if l.region == "" {
		return l.curNS + "/fn" + l.nextBranch()
	}
	return l.region + "#fn" + l.nextBranch()
}

func (l *lowerer) nextBranch() string {
	l.modBranch[l.curNS]++
	return strconv.Itoa(l.modBranch[l.curNS])
}

// mutatorMethods add a value into their receiver (collection/builder), so the receiver
// inherits the value's taint. Append/write cover StringBuilder/Writer; add/put/push/offer/
// set/insert cover List/Map/Deque/Set.
var mutatorMethods = map[string]bool{
	"append": true, "insert": true, "write": true, "add": true, "addAll": true,
	"addElement": true, "addFirst": true, "addLast": true, "push": true, "offer": true,
	"offerFirst": true, "offerLast": true, "put": true, "putAll": true, "putIfAbsent": true,
	"set": true, "enqueue": true,
	// C#/.NET PascalCase collection mutators (case differs from the lowercase JS/Java/Python
	// names above, so they were unrecognised → C# collections never inherited element taint).
	"Add": true, "AddRange": true, "Insert": true, "InsertRange": true, "Append": true,
	"Push": true, "Enqueue": true, "TryAdd": true, "AddFirst": true, "AddLast": true,
	"AddParameter": true, "AddOrUpdateParameter": true, "Set": true,
	// __setitem__ models a subscript store `container[k] = v` (frontends lower it to this
	// synthetic call) so the container inherits the stored value's taint.
	"__setitem__": true,
}

// keyedMutators map a key/value position: `m.put(key, val)` / `list.set(i, val)`.
var keyedMutators = map[string]bool{"put": true, "putIfAbsent": true, "set": true}

// elementCallbackMethods invoke their callback with a value derived from the receiver
// (array element / resolved promise value), so the receiver's taint flows into the
// callback's first parameter.
var elementCallbackMethods = map[string]bool{
	"forEach": true, "map": true, "filter": true, "find": true, "findIndex": true,
	"some": true, "every": true, "flatMap": true, "then": true, "catch": true, "finally": true,
	// C#/.NET LINQ (and ForEach) invoke their lambda with each element of the receiver, so
	// route the receiver's (element) taint into the lambda's first param.
	"Select": true, "SelectMany": true, "Where": true, "ForEach": true, "GroupBy": true,
	"OrderBy": true, "OrderByDescending": true, "ThenBy": true, "First": true, "FirstOrDefault": true,
	"Single": true, "SingleOrDefault": true, "Last": true, "LastOrDefault": true, "Any": true,
	"All": true, "Count": true, "TakeWhile": true, "SkipWhile": true, "Aggregate": true,
	"DistinctBy": true, "MaxBy": true, "MinBy": true, "ToDictionary": true, "ToLookup": true,
}

// callbackResultMethods are the elementCallbackMethods whose RESULT is built from what the
// callback returns rather than from the receiver's own elements: `arr.map(f)` is the array of
// `f(x)`, `p.then(f)` resolves to `f(v)`. `filter`/`forEach`/`find` are not here — their result
// (or lack of one) still comes from the receiver, so the receiver keeps its direct edge.
var callbackResultMethods = map[string]bool{
	"map": true, "flatMap": true, "then": true,
	"Select": true, "SelectMany": true,
}

// selfPassingMethods invoke their lambda WITH THE RECEIVER as the argument (C# fluent helpers
// `obj.With/Also/Tap(x => …)`, Kotlin scope functions `apply/also/let/run`), so the lambda's
// first parameter aliases the receiver.
var selfPassingMethods = map[string]bool{
	"With": true, "Also": true, "Apply": true, "Tap": true, "Let": true, "Pipe": true,
	"also": true, "apply": true, "let": true, "run": true, "with": true,
}

// appendMutators add at the next sequence index: `list.add(val)` / `sb.append(val)`.
var appendMutators = map[string]bool{
	"add": true, "append": true, "push": true, "offer": true, "offerFirst": true,
	"offerLast": true, "addFirst": true, "addLast": true, "addElement": true, "enqueue": true,
	// C#/.NET PascalCase single-element appenders.
	"Add": true, "Append": true, "Push": true, "Enqueue": true, "AddFirst": true,
	"AddLast": true, "AddParameter": true, "AddOrUpdateParameter": true,
}

// containerInvalidate handles a container method that may shift/invalidate element slots.
// It models precisely ONLY unambiguous by-index removals on a clean (non-dirty) container —
// `pop(constInt)` (Python, by index) and a Java/C#-receiver `remove(constInt)` (List.remove
// by index; Python's remove is by-value, so it's excluded by language) — and `clear()`.
// Everything else (by-value remove, sort/reverse, dynamic index, …) marks the container
// dirty, so later keyed reads fall back to the whole container. Never produces a false negative.
func (l *lowerer) containerInvalidate(call nir.Call, recv string, sc *scope) {
	ci := l.containers[recv]
	if ci == nil || !ci.modelsWrites || ci.dirty {
		return
	}
	// Python's list.remove(x) removes by VALUE, not index. The language of the CALL decides that,
	// so read l.curFile -- which the lowerer keeps for exactly this ("language sniffs read THIS")
	// -- through the shared tech mapping. This used to GetNode(recv) and parse an extension back
	// out of the node's loc string: a graph read on every non-modelled container call, which on a
	// disk-backed store is a real decode, for a fact already in hand.
	pyRemoveByValue := moduleTech(l.curFile) == "python"
	switch {
	case call.Method == "clear":
		ci.elems = map[string]string{}
		ci.nextIdx = 0
	case call.Method == "pop" && len(call.Args) == 1: // list.pop(i) — by index (Python)
		if idx, ok := l.constInt(call.Args[0], sc); ok {
			l.shiftDown(ci, int(idx))
			return
		}
		ci.dirty = true
	case call.Method == "remove" && len(call.Args) == 1 && !pyRemoveByValue: // List.remove(int) — by index
		if idx, ok := l.constInt(call.Args[0], sc); ok {
			l.shiftDown(ci, int(idx))
			return
		}
		ci.dirty = true
	default:
		ci.dirty = true
	}
}

// shiftDown removes element slot `removed` and shifts every higher integer index down by one
// (non-integer keys — map entries — are untouched), mirroring List.remove(i)/pop(i).
func (l *lowerer) shiftDown(ci *containerInfo, removed int) {
	ne := make(map[string]string, len(ci.elems))
	for k, v := range ci.elems {
		idx, err := strconv.Atoi(k)
		if err != nil {
			ne[k] = v // non-integer (map) key — unaffected
			continue
		}
		switch {
		case idx < removed:
			ne[k] = v
		case idx == removed: // dropped
		default:
			ne[strconv.Itoa(idx-1)] = v
		}
	}
	ci.elems = ne
	if ci.nextIdx > removed {
		ci.nextIdx--
	}
}

// modeledContainerMethod reports whether the lowering precisely tracks a container method's
// effect on its element slots. Any OTHER method on a tracked container (remove/insert/sort/
// clear/pop/… — anything that may shift or invalidate keys/indices) marks it dirty so later
// keyed reads conservatively fall back to the whole container (sound — never a false negative).
func modeledContainerMethod(m string) bool {
	return m == "get" || m == "__setitem__" || keyedMutators[m] || appendMutators[m]
}

// cinfo returns (creating if needed) the element-taint record for a container node, adopting
// any reads of that node recorded before it became a tracked container. Every caller is a
// WRITE (or an invalidation) of the container, so the record is marked as modelling this
// object's writes; readFieldSlot is the one path that must not claim that.
func (l *lowerer) cinfo(node string) *containerInfo {
	ci := l.record(node)
	ci.modelsWrites = true
	return ci
}

// record returns (creating if needed) the element-taint record, claiming nothing about it.
func (l *lowerer) record(node string) *containerInfo {
	ci := l.containers[node]
	if ci == nil {
		ci = &containerInfo{elems: map[string]string{}, reads: map[string][]string{}}
		l.containers[node] = ci
	}
	l.adoptPendingReads(ci, node)
	return ci
}

// adoptPendingReads moves the reads recorded against a bare node into the containerInfo that
// now stands for it, wiring each to its slot where one already exists.
func (l *lowerer) adoptPendingReads(ci *containerInfo, node string) {
	pending := l.pendingReads[node]
	if pending == nil {
		return
	}
	delete(l.pendingReads, node)
	for key, readers := range pending {
		for _, reader := range readers {
			l.addFieldReader(ci, key, reader)
		}
	}
}

// addFieldReader records reader as a read of ci[key] and connects it to the slot when one
// exists. Deduplicated: aliasing runs once per call site, and the same pair of objects can be
// aliased at several of them.
func (l *lowerer) addFieldReader(ci *containerInfo, key, reader string) {
	if containsString(ci.reads[key], reader) {
		return
	}
	ci.reads[key] = append(ci.reads[key], reader)
	if slot := ci.elems[key]; slot != "" {
		l.flow(slot, reader)
	}
}

// noteFieldRead records that `reader` is the value of base.key and connects it to that key's
// slot when the slot exists. Deliberately does NOT make base a tracked container: a bare
// attribute read is not evidence of one, and `l.containers[x] != nil` is what drives
// invalidation and receiver/argument aliasing elsewhere.
func (l *lowerer) noteFieldRead(base, key, reader string) {
	if base == "" || key == "" || reader == "" {
		return
	}
	if ci := l.containers[base]; ci != nil {
		l.addFieldReader(ci, key, reader)
		return
	}
	pending := l.pendingReads[base]
	if pending == nil {
		pending = map[string][]string{}
		l.pendingReads[base] = pending
	}
	if !containsString(pending[key], reader) {
		pending[key] = append(pending[key], reader)
	}
}

// readFieldSlot returns the element slot a READ of container.field draws its taint from,
// creating it if nothing has mentioned that field yet. It shares one node with the write
// side, so the merge that later ties two objects together (aliasReceiverSelf) connects the
// read to the write whichever of the two the lowering walked first.
func (l *lowerer) readFieldSlot(container, key, loc string) string {
	ci := l.record(container)
	if id := ci.elems[key]; id != "" {
		return id
	}
	id := l.node("Elem", loc, nil)
	ci.elems[key] = id
	// a read of this key registered before the slot existed still wants it. Slots are
	// order-independent already — every write to a key routes into the ONE slot node, so a read
	// edge drawn now carries every write, whenever it was lowered.
	for _, reader := range ci.reads[key] {
		l.flow(id, reader)
	}
	return id
}

// structFieldSlot returns the stable node holding the taint of ONE declared struct field of
// ONE project type — `Rule.Spec` — shared by every value of that type. Created on first use
// from either side, so a read lowered before the write that fills it still sees it.
//
// The object-sensitive slots (elemNode) join a field write to a field read only when both
// run through the same object node, which needs a call site aliasing the two. Go's idiom has
// none: one function stores into a `*Rule` parameter, a method on Rule reads the field back,
// and the object they share is chosen by the caller of both — often in another package. The
// value dead-ends at the store. Keying the slot on the TYPE instead of the object joins them,
// at the cost of merging distinct values of that type: FN-safe, and narrow because it needs a
// field of a type DECLARED in the scanned code on both ends.
//
// The id is derived from the key, not minted from the node counter, so the slot is the same
// node whichever module reaches it first and an incremental scan that re-lowers only some of
// them still agrees on it.
func (l *lowerer) structFieldSlot(mod, typ, field, loc string) string {
	key := mod + "::" + typ + "." + field
	if id := l.structFields[key]; id != "" {
		return id
	}
	id := l.nodeWithID("structfield#"+key, "Elem", loc, nil)
	l.structFields[key] = id
	return id
}

// structFieldOwner resolves the project type whose field a `base.field` access names, for a
// base written as a plain identifier: a parameter or local declared to be that type, or the
// receiver of the enclosing Go method. Reports false for anything else — a library type, an
// untyped local, a chained expression — so nothing outside a declared struct gets a slot.
func (l *lowerer) structFieldOwner(base string, sc *scope) (mod, typ string, ok bool) {
	if base == "" || !goStructFields(l.curFile) {
		return "", "", false
	}
	if t, has := sc.typ[base]; has && t[0] != "" && t[1] != "" {
		return t[0], t[1], true
	}
	if base == l.goRecv[0] && l.goRecv[1] != "" && l.curClass != "" {
		return l.curModule, l.goRecv[1], true
	}
	return "", "", false
}

// goStructFields gates type-keyed field slots to Go. Every other frontend here either models
// a field write as a method-less path call, which the object-sensitive slots already handle,
// or drops it; turning the coarser type-keyed join on for them would move detection for
// languages this does not need to change.
func goStructFields(file string) bool { return strings.HasSuffix(file, ".go") }

// pyAttrStores gates the object-sensitive store for a dotted assignment target to Python. It is
// the one frontend that spells an object attribute store as a dotted Assign target rather than a
// method-less path call (which the object-sensitive slots already handle) or a declared-type
// field (Go, whose structFieldSlot route above is the measured one). Joining those on the object
// as well would move detection for languages this change was not measured on — the same line
// goStructFields and ccArrayFields draw.
func pyAttrStores(file string) bool { return moduleTech(file) == "python" }

// ccArrayFields gates array-element field slots to the cpp frontend's files — the extension
// set registry.go hands that frontend. A subscripted field access `arr[i].field` is lowered
// by every frontend with an Index expression, and joining it on the array would move
// detection for languages this change was not measured on. The c arm of the same converter
// keeps its current behaviour until the cpp turn-on is measured, the same line goStructFields
// draws for type-keyed slots.
func ccArrayFields(file string) bool {
	file = strings.ToLower(file)
	for _, ext := range [...]string{".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh"} {
		if strings.HasSuffix(file, ext) {
			return true
		}
	}
	return false
}

// arrayFieldKey is the container key of one FIELD of a subscripted struct element — the slot
// `arr[i].field` stores into and reads back. It lives on the ARRAY's record beside the
// whole-element keys, so it cannot be spelled by one: a literal element key is a source-level
// string or integer, and no string literal contains a NUL byte.
func arrayFieldKey(field string) string { return "\x00" + field }

// importStoreOwner resolves the library type a keyed store's receiver was declared with, so a
// write and a read of the same key can be joined on it.
//
// The object-sensitive slots (elemNode) join `c.set(k, v)` to `c.get(k)` only when both run
// through the SAME object node, which needs a call site aliasing the two. A request-scoped
// context object has none anywhere in the scanned code: the framework — not the program —
// hands the same object to the middleware that stores and the handler that reads, so the two
// receivers are unrelated parameter nodes and the value dead-ends at the setter.
//
// What the two functions DO share is the type each annotated its parameter with, and that type
// names a library: the declaration is `c: Context` over `import { Context } from "hono"`. The
// join key is therefore the IMPORT (package plus symbol), which is why it is resolved from the
// import table rather than from classModule — the latter only answers for a class the scan
// itself declares, and a library class is precisely the case here. Restricting the receiver to
// a parameter node is what keeps the join off objects the function built itself, which stay on
// the object-sensitive slots a call site can alias.
//
// The cost is the one structFieldSlot already accepts for keying on a type instead of an
// object: distinct values of that type merge. Here the values are the requests the framework
// threaded through both functions, which is the merge being asked for; a request whose store
// was never written by this code reads the slot the other request filled, so the join is an
// over-approximation and not a claim about one runtime object.
func (l *lowerer) importStoreOwner(recv string) (string, bool) {
	name := l.paramDeclType[recv]
	if name == "" {
		return "", false
	}
	if _, ok := l.classModule(name, l.importTables[l.curModule]); ok {
		return "", false // declared by the scan: its own methods resolve, keep object-sensitivity
	}
	imp, ok := l.importTables[l.curModule][name]
	if !ok || imp.kind != "sym" || imp.module == "" || imp.symbol == "" {
		return "", false
	}
	return imp.module + "::" + imp.symbol, true
}

// importStoreSlot returns the stable node holding the taint stored under one key of one
// imported library type — `c.set("input", v)` in one function, `c.get("input")` in another —
// created on first use from either side, so a read lowered before the write that fills it
// still sees it. The id is derived from the key, not minted from the node counter, so the slot
// is the same node whichever module reaches it first and an incremental scan that re-lowers
// only some of them still agrees on it.
func (l *lowerer) importStoreSlot(owner, key, loc string) string {
	k := owner + "\x00" + key
	if id := l.importStoreSlots[k]; id != "" {
		return id
	}
	id := l.nodeWithID("importstore#"+k, "Elem", loc, nil)
	l.importStoreSlots[k] = id
	return id
}

// elemNode returns the synthetic node holding container[key]'s taint (created on first use).
// The caller is a WRITE, so the record is marked as modelling this object's writes.
func (l *lowerer) elemNode(container, key, loc string) string {
	l.cinfo(container)
	return l.readFieldSlot(container, key, loc)
}

// constKey resolves a subscript/argument expression to a constant key string (a string or
// integer literal, or a const-propagated variable), used to disambiguate container slots.
func (l *lowerer) constKey(e nir.Expr, sc *scope) (string, bool) {
	switch v := e.(type) {
	case nir.Const:
		if s := unquoteLit(v.Value); s != "" {
			return s, true
		}
	case nir.Name:
		if cv := sc.cnst[v.ID]; cv != "" {
			return cv, true
		}
	}
	return "", false
}

// constInt evaluates an integer-constant expression (literals, const-propagated int vars,
// and integer arithmetic), returning ok=false if any operand isn't a compile-time integer.
// Used to fold opaque branch conditions; integer division/modulo use Go (== Java/C) truncation.
func (l *lowerer) constInt(e nir.Expr, sc *scope) (int64, bool) {
	parse := func(s string) (int64, bool) {
		n, err := strconv.ParseInt(strings.TrimSpace(s), 0, 64)
		return n, err == nil
	}
	switch v := e.(type) {
	case nir.Const:
		return parse(v.Value)
	case nir.Name:
		if cv := sc.cnst[v.ID]; cv != "" {
			return parse(cv)
		}
	case nir.Thru:
		return l.constInt(v.Inner, sc)
	case nir.BinOp:
		a, ok1 := l.constInt(v.Left, sc)
		b, ok2 := l.constInt(v.Right, sc)
		if !ok1 || !ok2 {
			return 0, false
		}
		switch v.Op {
		case "+":
			return a + b, true
		case "-":
			return a - b, true
		case "*":
			return a * b, true
		case "/":
			if b != 0 {
				return a / b, true
			}
		case "%":
			if b != 0 {
				return a % b, true
			}
		}
	case nir.Format:
		// `a + b` lowers to Format (concat-or-arithmetic); integer addition when both sides
		// are integer constants (a string concat fails constInt on its parts and is ignored).
		if len(v.Parts) == 2 {
			if a, ok1 := l.constInt(v.Parts[0], sc); ok1 {
				if b, ok2 := l.constInt(v.Parts[1], sc); ok2 {
					return a + b, true
				}
			}
		}
	}
	return 0, false
}

// constStrVal evaluates a string/char-valued constant expression — a literal, a
// const-propagated variable, or `s.charAt(i)` on a constant string — used to fold a
// switch subject so the matching case can be selected. Returns ok=false otherwise.
func (l *lowerer) constStrVal(e nir.Expr, sc *scope) (string, bool) {
	switch v := e.(type) {
	case nir.Const:
		s := unquoteLit(v.Value)
		return s, s != ""
	case nir.Name:
		if cv := sc.cnst[v.ID]; cv != "" {
			return cv, true
		}
	case nir.Thru:
		return l.constStrVal(v.Inner, sc)
	case nir.Index:
		if base, ok := l.constStrVal(v.Base, sc); ok { // s[i] on a constant string
			if idx, ok := l.constInt(v.Key, sc); ok && idx >= 0 && int(idx) < len(base) {
				return string(base[idx]), true
			}
		}
		// array-literal index: ['kind'][0]  → the i-th element if constant.
		if seq, ok := l.seqOf(v.Base); ok {
			if idx, ok := l.constInt(v.Key, sc); ok && idx >= 0 && int(idx) < len(seq) {
				return l.constStrVal(seq[idx], sc)
			}
		}
	case nir.Attr:
		// object-literal property: { name: 'mode' }.name  → the matching pair's value.
		if seq, ok := l.seqOf(v.Base); ok {
			for _, p := range seq {
				if pr, ok := p.(nir.Pair); ok && pr.Key == v.Attr {
					return l.constStrVal(pr.Value, sc)
				}
			}
		}
	case nir.Call:
		if v.Method == "charAt" && len(v.Args) == 1 {
			if attr, ok := v.Callee.(nir.Attr); ok {
				if base, ok := l.constStrVal(attr.Base, sc); ok {
					if idx, ok := l.constInt(v.Args[0], sc); ok && idx >= 0 && int(idx) < len(base) {
						return string(base[idx]), true
					}
				}
			}
		}
	}
	return "", false
}

// constBool evaluates a boolean-constant expression (comparisons of integer/string
// constants, !/&&/||, and true/false). Returns ok=false when not compile-time constant —
// the caller then keeps both branches (sound, never prunes a live branch).
// seqOf returns the elements of an array/object literal expression (peeling Thru).
func (l *lowerer) seqOf(e nir.Expr) ([]nir.Expr, bool) {
	switch v := e.(type) {
	case nir.Seq:
		return v.Parts, true
	case nir.Thru:
		return l.seqOf(v.Inner)
	}
	return nil, false
}

func (l *lowerer) constBool(e nir.Expr, sc *scope) (bool, bool) {
	if fact, ok := l.nonNegativeLenFact(e, sc); ok {
		return fact, true
	}
	switch v := e.(type) {
	case nir.Thru:
		return l.constBool(v.Inner, sc)
	case nir.Const:
		switch v.Value {
		case "true", "True":
			return true, true
		case "false", "False":
			return false, true
		}
	case nir.Name:
		switch sc.cnst[v.ID] {
		case "true", "True":
			return true, true
		case "false", "False":
			return false, true
		}
	case nir.Unary:
		if v.Op == "!" || v.Op == "not" {
			if b, ok := l.constBool(v.Operand, sc); ok {
				return !b, true
			}
		}
	case nir.BinOp:
		switch v.Op {
		case "&&", "and":
			if a, ok1 := l.constBool(v.Left, sc); ok1 {
				if b, ok2 := l.constBool(v.Right, sc); ok2 {
					return a && b, true
				}
			}
		case "||", "or":
			if a, ok1 := l.constBool(v.Left, sc); ok1 {
				if b, ok2 := l.constBool(v.Right, sc); ok2 {
					return a || b, true
				}
			}
		case ">", "<", ">=", "<=", "==", "!=":
			if a, ok1 := l.constInt(v.Left, sc); ok1 {
				if b, ok2 := l.constInt(v.Right, sc); ok2 {
					switch v.Op {
					case ">":
						return a > b, true
					case "<":
						return a < b, true
					case ">=":
						return a >= b, true
					case "<=":
						return a <= b, true
					case "==":
						return a == b, true
					case "!=":
						return a != b, true
					}
				}
			}
			if v.Op == "==" || v.Op == "!=" { // string/char constant equality
				if sa, oka := l.constKey(v.Left, sc); oka {
					if sb, okb := l.constKey(v.Right, sc); okb {
						eq := sa == sb
						if v.Op == "!=" {
							eq = !eq
						}
						return eq, true
					}
				}
			}
		}
	}
	return false, false
}

// compositeKey joins a two-part container key — `cfg.set(section, key, v)` /
// `cfg.get(section, key)` — into one slot name. Both parts must be constant; a dynamic
// part means the slot is unknown and the caller falls back to the sound whole-container
// behaviour. The separator cannot appear in a resolved constant key part.
func (l *lowerer) compositeKey(a, b nir.Expr, sc *scope) (string, bool) {
	ka, oka := l.constKey(a, sc)
	if !oka {
		return "", false
	}
	kb, okb := l.constKey(b, sc)
	if !okb {
		return "", false
	}
	return ka + "\x00" + kb, true
}

// containerRead resolves an element-sensitive read of recv[key] into result. Returns false
// when it can't (recv was never written as a container, or a dirty container is read with a
// dynamic key) so the caller falls back to conservative whole-container/key flow.
//
// A constant key that was never written (and no dynamic write happened) reads CLEAN. A dynamic
// key on a clean tracked container reads "one of the known slots": route all slot taint, but do
// not taint the selected value merely because the selector is user-controlled. This preserves
// whitelist maps such as `$files[$request_key]` whose values are compile-time constants.
func (l *lowerer) containerRead(recv, result string, keyExpr nir.Expr, sc *scope) bool {
	ci := l.containers[recv]
	if ci == nil || !ci.modelsWrites {
		return false
	}
	key, ok := l.constKey(keyExpr, sc)
	if !ok {
		if ci.dirty {
			return false // unknown write plus dynamic key — any value may be present
		}
		for _, elem := range ci.elems {
			l.flow(elem, result)
		}
		return true
	}
	return l.containerReadKey(recv, result, key, true)
}

// containerReadKey routes the taint of one resolved slot. ok=false (the key had a dynamic
// part) means the slot is unknown, so the caller must fall back to the whole container.
func (l *lowerer) containerReadKey(recv, result, key string, ok bool) bool {
	if !ok {
		return false
	}
	ci := l.containers[recv]
	if ci == nil || !ci.modelsWrites {
		return false
	}
	switch {
	case ci.dirty:
		// a shift/invalidating op happened — slot taint is unreliable, read the whole
		// container (sound) even if a stale element node still exists for this key.
		l.flow(recv, result)
	case ci.elems[key] != "":
		l.flow(ci.elems[key], result)
	}
	// neither dirty nor a known tainted slot → clean (the precision win)
	return true
}

// keyedContainerGet resolves a container `get` read element-sensitively, covering both the
// single-key form (`m.get(key)`) and the two-part-key form (`cfg.get(section, key)`) on a
// container a 3-arg keyed write marked composite. Reports whether it resolved the read; false
// means the caller flows the whole receiver (chained call, dynamic key, untracked container).
func (l *lowerer) keyedContainerGet(call nir.Call, recv, result string, sc *scope) bool {
	if call.Method != "get" {
		return false
	}
	switch len(call.Args) {
	case 1:
		// the other half of the import-store write in containerWrite: a read through the
		// matching getter of a library context object draws on the slot the storing function
		// filled, whether or not THIS receiver was ever written as a container (it never is —
		// the write happened in another function, against another parameter node). Additive:
		// the object-sensitive read below still runs and decides its own answer.
		if owner, ok := l.importStoreOwner(recv); ok {
			if key, ok := l.constKey(call.Args[0], sc); ok {
				l.flow(l.importStoreSlot(owner, key, call.Loc), result)
			}
		}
		return l.containerRead(recv, result, call.Args[0], sc)
	case 2:
		// Only for a composite container: on a plain dict this is `get(key, default)`,
		// where arg1 is a fallback value, not part of the key.
		ci := l.containers[recv]
		if ci == nil || !ci.composite {
			return false
		}
		key, ok := l.compositeKey(call.Args[0], call.Args[1], sc)
		return l.containerReadKey(recv, result, key, ok)
	}
	return false
}

// containerWrite records an element-sensitive write into recv and keeps the whole container
// tainted (for whole-container reads / dynamic-key gets). Recognised keyed/append mutators
// taint a specific slot; any other mutator marks the container dirty (unknown slot).
func (l *lowerer) containerWrite(call nir.Call, args []string, recv string, sc *scope) {
	switch {
	case keyedMutators[call.Method] && len(args) == 2:
		// map.put(key, val) / list.set(i, val) — EXACTLY two args.
		l.flow(args[1], recv)
		if key, ok := l.constKey(call.Args[0], sc); ok {
			l.flow(args[1], l.elemNode(recv, key, call.Loc))
			// a store on a library context object a DIFFERENT function reads back: the call
			// site that would alias the two receivers is inside the framework, not the scan.
			if owner, ok := l.importStoreOwner(recv); ok {
				l.flow(args[1], l.importStoreSlot(owner, key, call.Loc))
			}
		} else {
			l.cinfo(recv).dirty = true
		}
	case keyedMutators[call.Method] && len(args) == 3:
		// two-part key: `cfg.set(section, key, val)` (configparser). The value lands in the
		// (section, key) slot, so a later `cfg.get(section, otherKey)` reads clean. Marking
		// the container composite keeps the matching 2-arg read element-sensitive; a dict or
		// list never takes this branch, so their `get(key, default)` stays untouched.
		l.flow(args[2], recv)
		ci := l.cinfo(recv)
		ci.composite = true
		if key, ok := l.compositeKey(call.Args[0], call.Args[1], sc); ok {
			l.flow(args[2], l.elemNode(recv, key, call.Loc))
		} else {
			ci.dirty = true
		}
	case call.Method == "__setitem__" && len(args) >= 1:
		// synthetic subscript store, args = [value, key]
		l.flow(args[0], recv)
		if len(call.Args) >= 2 {
			if key, ok := l.constKey(call.Args[1], sc); ok {
				l.flow(args[0], l.elemNode(recv, key, call.Loc))
				return
			}
		}
		l.cinfo(recv).dirty = true
	case appendMutators[call.Method] && len(args) == 1:
		// list.add(val) / sb.append(val) — EXACTLY one arg (a 2-arg add(i, e) is an insert
		// that shifts indices, handled by the sound default below).
		l.flow(args[0], recv)
		ci := l.cinfo(recv)
		l.flow(args[0], l.elemNode(recv, strconv.Itoa(ci.nextIdx), call.Loc))
		ci.nextIdx++
	default:
		// bulk / wrong-arity / unknown mutator (putAll/addAll/insert/configparser.set/…):
		// every arg taints the container and any constant slot may now be tainted — mark
		// dirty so later keyed reads fall back to the whole container (sound, never an FN).
		for _, a := range args {
			l.flow(a, recv)
		}
		l.cinfo(recv).dirty = true
	}
}

// constStr returns the string value of a literal expression (unquoted), or "".
func constStr(e nir.Expr) string {
	if c, ok := e.(nir.Const); ok {
		return unquoteLit(c.Value)
	}
	return ""
}

// propConst const-folds a config-property read — `props.getProperty("key" [, default])` —
// to the bundled property value (or the literal default when the key is unset). Only
// `getProperty` is resolved: user-input readers (getParameter/getHeader/…) must stay
// tainted sources, never folded to constants. Returns ("", false) when undeterminable.
func (l *lowerer) propConst(e nir.Expr) (string, bool) {
	call, ok := e.(nir.Call)
	if !ok || call.Method != "getProperty" || len(call.Args) == 0 {
		return "", false
	}
	key := constStr(call.Args[0])
	if key == "" {
		return "", false
	}
	if v, ok := l.prog.Properties[key]; ok {
		return v, true
	}
	if len(call.Args) >= 2 { // fall back to the inline default argument, if literal
		if d := constStr(call.Args[1]); d != "" {
			return d, true
		}
	}
	return "", false
}

// mergeBindings reconciles variable bindings after branches (flow-sensitive JOIN): a
// variable reassigned in any branch becomes a Phi flowing from every branch's value AND the
// pre-branch value (a branch may not execute). A variable tainted on ANY path therefore
// stays tainted past the join — last-write-wins, which silently dropped taint from a sibling
// branch, is gone. Straight-line reassignment (e.g. x = sanitize(x)) is NOT a branch and is
// unaffected, so sanitizers still work.
// mergeDeltas joins the branches' final bindings with Phi nodes, exactly as the full-map
// merge did, but driven by each branch's journal delta: a variable no branch wrote can
// never need a Phi, so scanning the whole scope per branch bought nothing. `before` is the
// union of the branches' pre-branch values; a variable absent from it was unbound before
// the branch, which reads as "" exactly as it did from the old snapshot map.
//
// regions names the control region each delta was lowered in, positionally. When every
// operand of a merge came from a branch the merge itself knows the region of — no operand
// survives from before the branch, and none arrives from a delta with no region — the Phi
// records those regions in `merge_branches`. That is what makes a check applied on ONE
// incoming branch of a join legible: a guard is only branch-covering when every branch that
// can deliver the joined value carries one, and the region is what says which branch it sat in.
func (l *lowerer) mergeDeltas(sc *scope, before map[string]string, deltas []map[string]branchEnd, regions []string) {
	changed := map[string]bool{}
	for _, d := range deltas {
		for v, e := range d {
			if e.present && e.val != before[v] {
				changed[v] = true
			}
		}
	}
	var vars []string
	for v := range changed {
		vars = append(vars, v)
	}
	sort.Strings(vars)
	for _, v := range vars {
		srcs := map[string]bool{}
		var branches []string
		unattributed := false
		for i, d := range deltas {
			val := ""
			branch := ""
			if e, ok := d[v]; ok {
				if e.present {
					val = e.val
					if val != "" && i < len(regions) {
						branch = regions[i]
					}
				}
			} else {
				val = before[v] // this branch never touched v, so it ended at the pre-branch value
			}
			if val == "" {
				val = before[v]
			}
			if val != "" {
				srcs[val] = true
			}
			switch {
			case branch != "":
				branches = append(branches, branch)
			case val != "":
				unattributed = true // a value this branch did not itself produce
			}
		}
		if before[v] != "" {
			srcs[before[v]] = true // the branch(es) may not run — keep the pre-branch value
			unattributed = true
		}
		var props map[string]string
		if !unattributed && len(branches) > 0 {
			props = map[string]string{"merge_branches": strings.Join(branches, "\x00")}
		}
		phi := l.node("Phi", "?:0", props)
		var srcIDs []string
		for s := range srcs {
			srcIDs = append(srcIDs, s)
		}
		sort.Strings(srcIDs)
		for _, s := range srcIDs {
			l.flow(s, phi)
		}
		l.phiOperands[phi] = srcIDs
		sc.setNode(v, phi)
		sc.delCnst(v) // a merged value is no longer a known constant
	}
}

// scope holds variable -> node bindings and variable -> (module, class) types.
type scope struct {
	node map[string]string
	typ  map[string][2]string
	cnst map[string]string // variable -> its string-constant value (lightweight const-prop)
	iter map[string][]string
	lex  map[string]bool // JS/TS captured lexical bindings shared across nested functions

	// jn journals writes to node; jc, jt, jl and ji do the same for cnst, typ, lex and iter. The
	// journals record only while a frame is open, and the two kinds of frame differ on
	// purpose: a BRANCH restores node and iter, because constants and types learned in one
	// arm deliberately remain visible to the next, while a FUNCTION body restores all
	// five, because a nested function's bindings must not leak into its parent. A clone
	// starts with everything zeroed: marks never span scope objects.
	jn          []nodeWrite
	jc          []cnstWrite
	jt          []typWrite
	jl          []lexWrite
	ji          []iterWrite
	branchDepth int
	funcDepth   int
}

func newScope() *scope {
	return &scope{node: map[string]string{}, typ: map[string][2]string{}, cnst: map[string]string{}, iter: map[string][]string{}, lex: map[string]bool{}}
}

// clone snapshots the scope's current state for an independent consumer (a function body,
// a deferred call). The journal is deliberately NOT carried over: marks never span scope
// objects, and the clone's writes are nobody else's to undo.
func (s *scope) clone() *scope {
	c := newScope()
	for k, v := range s.node {
		c.node[k] = v
	}
	for k, v := range s.typ {
		c.typ[k] = v
	}
	for k, v := range s.cnst {
		c.cnst[k] = v
	}
	maps.Copy(c.iter, s.iter) // values are immutable once stored
	for k, v := range s.lex {
		c.lex[k] = v
	}
	return c
}

// deferredCall is one registration from a nir.Defer, held until its function body ends.
// region is where the `defer` was written and sc is the scope as of that point — a
// deferred call's arguments are evaluated at registration, not at return.
type deferredCall struct {
	body   []nir.Stmt
	region string
	sc     *scope
}

// flushDeferred lowers the innermost function's deferred calls and pops its frame.
//
// They are emitted here, after the entire body, rather than where they were written: a
// node's `order` is assigned when it is lowered, so emitting last is what gives a deferred
// release a higher order than everything the body acquired — the second half of what
// solvers.PostDominates asks for. The first half is the region, and each call keeps the one
// its `defer` was written in, which is what distinguishes a release that really does run on
// every path from one registered inside a branch that may never be taken.
//
// Reverse order matches the LIFO order defers actually run in, so two of them are ordered
// correctly relative to each other as well.
func (l *lowerer) flushDeferred() {
	frame := l.deferred[len(l.deferred)-1]
	l.deferred = l.deferred[:len(l.deferred)-1]
	save := l.region
	l.unwind++
	for i := len(frame) - 1; i >= 0; i-- {
		l.region = frame[i].region
		l.block(frame[i].body, frame[i].sc)
	}
	l.unwind--
	l.region = save
}

// nodeWrite is one journaled write to scope.node: the key and what it held before.
type nodeWrite struct {
	key string
	old string
	had bool
}

// branchEnd is a branch's final binding for one journaled variable.
type branchEnd struct {
	val     string
	present bool
}

func (s *scope) markNode() int { return len(s.jn) }

// setNode writes a variable binding, journaling the previous value while a branch is being
// lowered so the write can be undone before the branch's sibling is lowered from the same
// starting state. This is what replaced the full map copies the branch lowering used to
// take: a snapshot-and-restore that was O(scope width) per branch — quadratic within one
// function, which is how a single large generated file could exhaust memory — is now
// O(writes in the branch). Straight-line code (branchDepth 0) pays nothing.
func (s *scope) setNode(k, v string) {
	if s.branchDepth > 0 || s.funcDepth > 0 {
		old, had := s.node[k]
		s.jn = append(s.jn, nodeWrite{key: k, old: old, had: had})
	}
	s.node[k] = v
}

// undoNode unwinds every journaled write back to mark, restoring scope.node to the state
// it had when the mark was taken.
func (s *scope) undoNode(mark int) {
	for i := len(s.jn) - 1; i >= mark; i-- {
		e := s.jn[i]
		if e.had {
			s.node[e.key] = e.old
		} else {
			delete(s.node, e.key)
		}
	}
	s.jn = s.jn[:mark]
}

type cnstWrite struct {
	key string
	old string
	had bool
}

type typWrite struct {
	key string
	old [2]string
	had bool
}

type lexWrite struct {
	key string
	old bool
	had bool
}

type iterWrite struct {
	key string
	old []string
	had bool
}

type iterEnd struct {
	values  []string
	present bool
}

// setCnst, delCnst, setTyp and setLex journal only inside a FUNCTION frame. Branch
// lowering never restored these maps, so journaling them at branch depth would change
// which facts survive an arm.
func (s *scope) setCnst(k, v string) {
	if s.funcDepth > 0 {
		old, had := s.cnst[k]
		s.jc = append(s.jc, cnstWrite{key: k, old: old, had: had})
	}
	s.cnst[k] = v
}

func (s *scope) delCnst(k string) {
	if s.funcDepth > 0 {
		if old, had := s.cnst[k]; had {
			s.jc = append(s.jc, cnstWrite{key: k, old: old, had: had})
		}
	}
	delete(s.cnst, k)
}

func (s *scope) setTyp(k string, v [2]string) {
	if s.funcDepth > 0 {
		old, had := s.typ[k]
		s.jt = append(s.jt, typWrite{key: k, old: old, had: had})
	}
	s.typ[k] = v
}

func (s *scope) setLex(k string, v bool) {
	if s.funcDepth > 0 {
		old, had := s.lex[k]
		s.jl = append(s.jl, lexWrite{key: k, old: old, had: had})
	}
	s.lex[k] = v
}

// setIter and delIter journal iteration facts in both branch and function
// frames. Values are immutable once stored, so restoring a slice header is
// enough; no backing array is copied.
func (s *scope) setIter(k string, values []string) {
	if s.branchDepth > 0 || s.funcDepth > 0 {
		old, had := s.iter[k]
		s.ji = append(s.ji, iterWrite{key: k, old: old, had: had})
	}
	s.iter[k] = values
}

func (s *scope) delIter(k string) {
	if s.branchDepth > 0 || s.funcDepth > 0 {
		if old, had := s.iter[k]; had {
			s.ji = append(s.ji, iterWrite{key: k, old: old, had: true})
		}
	}
	delete(s.iter, k)
}

func (s *scope) clearIter() {
	for k := range s.iter {
		s.delIter(k)
	}
}

func (s *scope) undoCnst(mark int) {
	for i := len(s.jc) - 1; i >= mark; i-- {
		e := s.jc[i]
		if e.had {
			s.cnst[e.key] = e.old
		} else {
			delete(s.cnst, e.key)
		}
	}
	s.jc = s.jc[:mark]
}

func (s *scope) undoTyp(mark int) {
	for i := len(s.jt) - 1; i >= mark; i-- {
		e := s.jt[i]
		if e.had {
			s.typ[e.key] = e.old
		} else {
			delete(s.typ, e.key)
		}
	}
	s.jt = s.jt[:mark]
}

func (s *scope) undoLex(mark int) {
	for i := len(s.jl) - 1; i >= mark; i-- {
		e := s.jl[i]
		if e.had {
			s.lex[e.key] = e.old
		} else {
			delete(s.lex, e.key)
		}
	}
	s.jl = s.jl[:mark]
}

func (s *scope) undoIter(mark int) {
	for i := len(s.ji) - 1; i >= mark; i-- {
		e := s.ji[i]
		if e.had {
			s.iter[e.key] = e.old
		} else {
			delete(s.iter, e.key)
		}
	}
	s.ji = s.ji[:mark]
}

// funcMark opens a function frame across all five journals. undoFunc closes it,
// restoring the enclosing scope exactly. This is
// what replaced copying the whole scope per nested function — on generated code, which is
// dense in hoisted closures, that copy was the largest single allocation left.
type funcMark struct {
	n, c, t, x, i int
}

func (s *scope) markFunc() funcMark {
	m := funcMark{n: len(s.jn), c: len(s.jc), t: len(s.jt), x: len(s.jl), i: len(s.ji)}
	s.funcDepth++
	return m
}

func (s *scope) undoFunc(m funcMark) {
	s.funcDepth--
	s.undoIter(m.i)
	s.undoLex(m.x)
	s.undoTyp(m.t)
	s.undoCnst(m.c)
	s.undoNode(m.n)
}

// iterDelta reports the final state of every iteration fact written since
// mark. Call it before undoIter, just like nodeDelta.
func (s *scope) iterDelta(mark int) map[string]iterEnd {
	if len(s.ji) == mark {
		return nil
	}
	delta := make(map[string]iterEnd)
	for i := mark; i < len(s.ji); i++ {
		values, ok := s.iter[s.ji[i].key]
		delta[s.ji[i].key] = iterEnd{values: values, present: ok}
	}
	return delta
}

// mergeIterationDeltas keeps only facts with the same value after every
// possible arm. An absent key in a delta means that arm left the pre-branch
// value untouched. Only keys actually written by an arm are visited, so the
// merge is proportional to branch writes rather than scope width.
func (s *scope) mergeIterationDeltas(deltas ...map[string]iterEnd) {
	var touched map[string]bool
	for _, delta := range deltas {
		for key := range delta {
			if touched == nil {
				touched = map[string]bool{}
			}
			touched[key] = true
		}
	}
	if len(touched) == 0 {
		return
	}
	state := func(delta map[string]iterEnd, key string) iterEnd {
		if end, ok := delta[key]; ok {
			return end
		}
		values, ok := s.iter[key]
		return iterEnd{values: values, present: ok}
	}
	for key := range touched {
		want := state(deltas[0], key)
		stable := true
		for _, delta := range deltas[1:] {
			got := state(delta, key)
			if want.present != got.present || !slices.Equal(want.values, got.values) {
				stable = false
				break
			}
		}
		current, present := s.iter[key]
		switch {
		case stable && want.present && (!present || !slices.Equal(current, want.values)):
			s.setIter(key, want.values)
		case (!stable || !want.present) && present:
			s.delIter(key)
		}
	}
}

// nodeDelta reports the branch lowered since mark as (final binding per written variable,
// pre-branch value per written variable) — the two things the Phi merge needs, at a cost
// proportional to the branch's writes rather than to the scope's size. Call it BEFORE
// undoNode; the journal entries it reads are truncated by the undo.
func (s *scope) nodeDelta(mark int) (map[string]branchEnd, map[string]string) {
	if len(s.jn) == mark {
		return nil, nil
	}
	delta := make(map[string]branchEnd)
	before := make(map[string]string)
	for i := mark; i < len(s.jn); i++ {
		e := s.jn[i]
		if _, seen := delta[e.key]; !seen && e.had {
			before[e.key] = e.old
		}
		cur, ok := s.node[e.key]
		delta[e.key] = branchEnd{val: cur, present: ok}
	}
	return delta, before
}

func (l *lowerer) promoteCapturedJSBindings(stmts []nir.Stmt, params []string, sc *scope, loc string) {
	if !isJSLikeModule(l.curFile) {
		return
	}
	for name := range l.freeNames(stmts, params) {
		if sc.node[name] != "" {
			l.ensureLexicalBinding(sc, name, loc)
		}
	}
}

func (l *lowerer) ensureLexicalBinding(sc *scope, name, loc string) {
	if name == "" || sc.node[name] == "" || sc.lex[name] {
		return
	}
	if loc == "" {
		loc = "?:0"
	}
	// A slot promoted from another slot stands for the same binding that one did, so the
	// source is resolved here rather than at the read: a parameter captured through two levels
	// of nesting is still recognised as one. See dynamicFunctionParamCall.
	src := sc.node[name]
	if under, ok := l.lexSrc[src]; ok {
		src = under
	}
	slot := l.nodeInline("Name", loc, map[string]string{"lexical_binding": "true"}, name, name, "", "")
	l.flow(sc.node[name], slot)
	if l.lexSrc == nil {
		l.lexSrc = make(map[string]string)
	}
	l.lexSrc[slot] = src
	sc.setNode(name, slot)
	sc.setLex(name, true)

}

func (l *lowerer) freeNames(stmts []nir.Stmt, params []string) map[string]bool {
	local := map[string]bool{}
	for _, p := range params {
		local[p] = true
	}
	l.collectLocalDecls(stmts, local)

	used := map[string]bool{}
	for _, st := range stmts {
		l.collectStmtNames(st, used)
	}
	for name := range local {
		delete(used, name)
	}
	return used
}

func (l *lowerer) collectLocalDecls(stmts []nir.Stmt, local map[string]bool) {
	for _, st := range stmts {
		switch s := st.(type) {
		case nir.BodyRef:
			if s.Summarized {
				for _, name := range s.Summary.LocalDecls {
					local[name] = true
				}
			} else {
				l.eachDeferred(s, func(chunk []nir.Stmt) { l.collectLocalDecls(chunk, local) })
			}
		case nir.Assign:
			if s.Decl {
				for _, t := range s.Targets {
					if t != "" && !strings.ContainsAny(t, ".[") {
						local[t] = true
					}
				}
			}
		case nir.FuncDef:
			if s.Name != "" {
				local[s.Name] = true
			}
		case nir.ClassDef:
			if s.Name != "" {
				local[s.Name] = true
			}
		case nir.Block:
			l.collectLocalDecls(s.Stmts, local)
		case nir.If:
			l.collectLocalDecls(s.Then, local)
			l.collectLocalDecls(s.Else, local)
		case nir.Loop:
			for _, name := range s.Vars {
				if name != "" && !strings.ContainsAny(name, ".[") {
					local[name] = true
				}
			}
			l.collectLocalDecls(s.Body, local)
		case nir.Switch:
			for _, c := range s.Cases {
				l.collectLocalDecls(c, local)
			}
			l.collectLocalDecls(s.Default, local)
		case nir.Try:
			l.collectLocalDecls(s.Body, local)
			for _, h := range s.Handlers {
				l.collectLocalDecls(h, local)
			}
			l.collectLocalDecls(s.Finally, local)
		case nir.Defer:
			l.collectLocalDecls(s.Body, local)
		}
	}
}

func (l *lowerer) collectStmtNames(st nir.Stmt, used map[string]bool) {
	switch s := st.(type) {
	case nir.BodyRef:
		if s.Summarized {
			for _, name := range s.Summary.UsedNames {
				used[name] = true
			}
		} else {
			l.eachDeferred(s, func(chunk []nir.Stmt) {
				for _, child := range chunk {
					l.collectStmtNames(child, used)
				}
			})
		}
	case nir.Assign:
		if !s.Decl {
			for _, t := range s.Targets {
				if t != "" && !strings.ContainsAny(t, ".[") {
					used[t] = true
				}
			}
		}
		l.collectExprNames(s.Value, used)
	case nir.AugAssign:
		if s.Target != "" {
			used[s.Target] = true
		}
		l.collectExprNames(s.Value, used)
	case nir.Return:
		l.collectExprNames(s.Value, used)
	case nir.Validation:
		l.collectExprNames(s.Evidence, used)
	case nir.Terminate:
		l.collectExprNames(s.Value, used)
	case nir.ExprStmt:
		l.collectExprNames(s.Value, used)
	case nir.Defer:
		for _, child := range s.Body {
			l.collectStmtNames(child, used)
		}
	case nir.Block:
		for _, child := range s.Stmts {
			l.collectStmtNames(child, used)
		}
	case nir.If:
		l.collectExprNames(s.Cond, used)
		for _, child := range s.Then {
			l.collectStmtNames(child, used)
		}
		for _, child := range s.Else {
			l.collectStmtNames(child, used)
		}
	case nir.Loop:
		l.collectExprNames(s.Cond, used)
		l.collectExprNames(s.Iter, used)
		for _, child := range s.Body {
			l.collectStmtNames(child, used)
		}
	case nir.Switch:
		l.collectExprNames(s.Subject, used)
		for _, labels := range s.Labels {
			for _, label := range labels {
				l.collectExprNames(label, used)
			}
		}
		for _, c := range s.Cases {
			for _, child := range c {
				l.collectStmtNames(child, used)
			}
		}
		for _, child := range s.Default {
			l.collectStmtNames(child, used)
		}
	case nir.Try:
		for _, child := range s.Body {
			l.collectStmtNames(child, used)
		}
		for _, h := range s.Handlers {
			for _, child := range h {
				l.collectStmtNames(child, used)
			}
		}
		for _, child := range s.Finally {
			l.collectStmtNames(child, used)
		}
	}
}

func (l *lowerer) collectExprNames(ex nir.Expr, used map[string]bool) {
	switch e := ex.(type) {
	case nil:
	case nir.Name:
		if e.ID != "" {
			used[e.ID] = true
		}
	case nir.Attr:
		l.collectExprNames(e.Base, used)
	case nir.Index:
		l.collectExprNames(e.Base, used)
		l.collectExprNames(e.Key, used)
	case nir.Call:
		l.collectExprNames(e.Callee, used)
		for _, a := range e.Args {
			l.collectExprNames(a, used)
		}
	case nir.Format:
		for _, p := range e.Parts {
			l.collectExprNames(p, used)
		}
	case nir.Seq:
		for _, p := range e.Parts {
			l.collectExprNames(p, used)
		}
	case nir.Pair:
		l.collectExprNames(e.Value, used)
	case nir.Thru:
		l.collectExprNames(e.Inner, used)
	case nir.BinOp:
		l.collectExprNames(e.Left, used)
		l.collectExprNames(e.Right, used)
	case nir.Unary:
		l.collectExprNames(e.Operand, used)
	case nir.Ternary:
		l.collectExprNames(e.Cond, used)
		l.collectExprNames(e.Then, used)
		l.collectExprNames(e.Else, used)
	}
}

type analysisEventSpec struct {
	path   string
	method string
}

var (
	analysisFunctionReturn  = analysisEventSpec{path: "analysis.function.return", method: "return"}
	analysisFunctionContext = analysisEventSpec{path: "analysis.function.context", method: "context"}
	analysisFunctionResult  = analysisEventSpec{path: "analysis.function.result", method: "result"}
	analysisClassContext    = analysisEventSpec{path: "analysis.class.context", method: "context"}
	analysisParameterEntry  = analysisEventSpec{path: "analysis.parameter.entry", method: "entry"}
	analysisParameterMember = analysisEventSpec{path: "analysis.parameter.member", method: "member"}
	analysisGlobalMutation  = analysisEventSpec{path: "analysis.global.mutation", method: "mutation"}
)

func (l *lowerer) functionContextAnalysisEvent(loc string, contextTokens []string) {
	if len(contextTokens) == 0 {
		return
	}
	if loc == "" {
		loc = "?:0"
	}
	l.nodeInline("Call", loc, nil, analysisFunctionContext.method, analysisFunctionContext.path, strings.Join(contextTokens, "\x00"), "")
}

// classContextTokenCap bounds the member EVIDENCE a class-context event carries: the
// tokens a real class accumulates (a method's text, its params, its returns) are wide,
// so the budget exists to keep one giant class from swelling the payload. A member's
// DECLARATION name is not evidence of that kind — it is one short token per member —
// and it is the only place a member's declared name reaches the data layer, so a fact
// that has to name a late-declared member (a serialized-form replacement declared
// against its readObject rejection) is unmatchable once the cap eats it. Declaration
// names are therefore exempt from the cap on both sides of the event.
const classContextTokenCap = 512

// classMemberDeclarationNameToken reports whether a member context token carries a
// declaration's own name, the `function_name:` a method declaration lowers to.
func classMemberDeclarationNameToken(tok string) bool {
	return strings.HasPrefix(tok, "function_name:")
}

func (l *lowerer) classContextAnalysisEvent(loc, name string, bases []string, memberTokens []string) {
	var tokens []string
	seen := map[string]bool{}
	add := func(tok string) {
		if tok == "" || seen[tok] {
			return
		}
		if len(tokens) >= classContextTokenCap && !classMemberDeclarationNameToken(tok) {
			return
		}
		seen[tok] = true
		tokens = append(tokens, tok)
	}
	if name != "" {
		add("class_name:" + name)
	}
	for _, base := range bases {
		add("class_base:" + base)
	}
	for _, tok := range memberTokens {
		add(tok)
	}
	if len(tokens) == 0 {
		return
	}
	if loc == "" {
		loc = "?:0"
	}
	l.nodeInline("Call", loc, nil, analysisClassContext.method, analysisClassContext.path, strings.Join(tokens, "\x00"), "")
}

func (l *lowerer) classMemberContextTokens(stmts []nir.Stmt) []string {
	var tokens []string
	// Past the cap only declaration names are kept (see classContextTokenCap), so the
	// walk never stops early: a member declared after the budget is spent still
	// contributes its name, which is the whole point of walking past it.
	add := func(tok string) {
		if tok == "" {
			return
		}
		if len(tokens) >= classContextTokenCap && !classMemberDeclarationNameToken(tok) {
			return
		}
		tokens = append(tokens, tok)
	}
	var walk func([]nir.Stmt)
	walk = func(stmts []nir.Stmt) {
		for _, s := range stmts {
			switch st := s.(type) {
			case nir.BodyRef:
				if st.Summarized {
					for _, tok := range st.Summary.ContextTokens {
						add(tok)
					}
				} else {
					l.eachDeferred(st, walk)
				}
			case nir.FuncDef:
				for _, tok := range st.ContextTokens {
					add(tok)
				}
				walk(st.Body)
			case nir.ClassDef:
				// Nested classes get their own class-context event; do not smear their
				// member evidence onto the enclosing class. The nested DECLARATION is a
				// fact about the enclosing class, though: the two-class shape every Jenkins
				// extension point uses registers the outer class through a nested Descriptor
				// carrying @Extension/@Symbol, and without this the annotation is reachable
				// only from code written inside the Descriptor -- never from the class it
				// describes. Record the nested class's own annotations and nothing else.
				for _, tok := range nir.NestedClassContextTokens(st) {
					add(tok)
				}
			case nir.Block:
				walk(st.Stmts)
			case nir.If:
				walk(st.Then)
				walk(st.Else)
			case nir.Loop:
				walk(st.Body)
			case nir.Switch:
				for _, c := range st.Cases {
					walk(c)
				}
			case nir.Try:
				walk(st.Body)
				for _, h := range st.Handlers {
					walk(h)
				}
				walk(st.Finally)
			case nir.Defer:
				walk(st.Body)
			}
		}
	}
	walk(stmts)
	return tokens
}

func (l *lowerer) globalMutationAnalysisEvent(loc string, tokens []string) {
	if len(tokens) == 0 {
		return
	}
	if loc == "" {
		loc = "?:0"
	}
	l.nodeInline("Call", loc, nil, analysisGlobalMutation.method, analysisGlobalMutation.path, strings.Join(tokens, "\x00"), "")
}

func (l *lowerer) functionReturnAnalysisEvent(id, loc string, contextTokens []string) {
	if id == "" || len(contextTokens) == 0 {
		return
	}
	// Lowering records only structural return evidence. Binding data decides whether
	// the event has any domain meaning.
	valToks := append([]string{}, contextTokens...)
	n, ok, _ := l.g.GetNode(id)
	if ok {
		if loc == "" {
			loc = n.Loc
		}
		if path := n.Prop("callee_path"); path != "" {
			valToks = append(valToks, path)
			if last := lastPathSegment(path); last != "" && last != path {
				valToks = append(valToks, last)
			}
		}
		if method := n.Prop("method"); method != "" {
			valToks = append(valToks, method)
		}
	}
	if loc == "" {
		loc = "?:0"
	}
	arg := l.nodeInline("Arg", loc, nil, "", "", "", "Return")
	l.flow(id, arg)
	props := map[string]string{"arg0": arg}
	strArgs := ""
	if len(valToks) > 0 {
		strArgs = strings.Join(valToks, "\x00")
	}
	call := l.nodeInline("Call", loc, props, analysisFunctionReturn.method, analysisFunctionReturn.path, strArgs, "")
	l.flow(arg, call)
}

func (l *lowerer) parameterEntry(paramNode, loc string, tokens []string) {
	if paramNode == "" || len(tokens) == 0 {
		return
	}
	if loc == "" {
		loc = "?:0"
	}
	call := l.nodeInline("Call", loc, nil, analysisParameterEntry.method, analysisParameterEntry.path, strings.Join(tokens, "\x00"), "")
	l.flow(call, paramNode)
}

// paramMemberEventLimit bounds the member events one function's parameters can mint, so a
// class with dozens of decorated members costs a bounded number of nodes per handler that
// names it as a parameter type.
const paramMemberEventLimit = 16

// paramMemberHookLimit bounds the members one class contributes to the hook index, mirroring
// the delegated-callee bounds: the first few members by name, not a transitive summary of the
// class.
const paramMemberHookLimit = 8

// paramMemberHook is one class member a framework invokes: its declaration name plus the
// decorator evidence its own parameter entries carry.
type paramMemberHook struct {
	name       string
	decorators []string
}

// parameterMemberAnalysisEvents mints the members a framework applies while building this
// function's arguments. A parameter entry already says "an external caller or framework
// populates this parameter"; what it cannot say is what the framework DID while building the
// value — a validation a framework runs over a request-body model is a call in no function's
// graph, so a control written in it can neither dominate the endpoint's sink nor be credited
// by any coverage clause, however the control is spelled.
//
// The link is resolution, not vocabulary: a parameter whose declared type resolves to a class
// in the program is built by consulting that class, and a member of it whose OWN arguments a
// framework populates (it has parameter entries, carrying decorator evidence) is one the
// framework invokes. Which of those members is a validation, and what it validates, is
// binding data — the event carries the member's name and its decorators and nothing else.
//
// The event is minted at the head of the function's own region, ahead of every body node, so
// it dominates each sink in the function: the framework applies the member before the
// function runs, on every path into it.
func (l *lowerer) parameterMemberAnalysisEvents(info *funcInfo, st nir.FuncDef) {
	if info == nil || len(l.effectiveParamEntries(info)) == 0 {
		return // an argument nothing external populates is not one a framework built
	}
	hooks := l.memberHookIndex()
	if len(hooks) == 0 {
		return
	}
	imports := l.importTables[l.curModule]
	emitted := 0
	for i, p := range st.Params {
		typ := info.paramTypes[p]
		if typ == "" || info.params[p] == "" {
			continue
		}
		pair, ok := l.resolveTypeName(typ, imports)
		if !ok {
			continue
		}
		for _, hook := range hooks[pair[0]+"::"+pair[1]] {
			if emitted >= paramMemberEventLimit {
				return
			}
			emitted++
			tokens := append([]string{
				"function_name:" + st.Name,
				"param_name:" + p,
				"param_index:" + strconv.Itoa(i),
				"param_type:" + typ,
				"member_name:" + hook.name,
			}, hook.decorators...)
			l.parameterMember(info.params[p], st.Loc, tokens)
		}
	}
}

func (l *lowerer) parameterMember(paramNode, loc string, tokens []string) {
	if paramNode == "" || len(tokens) == 0 {
		return
	}
	if loc == "" {
		loc = "?:0"
	}
	call := l.nodeInline("Call", loc, nil, analysisParameterMember.method, analysisParameterMember.path, strings.Join(tokens, "\x00"), "")
	l.flow(call, paramNode)
}

// memberHookIndex indexes the class members a framework invokes, keyed by declaring class.
// Built once, after pass 1 has registered every module, from the members' own parameter
// entries — the one fact that survives the pass-1 cache (fiGob.ParamEntries), so a module
// replayed from the cache contributes its members exactly as a freshly-registered one does.
func (l *lowerer) memberHookIndex() map[string][]paramMemberHook {
	if l.memberHooks != nil {
		return l.memberHooks
	}
	byClass := map[string][]paramMemberHook{}
	for _, fi := range l.funcQual {
		if fi.cls == "" || len(fi.paramEntries) == 0 {
			continue
		}
		var decs []string
		seen := map[string]bool{}
		for _, pe := range fi.paramEntries {
			for _, tok := range paramEntryDecoratorTokens(pe) {
				if !seen[tok] {
					seen[tok] = true
					decs = append(decs, tok)
				}
			}
		}
		if len(decs) == 0 {
			continue
		}
		key := fi.module + "::" + fi.cls
		byClass[key] = append(byClass[key], paramMemberHook{name: fi.name, decorators: decs})
	}
	out := make(map[string][]paramMemberHook, len(byClass))
	for key, hooks := range byClass {
		sort.Slice(hooks, func(i, j int) bool { return hooks[i].name < hooks[j].name })
		if len(hooks) > paramMemberHookLimit {
			hooks = hooks[:paramMemberHookLimit]
		}
		out[key] = hooks
	}
	l.memberHooks = out
	return out
}

// paramEntryDecoratorTokens is the decorator evidence one parameter entry carries: the
// spellings the Python and JavaScript frontends record for a decorated declaration. A member
// with none is not one a framework hooks, and a frontend that records none contributes no
// members at all.
func paramEntryDecoratorTokens(pe nir.ParamEntry) []string {
	var out []string
	for _, tok := range pe.Tokens {
		switch {
		case strings.HasPrefix(tok, "decorator_path:"),
			strings.HasPrefix(tok, "decorator_method:"),
			strings.HasPrefix(tok, "route_path:"):
			out = append(out, tok)
		}
	}
	return out
}

func (l *lowerer) syntheticCall(path, method, id, loc string, valToks ...string) string {
	if id == "" {
		return ""
	}
	n, ok, _ := l.g.GetNode(id)
	if ok && loc == "" {
		loc = n.Loc
	}
	if loc == "" {
		loc = "?:0"
	}
	arg := l.nodeInline("Arg", loc, nil, "", "", "", "Analysis")
	l.flow(id, arg)
	props := map[string]string{"arg0": arg}
	strArgs := ""
	if len(valToks) > 0 {
		strArgs = strings.Join(valToks, "\x00")
	}
	call := l.nodeInline("Call", loc, props, method, path, strArgs, "")
	l.flow(arg, call)
	return call
}

func (l *lowerer) guardObservation(path, method, observed, loc string, valToks ...string) string {
	if observed == "" {
		return ""
	}
	n, ok, _ := l.g.GetNode(observed)
	if ok && loc == "" {
		loc = n.Loc
	}
	if loc == "" {
		loc = "?:0"
	}
	strArgs := ""
	if len(valToks) > 0 {
		strArgs = strings.Join(valToks, "\x00")
	}
	call := l.nodeInline("Call", loc, nil, method, path, strArgs, "")
	l.flow(observed, call)
	in, _ := l.g.InEdges(observed, "FLOWS")
	for _, ed := range in {
		l.flow(ed.Src, call)
	}
	return call
}

func lastPathSegment(path string) string {
	i := strings.LastIndex(path, ".")
	if i < 0 || i == len(path)-1 {
		return path
	}
	return path[i+1:]
}

func shortClassName(name string) string {
	name = lastPathSegment(strings.TrimSpace(name))
	if i := strings.LastIndex(name, "::"); i >= 0 && i < len(name)-2 {
		return name[i+2:]
	}
	return name
}

func isPathResolveParents(expr nir.Expr) bool {
	attr, ok := expr.(nir.Attr)
	if !ok || attr.Attr != "parents" {
		return false
	}
	return strings.HasSuffix(attr.Path, ".resolve.parents")
}

// exprDotted returns the dotted path of an attribute/name expression ("" otherwise),
// e.g. Attr{Path:"request.user"} → "request.user", Name{ID:"current_user"} → "current_user".
func exprDotted(e nir.Expr) string {
	switch v := e.(type) {
	case nir.Attr:
		return v.Path
	case nir.Name:
		return v.ID
	}
	return ""
}

// principalExpr reports whether e denotes the authenticated principal — the caller's identity —
// as opposed to an object's owner field. These are the framework idioms for "the current user".
func principalExpr(e nir.Expr) bool {
	switch exprDotted(e) {
	case "request.user", "self.request.user", "current_user", "g.user", "flask_login.current_user",
		"request.user.id", "self.request.user.id", "current_user.id", "g.user.id",
		"request.user.pk", "current_user.pk", "request.auth.user":
		return true
	}
	if n, ok := e.(nir.Name); ok && n.ID == "current_user" {
		return true
	}
	return false
}

// ownerFieldExpr reports whether e is an object's OWNERSHIP field access (obj.owner / obj.user /
// obj.created_by / obj.owner_id …) — the field that ties a fetched object to a principal. It must
// not itself be the principal (so `request.user` on either side is not mistaken for an owner field).
func ownerFieldExpr(e nir.Expr) bool {
	a, ok := e.(nir.Attr)
	if !ok || principalExpr(e) {
		return false
	}
	switch a.Attr {
	case "owner", "user", "author", "created_by", "creator", "account", "assigned_to", "member",
		"tenant", "org", "organization", "company", "workspace",
		"owner_id", "user_id", "author_id", "created_by_id", "account_id", "assigned_to_id",
		"tenant_id", "org_id", "organization_id", "company_id":
		return true
	}
	return false
}

// isOwnershipComparison reports whether a `==`/`!=` compares an object's owner field to the caller
// principal (obj.owner == request.user, current_user != note.author, …). This is the canonical
// object-level authorization check ("does the caller own this object?"), enforced AFTER the fetch —
// so it does not dominate the sink and is recognized here structurally, labelled OwnershipCheck via
// the analysis.ownership.check binding, and credited by the function-scope guard.
func isOwnershipComparison(ex nir.BinOp) bool {
	if ex.Op != "==" && ex.Op != "!=" {
		return false
	}
	return (ownerFieldExpr(ex.Left) && principalExpr(ex.Right)) ||
		(ownerFieldExpr(ex.Right) && principalExpr(ex.Left))
}

// isOwnershipHelperCall reports whether a call is an object-level authorization predicate that takes
// the fetched object as an argument — can_access_matter(user, obj), has_object_permission(request, obj),
// obj.is_owner(user), _visible_to(user, obj). These are the app-specific ownership helpers that
// bindings can't enumerate by exact name (each project names them `can_access_<resource>`). Crucially
// it EXCLUDES bare role checks (`can_write_privileged_notes()`, `is_firm_admin()`) — those take no
// object and gate on role, not on ownership of a specific object, so they must NOT suppress an IDOR.
func isOwnershipHelperCall(ex nir.Call) bool {
	if len(ex.Args) == 0 { // an ownership predicate is called WITH the object; role checks take none
		return false
	}
	name := ex.Method
	if name == "" {
		d := exprDotted(ex.Callee)
		if i := strings.LastIndex(d, "."); i >= 0 {
			name = d[i+1:]
		} else {
			name = d
		}
	}
	for _, pfx := range []string{"can_access", "can_view", "can_edit", "can_delete", "can_manage", "_can_"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	switch name {
	case "has_object_permission", "get_object_or_403", "check_object_permissions",
		"is_owner", "check_ownership", "require_owner", "verify_owner", "ensure_owner",
		"owns", "is_accessible_by", "user_can_access", "can_user_access":
		return true
	}
	return strings.Contains(name, "_visible_to") || strings.Contains(name, "_is_owner") || strings.HasPrefix(name, "ensure_owns")
}

// bulkUpdateSafeReceiver reports whether a `.update(x)` receiver is a KNOWN non-model object
// (a hash/digest, a template context/dict, a session/cache) — where .update is not mass assignment.
// Used to suppress the mass-assignment sink on these, cutting the dominant AUTH-008 false positives
// (hasher.update(chunk), context.update({...})).
func bulkUpdateSafeReceiver(callee nir.Expr) bool {
	attr, ok := callee.(nir.Attr)
	if !ok {
		return false
	}
	base := strings.ToLower(exprDotted(attr.Base))
	if i := strings.LastIndex(base, "."); i >= 0 {
		base = base[i+1:]
	}
	for _, k := range []string{"hash", "digest", "hmac", "sha", "md5", "blake", "hasher",
		"ctx", "context", "session", "cache", "headers", "meta", "environ", "response"} {
		if strings.Contains(base, k) {
			return true
		}
	}
	return false
}

// secretNamedTarget reports whether an assignment target name denotes a cryptographic secret /
// credential — the kind of value that must never be a hardcoded literal (CWE-798/259).
func secretNamedTarget(name string) bool {
	n := strings.ToLower(name)
	// NOTE: "password" is deliberately excluded — it dominates test fixtures/form fields with
	// noise (input_password="12345"), and a hardcoded app password is a narrower concern than a
	// hardcoded signing/API secret. Keep the crypto-key / signing-secret families only.
	for _, k := range []string{"secret", "signing_key", "jwt", "hmac", "api_key", "apikey",
		"private_key", "cipher_key", "encryption_key", "session_key", "signing_secret",
		"access_token", "auth_token", "refresh_token", "token_salt"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

// credentialConstName reports whether a target is an ALL-CAPS module-level credential constant
// (PASSWORD/USERNAME/PWD family) — a hardcoded credential when assigned a literal (CWE-798).
func credentialConstName(name string) bool {
	if name == "" || name != strings.ToUpper(name) { // require SCREAMING_CASE module constant
		return false
	}
	seg := name
	if i := strings.LastIndexAny(seg, ".:"); i >= 0 {
		seg = seg[i+1:]
	}
	if strings.Contains(seg, "HASH") || strings.Contains(seg, "FIELD") {
		return false
	}
	return strings.Contains(seg, "PASSWORD") || strings.Contains(seg, "PASSWD") ||
		seg == "PWD" || seg == "USERNAME" || seg == "ADMIN_USER" || strings.Contains(seg, "DB_PASS")
}

// keySignaledSecretLiteral is a laxer literal filter for the case where the assignment KEY (not the
// value) already denotes a secret — e.g. `config['SECRET_KEY'] = 'dvga'`. Only clearly-non-secret
// values (empty, None, booleans, env placeholders) are rejected; short weak secrets are accepted.
func keySignaledSecretLiteral(v string) bool {
	t := strings.Trim(v, "\"'` ")
	if len(t) < 3 {
		return false
	}
	switch strings.ToLower(t) {
	case "none", "null", "true", "false", "nil", "undefined", "changeme", "":
		return false
	}
	return true
}

// plausibleSecretLiteral filters out non-secret assignments a secret-named target may receive:
// None/empty, booleans, short/numeric flags. A real hardcoded secret is a non-trivial string.
func plausibleSecretLiteral(v string) bool {
	t := strings.Trim(v, "\"'` ")
	if len(t) < 6 {
		return false
	}
	switch strings.ToLower(t) {
	case "none", "null", "true", "false", "nil", "undefined":
		return false
	}
	return true
}

// inTestOrSeedFile reports whether a loc ("file:line") is a test/seed/fixture file, where
// hardcoded literals are expected and not a vulnerability.
func inTestOrSeedFile(loc string) bool {
	f := strings.ToLower(loc)
	return strings.Contains(f, "/test") || strings.Contains(f, "test_") || strings.Contains(f, "_test") ||
		strings.Contains(f, "conftest") || strings.Contains(f, "/seed") || strings.Contains(f, "seed_") ||
		strings.Contains(f, "fixture") || strings.Contains(f, "/spec") || strings.Contains(f, "factories")
}

// debugNamedTarget reports whether the target is a DEBUG flag.
func debugNamedTarget(name string) bool {
	n := strings.ToLower(name)
	return n == "debug" || strings.HasSuffix(n, "_debug") || strings.HasSuffix(n, ".debug")
}

// plaintextPasswordColumn reports whether an assignment declares an ORM model column that stores a
// password/secret in the clear — `password = db.Column(...)` / `pwd = Column(String)` — where the
// field name signals a password and does not indicate hashing (CWE-256/312/916).
func plaintextPasswordColumn(target string, value nir.Expr) bool {
	n := strings.ToLower(target)
	if i := strings.LastIndexAny(n, ".:"); i >= 0 {
		n = n[i+1:]
	}
	isPw := n == "password" || n == "passwd" || n == "pwd" ||
		strings.HasSuffix(n, "_password") || strings.HasSuffix(n, "_passwd") || strings.HasSuffix(n, "_pwd")
	if !isPw || strings.Contains(n, "hash") || strings.Contains(n, "digest") || strings.Contains(n, "encrypted") {
		return false
	}
	c, ok := value.(nir.Call)
	if !ok {
		return false
	}
	return c.Method == "Column" || strings.HasSuffix(c.Path, ".Column") || c.Method == "CharField" || c.Method == "TextField"
}

// allowedHostsWildcard reports whether a Django `ALLOWED_HOSTS = ['*']` setting (or CORS/CSRF
// origin allow-list) is assigned a wildcard element (CWE-16 security misconfiguration).
func allowedHostsWildcard(target string, value nir.Expr) bool {
	n := strings.ToUpper(target)
	if i := strings.LastIndexAny(n, ".:"); i >= 0 {
		n = n[i+1:]
	}
	if n != "ALLOWED_HOSTS" && n != "CORS_ORIGIN_WHITELIST" && n != "CORS_ALLOWED_ORIGINS" && n != "CSRF_TRUSTED_ORIGINS" {
		return false
	}
	seq, ok := value.(nir.Seq)
	if !ok {
		return false
	}
	for _, el := range seq.Parts {
		if v, ok := litVal(el); ok && (v == "*" || v == "*.*" || strings.HasPrefix(v, "*")) {
			return true
		}
	}
	return false
}

// certCheckDisabled reports whether TLS hostname/certificate checking is turned off via an
// assignment `ctx.check_hostname = False` / `verify_mode = CERT_NONE` (CWE-295), or weakened via
// `verify_mode = CERT_OPTIONAL`: the ssl.SSLContext peer certificate becomes optional rather than
// required, which drops mandatory certificate/client-cert enforcement on the same attribute
// (CWE-295/CWE-306).
func certCheckDisabled(target string, value nir.Expr) bool {
	n := strings.ToLower(target)
	if strings.HasSuffix(n, "check_hostname") {
		if v, ok := litVal(value); ok && strings.EqualFold(v, "False") {
			return true
		}
	}
	if strings.HasSuffix(n, "verify_mode") {
		if v, ok := litVal(value); ok {
			u := strings.ToUpper(v)
			if strings.Contains(u, "CERT_NONE") || strings.Contains(u, "CERT_OPTIONAL") {
				return true
			}
		}
		if nm, ok := value.(nir.Name); ok {
			u := strings.ToUpper(nm.ID)
			if strings.Contains(u, "CERT_NONE") || strings.Contains(u, "CERT_OPTIONAL") {
				return true
			}
		}
	}
	return false
}

// litVal returns the unquoted value of a string/char literal expression and true, or ("", false)
// when the expression is not a constant literal (e.g. a reflected request value).
func litVal(e nir.Expr) (string, bool) {
	if c, ok := e.(nir.Const); ok {
		return unquoteLit(c.Value), true
	}
	return "", false
}

// insecureHeaderStore reports whether a `resp[headerName] = value` subscript store (lowered by the
// frontend to __setitem__, args = [value, key]) configures a dangerous HTTP response header:
// permissive CORS (CWE-942), clickjacking / disabled browser protections (CWE-1021/CWE-16), or a
// weakened transport policy (CWE-319/CWE-693). Returns a short kind tag for the finding val, or ""
// when the store is benign. A fixed allow-list value ("https://trusted") is treated as safe.
func (l *lowerer) insecureHeaderStore(call nir.Call, sc *scope) string {
	if call.Method != "__setitem__" || len(call.Args) < 2 {
		return ""
	}
	// __setitem__ args = [value, key]
	return l.insecureHeaderPair(call.Args[1], call.Args[0], sc)
}

// insecureHeaderPair evaluates a (headerName, value) pair — from a subscript store or a
// send_header/set_header(name, value) method call — and returns a kind tag for a dangerous
// configuration, or "".
func (l *lowerer) insecureHeaderPair(keyExpr, valExpr nir.Expr, sc *scope) string {
	key, ok := l.constKey(keyExpr, sc)
	if !ok {
		return ""
	}
	v, isConst := litVal(valExpr)
	lv := strings.ToLower(strings.TrimSpace(v))
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "access-control-allow-origin":
		// wildcard, or a reflected (non-constant) origin, is permissive CORS.
		if (isConst && v == "*") || !isConst {
			return "cors_wildcard_origin"
		}
	case "access-control-allow-credentials":
		if lv == "true" {
			return "cors_allow_credentials"
		}
	case "x-frame-options":
		if lv == "allowall" || strings.HasPrefix(lv, "allow-from") {
			return "clickjacking_frame_options"
		}
	case "x-xss-protection":
		if isConst && v == "0" {
			return "xss_protection_disabled"
		}
	case "content-security-policy", "content-security-policy-report-only":
		if isConst && (v == "" || strings.Contains(lv, "unsafe-inline") || strings.Contains(lv, "default-src *") || strings.Contains(lv, "* 'unsafe")) {
			return "weak_csp"
		}
	case "strict-transport-security":
		if isConst && strings.Contains(lv, "max-age=0") {
			return "hsts_disabled"
		}
	}
	return ""
}

// isDynamicStringExpr reports whether an expression builds a string dynamically — an f-string /
// printf with non-literal parts, a `+`/`%` string concatenation, or a `.format(...)` call. A plain
// string literal (a static / parameterized query) is NOT dynamic.
func isDynamicStringExpr(e nir.Expr) bool {
	switch v := e.(type) {
	case nir.Format:
		for _, p := range v.Parts {
			if _, ok := p.(nir.Const); !ok {
				return true
			}
		}
		return false
	case nir.BinOp:
		return v.Op == "+" || v.Op == "%"
	case nir.Call:
		return v.Method == "format" || v.Method == "join"
	case nir.Thru:
		return isDynamicStringExpr(v.Inner)
	}
	return false
}

// logsSensitiveIdentifier reports whether any argument value-token of a logging call names a
// sensitive field (password/secret/token/ssn/…) — a plaintext-sensitive-data-in-log leak
// (CWE-532). Hashed/redacted references are excluded.
func logsSensitiveIdentifier(valToks []string) bool {
	for _, tk := range valToks {
		t := strings.ToLower(tk)
		if strings.Contains(t, "hash") || strings.Contains(t, "digest") || strings.Contains(t, "redact") || strings.Contains(t, "mask") {
			continue
		}
		for _, k := range []string{"password", "passwd", "secret", "ssn", "api_key", "apikey",
			"private_key", "access_token", "credit_card", "creditcard", "cvv", "card_number",
			"authorization", "bearer"} {
			if strings.Contains(t, k) {
				return true
			}
		}
	}
	return false
}

// respLeaksSensitiveField reports whether a value-token names a clearly-sensitive field that must
// not be serialized into an HTTP response (CWE-200/312). Narrower than the log variant: excludes
// request-side auth headers, includes only fields that are secrets/PII by nature.
func respLeaksSensitiveField(valToks []string) bool {
	for _, tk := range valToks {
		t := strings.ToLower(tk)
		if strings.Contains(t, "hash") || strings.Contains(t, "digest") || strings.Contains(t, "redact") || strings.Contains(t, "mask") {
			continue
		}
		for _, k := range []string{"password", "passwd", "ssn", "secret", "api_key", "apikey",
			"private_key", "credit_card", "creditcard", "cvv", "card_number", "social_security"} {
			if strings.Contains(t, k) {
				return true
			}
		}
	}
	return false
}

// isResponseSinkCall reports whether a call constructs an HTTP response body from its arguments.
func isResponseSinkCall(path, method string) bool {
	switch method {
	case "JsonResponse", "JSONResponse", "HttpResponse", "jsonify", "make_response", "Response", "HTTPResponse":
		return true
	}
	return false
}

// isExceptionVarName reports whether an identifier is a conventional caught-exception variable.
func isExceptionVarName(id string) bool {
	switch strings.ToLower(id) {
	case "e", "ex", "exc", "err", "error", "exception", "exp", "exce":
		return true
	}
	return false
}

// exposesExceptionDetail reports whether an expression serializes internal exception detail —
// `str(exc)`, `exc.__class__.__name__`, `traceback.format_exc()` — i.e. leaks an error message /
// stack into an HTTP response (CWE-209).
func exposesExceptionDetail(e nir.Expr, depth int) bool {
	if e == nil || depth > 6 {
		return false
	}
	switch v := e.(type) {
	case nir.Call:
		if (v.Method == "str" || v.Method == "repr") && len(v.Args) >= 1 {
			if nm, ok := v.Args[0].(nir.Name); ok && isExceptionVarName(nm.ID) {
				return true
			}
		}
		if v.Method == "format_exc" || v.Method == "format_exception" || v.Method == "print_exc" {
			return true
		}
		if exposesExceptionDetail(v.Callee, depth+1) {
			return true
		}
		for _, a := range v.Args {
			if exposesExceptionDetail(a, depth+1) {
				return true
			}
		}
	case nir.Attr:
		if v.Attr == "__class__" || strings.Contains(v.Attr, "__traceback__") || v.Attr == "args" {
			if nm, ok := v.Base.(nir.Name); ok && isExceptionVarName(nm.ID) {
				return true
			}
		}
		return exposesExceptionDetail(v.Base, depth+1)
	case nir.Pair:
		return exposesExceptionDetail(v.Value, depth+1)
	case nir.Seq:
		for _, p := range v.Parts {
			if exposesExceptionDetail(p, depth+1) {
				return true
			}
		}
	case nir.Format:
		for _, p := range v.Parts {
			if exposesExceptionDetail(p, depth+1) {
				return true
			}
		}
	case nir.BinOp:
		return exposesExceptionDetail(v.Left, depth+1) || exposesExceptionDetail(v.Right, depth+1)
	case nir.Thru:
		return exposesExceptionDetail(v.Inner, depth+1)
	}
	return false
}

// exposesRecordReturn reports whether a route return value serializes a DB record / model object to
// the client — `return obj.serialize()`, `return Model.objects.get(...)`, `return cur.fetchone()` —
// the shape where over-exposure of sensitive fields occurs (SMELL, agent confirms field sensitivity).
func exposesRecordReturn(e nir.Expr, depth int) bool {
	if e == nil || depth > 5 {
		return false
	}
	switch v := e.(type) {
	case nir.Call:
		switch v.Method {
		case "serialize", "dump", "to_dict", "model_dump", "as_dict", "to_json", "jsonify":
			return true
		case "fetchone", "fetchall", "fetchmany", "first", "one", "one_or_none", "get_object_or_404":
			return true
		}
		if strings.Contains(v.Path, "objects.") || strings.Contains(v.Path, "query.") {
			return true
		}
		for _, a := range v.Args {
			if exposesRecordReturn(a, depth+1) {
				return true
			}
		}
	case nir.Thru:
		return exposesRecordReturn(v.Inner, depth+1)
	}
	return false
}

// stateMutatingMethod reports whether a call method mutates persistent state — the shape an agent
// should check for missing authorization / validation / CSRF (SMELL).
func stateMutatingMethod(m string) bool {
	// Tightened to higher-risk mutations of EXISTING resources (the BOLA-write / privilege-change /
	// value-transfer shapes) — create/add/save/commit are dropped as they dominate benign signup /
	// logging / persistence and swamp the candidate set with low-signal noise.
	switch m {
	case "update", "delete", "set_password", "make_transaction", "transfer", "approve",
		"set_role", "grant", "revoke", "deactivate", "bulk_update":
		return true
	}
	return false
}

// buildsRawHTMLString reports whether an expression is a dynamically-built string that embeds HTML
// markup — the raw-string-response reflected-XSS shape (`return "<html>.." + user + "..</html>"`)
// that template-render sinks don't see.
func buildsRawHTMLString(e nir.Expr) bool {
	if !isDynamicStringExpr(e) {
		return false
	}
	var toks []string
	collectValTokens(e, "", &toks)
	for _, t := range toks {
		lt := strings.ToLower(t)
		for _, tag := range []string{"<body", "<html", "<div", "<br", "<p>", "<p ", "<h1", "<h2",
			"<span", "<a ", "<a>", "<td", "<tr", "<li", "<table", "<form", "<script", "<img"} {
			if strings.Contains(lt, tag) {
				return true
			}
		}
	}
	return false
}

// isRouteDecorated reports whether a function's decorator tokens include a web route registration
// (`@app.post`, `@router.get`, `@app.route`), meaning its return value is an HTTP response body.
func isRouteDecorated(decs []string) bool {
	for _, d := range decs {
		switch d {
		case "decorator_method:get", "decorator_method:post", "decorator_method:put",
			"decorator_method:patch", "decorator_method:delete", "decorator_method:route",
			"decorator_method:api_route", "decorator_method:websocket", "decorator_method:head",
			"decorator_method:options":
			return true
		}
	}
	return false
}

// isInternalPathName reports whether an identifier denotes an internal filesystem path / settings
// constant whose value should not be serialized to a client.
func isInternalPathName(id string) bool {
	u := strings.ToUpper(id)
	return strings.Contains(u, "BASE") || strings.Contains(u, "_DIR") || strings.Contains(u, "_PATH") ||
		strings.Contains(u, "ROOT") || u == "__FILE__" || strings.Contains(u, "SETTINGS")
}

// exposesInternalConfig reports whether an expression serializes internal environment/config/path
// detail — `os.environ.get(...)`, `os.getenv(...)`, `str(BASE_DIR)` — i.e. debug-info exposure
// (CWE-215) when it reaches an HTTP response.
func exposesInternalConfig(e nir.Expr, depth int) bool {
	if e == nil || depth > 6 {
		return false
	}
	switch v := e.(type) {
	case nir.Call:
		if strings.Contains(v.Path, "os.environ") || strings.Contains(v.Path, "os.getenv") || v.Method == "getenv" {
			return true
		}
		if (v.Method == "str" || v.Method == "repr") && len(v.Args) >= 1 {
			if nm, ok := v.Args[0].(nir.Name); ok && isInternalPathName(nm.ID) {
				return true
			}
		}
		if exposesInternalConfig(v.Callee, depth+1) {
			return true
		}
		for _, a := range v.Args {
			if exposesInternalConfig(a, depth+1) {
				return true
			}
		}
	case nir.Attr:
		if strings.Contains(v.Path, "os.environ") {
			return true
		}
		return exposesInternalConfig(v.Base, depth+1)
	case nir.Pair:
		return exposesInternalConfig(v.Value, depth+1)
	case nir.Seq:
		for _, p := range v.Parts {
			if exposesInternalConfig(p, depth+1) {
				return true
			}
		}
	case nir.Format:
		for _, p := range v.Parts {
			if exposesInternalConfig(p, depth+1) {
				return true
			}
		}
	case nir.BinOp:
		return exposesInternalConfig(v.Left, depth+1) || exposesInternalConfig(v.Right, depth+1)
	case nir.Thru:
		return exposesInternalConfig(v.Inner, depth+1)
	}
	return false
}

// businessStateKey reports whether a subscript/attr key names a business-sensitive field whose value
// should be validated before assignment — the business-logic-gap shape when set from user input.
func businessStateKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "state", "status", "balance", "amount", "price", "quantity", "qty", "role", "limit",
		"discount", "credit", "total", "is_admin", "is_active", "approved", "permission",
		"permissions", "verified", "is_verified", "level", "tier", "points", "rate":
		return true
	}
	return false
}

// enumerationErrorResponse reports whether a response payload is an auth error (401/403/404) whose
// message discloses account/identity EXISTENCE — the user-enumeration tell (SMELL, agent confirms
// the response differs from the wrong-credential path).
func enumerationErrorResponse(valToks []string) bool {
	errStatus, existMsg := false, false
	for _, tk := range valToks {
		lt := strings.ToLower(tk)
		for _, s := range []string{"status=404", "status=401", "status=403", "status_code=404", "status_code=401", "status_code=403"} {
			if strings.Contains(lt, s) {
				errStatus = true
			}
		}
		for _, w := range []string{"unknown", "not found", "no such", "not registered", "does not exist",
			"no account", "invalid handle", "invalid user", "invalid email", "invalid username",
			"user not", "email not", "account not", "no user", "not exist"} {
			if strings.Contains(lt, w) {
				existMsg = true
			}
		}
	}
	return errStatus && existMsg
}

// isFlashedPreviousInputCall reports whether a call reads a framework's flashed
// PREVIOUS INPUT — the request values a framework re-flashes into the session when a
// request fails validation, so that the re-rendered form shows what was typed. Laravel
// spells it `old($field)`, `Request::old($field)` and `session()->getOldInput($field)`;
// the name is what identifies it, since the helper is receiverless in a view.
func isFlashedPreviousInputCall(method string) bool {
	switch method {
	case "old", "getOldInput", "oldInput":
		return true
	}
	return false
}

// accountIdentityField reports whether a field name is the value a user types to
// identify an account. Echoing one back is what makes a re-rendered form distinguish a
// known account from an unknown one; echoing back a password or a message does not.
func accountIdentityField(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "email", "e-mail", "e_mail", "mail", "email_address", "emailaddress",
		"username", "user_name", "user", "login", "handle", "account",
		"phone", "mobile", "msisdn", "identity", "identifier":
		return true
	}
	return false
}

// isCredentialRecoveryView reports whether a file belongs to a credential-recovery flow
// — forgotten password, account recovery — the one place a flashed identifier is an
// enumeration oracle. A login or registration form repopulates the same field, but its
// failure branch is taken for a wrong password or a duplicate address as well, so the
// echo there does not by itself separate a known account from an unknown one.
func isCredentialRecoveryView(file string) bool {
	f := strings.ToLower(file)
	if inTestOrSeedFile(f) {
		return false
	}
	for _, w := range []string{"password", "passwd", "forgot", "recover", "reset"} {
		if strings.Contains(f, w) {
			return true
		}
	}
	return false
}

// isLogSinkCall reports whether a call is a logging/print output sink.
func isLogSinkCall(path, method string) bool {
	if path == "print" || method == "print" {
		return true
	}
	if !strings.Contains(strings.ToLower(path), "log") {
		return false
	}
	switch method {
	case "debug", "info", "warning", "warn", "error", "critical", "exception", "log":
		return true
	}
	return false
}

// isSQLSinkCall reports whether a call is a SQL-execution sink whose FIRST argument is the query.
func isSQLSinkCall(path, method string) bool {
	switch method {
	case "execute", "executemany", "executescript", "execute_sql", "raw", "text":
		return true
	}
	if strings.HasSuffix(path, ".execute") || strings.HasSuffix(path, ".text") || path == "sqlalchemy.text" {
		return true
	}
	return false
}

// resolveRegexPattern folds a regex-pattern argument to its literal — an inline string, a
// const-propped local, or a module-level constant (`PATTERN = r"..."`) referenced by name.
func (l *lowerer) resolveRegexPattern(e nir.Expr, sc *scope) (string, bool) {
	if s, ok := l.constStrVal(e, sc); ok {
		return s, true
	}
	if nm, ok := e.(nir.Name); ok {
		if s, ok := l.modStr[nm.ID]; ok {
			return s, true
		}
	}
	return "", false
}

// isRegexApply reports whether a call is a stdlib `re.<op>(pattern, ...)` / `re.compile(pattern)`
// whose FIRST argument is the regex pattern. Only the `re.` origin is accepted, so an unrelated
// object `.match()`/`.search()` is not misread as a regex application.
func isRegexApply(path, method string) bool {
	switch method {
	case "match", "search", "sub", "subn", "findall", "finditer", "fullmatch", "compile", "split":
	default:
		return false
	}
	return path == "re."+method || path == "regex."+method || strings.HasSuffix(path, ".re."+method)
}

// csharpRegexPatternArg reports which argument of a C# call is the regular-expression
// pattern, or -1 when the call carries none. The Regex constructor takes the pattern
// first (`new Regex("…")`, possibly namespace-qualified); the static helpers of the
// same class take it second, after the input being matched
// (`Regex.Match/IsMatch/Matches/Replace/Split(input, pattern)`). The instance form
// (`compiled.IsMatch(input)`) has the pattern only in the compiled object and stays out.
func csharpRegexPatternArg(path, method string) int {
	if path == "Regex" || strings.HasSuffix(path, ".Regex") {
		return 0
	}
	switch method {
	case "Match", "IsMatch", "Matches", "Replace", "Split":
		if path == "Regex."+method || strings.HasSuffix(path, ".Regex."+method) {
			return 1
		}
	}
	return -1
}

// javaRegexPatternArg reports which argument of a Java call is the regular-expression
// pattern, or -1 when the call carries none. java.util.regex takes the pattern as a
// plain string: `Pattern.compile(pattern)` and the static `Pattern.matches(pattern,
// input)` name it first, and String's own regex methods take it as their first argument
// with the input as the receiver (`s.matches(pattern)`, `s.replaceAll(pattern, repl)`,
// `s.replaceFirst(pattern, repl)`). The forms that keep the pattern only inside an
// already-compiled object stay out, as they do for C#: `matcher(in).matches()` takes no
// pattern argument, and `compiled.split(input)` / `matcher.replaceAll(repl)` take the
// INPUT or the replacement where the String spellings take the pattern, so `split` is
// left out entirely rather than guessed at by receiver type.
func javaRegexPatternArg(path, method string) int {
	if path == "Pattern.compile" || strings.HasSuffix(path, ".Pattern.compile") ||
		path == "Pattern.matches" || strings.HasSuffix(path, ".Pattern.matches") {
		return 0
	}
	switch method {
	case "matches", "replaceAll", "replaceFirst":
		return 0
	}
	return -1
}

// csRegexPassesMatchTimeout reports whether a C# Regex construction passes the
// matchTimeout argument -- the class's own documented defence against excessive
// backtracking, in any overload, built inline (`TimeSpan.FromSeconds(…)`,
// `new TimeSpan(…)`). A timeout held in a field is not resolvable from the call site
// (a C# field declaration carries no declared type through the NIR) and stays with the
// reviewer, as does Timeout.InfiniteTimeSpan, which lifts the limit rather than
// setting one.
func csRegexPassesMatchTimeout(args []nir.Expr, patIdx int) bool {
	for i := patIdx + 1; i < len(args); i++ {
		if c, ok := args[i].(nir.Call); ok {
			segs := strings.Split(c.Path, ".")
			last := segs[len(segs)-1]
			secondLast := ""
			if len(segs) >= 2 {
				secondLast = segs[len(segs)-2]
			}
			if (c.IsCtor && last == "TimeSpan") || (secondLast == "TimeSpan" && strings.HasPrefix(last, "From")) {
				return true
			}
		}
	}
	return false
}

// csUnquoteVerbatim strips the C# verbatim-string wrapper a raw literal keeps after generic
// unquoting: `@"…"` (and the interpolated `$@"…"`), where `""` escapes a quote. A pattern that
// reached here already unquoted, or never carried the wrapper, is returned unchanged.
func csUnquoteVerbatim(s string) string {
	body := strings.TrimPrefix(s, "$@")
	if strings.HasPrefix(body, "@\"") && strings.HasSuffix(body, "\"") && len(body) >= 3 {
		return strings.ReplaceAll(body[2:len(body)-1], "\"\"", "\"")
	}
	return s
}

// javaUnescapeString folds the escape sequences of a Java string literal's text, so the
// pattern handed to the ambiguity analysis is the one the JVM compiles: source `"\\."` is an
// escaped dot at runtime, not a literal backslash followed by any character, which is what
// the raw text says and would both hide a real separator and invent one. Only the sequences
// that change a regex's shape are folded; an unknown or truncated escape keeps both
// characters rather than guessing at what it was meant to be.
func javaUnescapeString(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'f':
			b.WriteByte('\f')
		case 'b':
			b.WriteByte('\b')
		case '0':
			b.WriteByte(0)
		case 'u':
			if i+4 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			b.WriteByte('\\')
			b.WriteByte(s[i])
		default: // \\, \", \', and the regex escapes \d \w \s \. \- … — the char stands for itself
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// catastrophicRegex reports whether a regex has textbook super-linear backtracking structure —
// a quantifier applied to a group that itself contains a quantifier or an alternation:
// (a+)+  (a*)*  (.*)*  ((a)+)+  (\d+)*  (a|a)*  (a|ab)*  — the classic ReDoS shapes (CWE-1333/400).
func catastrophicRegex(pat string) bool {
	// Defer to the shared ambiguity analysis. A structural test — "a quantified group
	// whose body holds a quantifier or an alternation" — reports every unrolled loop and
	// every disjoint alternation as catastrophic, which is a false positive whenever the
	// branches cannot both match the same input.
	return regexambig.Ambiguous(pat)
}

// envDefaultConst returns the hardcoded DEFAULT literal of an os.getenv(name, default) /
// os.environ.get(name, default) call — the fallback baked into source (CWE-798). "" if none.
//
// The stdlib spellings are rarely the ones application code calls: an application wraps them in one
// accessor of its own so it can cast, log and default in a single place (get_env_var(key, default,
// cast_type), read_env(key, default)), and the fallback literal is just as baked into the source
// when read through the wrapper. envGetterCallee names the wrappers it accepts.
func envDefaultConst(e nir.Expr, l *lowerer) string {
	c, ok := e.(nir.Call)
	if !ok || len(c.Args) < 2 {
		return ""
	}
	if !envGetterCallee(exprDotted(c.Callee)) {
		return ""
	}
	return constStr(c.Args[1])
}

// ctorDefaultConst returns the hardcoded DEFAULT literal baked into a multi-argument
// constructor/config call — its FINAL argument, the slot a (name, ..., default) options
// constructor declares the default in (`new ConfigOption<>(name, desc, checker, "literal")`,
// `dict.get(key, "fallback")`). "" when the value is not a call, takes fewer than two
// arguments, or its final argument is not a string literal: a default computed at runtime
// (a call, an identifier) is generated, not baked into source. The two-argument minimum
// keeps a single-argument call's operand — a header/algorithm name read by name
// (`getHeader("X-Auth-Token")`, `Mac.getInstance("HmacSHA256")`) — out of the default slot.
// As with envDefaultConst, only the slot is read here: whether the literal it holds matters
// stays the caller's secretNamedTarget plus plausibleSecretLiteral decision.
func ctorDefaultConst(e nir.Expr) string {
	c, ok := e.(nir.Call)
	if !ok || len(c.Args) < 2 {
		return ""
	}
	return constStr(c.Args[len(c.Args)-1])
}

// envWrapperNames are the names an application gives its own (key, default) wrapper around the
// stdlib environment accessors. envGetterCallee compares a callee's final segment against these
// exactly. The list is closed on purpose: a substring or prefix test over "env" reads
// envelope_decrypt(blob, "alias/production-cmk") and openEnvelope(blob, "AES-256-GCM") as
// environment reads, and their second argument is a key alias or an algorithm name rather than a
// default — while envelope crypto is precisely where secret-named targets live, so such a test's
// false positives correlate with the secret-name guard meant to hold them back. Value-setting forms
// (setenv, putenv) are absent for the same reason: their second argument is the value being
// written, not a fallback. Extend this list by adding a name to it, never by loosening the match.
var envWrapperNames = map[string]bool{
	"getenv": true, "getEnv": true, "get_env_var": true, "env": true,
	"read_env": true, "readEnv": true, "env_or": true, "envOr": true,
}

// envGetterCallee reports whether a callee reads an environment variable as (name, default) — the
// stdlib accessors matched on their dotted suffix, or one of envWrapperNames matched exactly against
// the final segment. Only the callee is judged here: what makes reading argument 1 correct is that it
// is the default in every (key, default) accessor, so the caller reads the same argument whichever
// spelling it went through. Whether the value it returns matters is the caller's decision — for a
// hardcoded secret that stays secretNamedTarget plus plausibleSecretLiteral.
func envGetterCallee(dotted string) bool {
	if strings.HasSuffix(dotted, "environ.get") || strings.HasSuffix(dotted, "config.get") {
		return true
	}
	base := dotted
	if i := strings.LastIndexAny(base, ".:"); i >= 0 {
		base = base[i+1:]
	}
	return envWrapperNames[base]
}

// truthyDefault reports whether e assigns/defaults DEBUG to an on value ("True"/"1"/true) —
// either a direct truthy literal or os.getenv("DEBUG", "True")-style default.
func truthyDefault(e nir.Expr, l *lowerer) bool {
	isOn := func(s string) bool {
		v := strings.ToLower(strings.Trim(s, "\"' "))
		return v == "true" || v == "1" || v == "yes" || v == "on"
	}
	if isOn(constStr(e)) || isOn(envDefaultConst(e, l)) {
		return true
	}
	// `DEBUG = os.getenv("DEBUG","True") == "True"` / `_env_bool("DBG", default=True)` — the truthy
	// default is nested; check the operands of a comparison and the args of a *_bool/env helper.
	switch v := e.(type) {
	case nir.BinOp:
		return truthyDefault(v.Left, l) || truthyDefault(v.Right, l)
	case nir.Call:
		d := strings.ToLower(exprDotted(v.Callee))
		if strings.Contains(d, "bool") || strings.Contains(d, "env") || strings.Contains(d, "flag") {
			for _, a := range v.Args {
				if isOn(constStr(a)) {
					return true
				}
			}
		}
	}
	return false
}

// privilegeLiteral reports whether e is a string constant naming a ROLE/PRIVILEGE tier — the kind of
// value a security decision keys on (`badge == "lead"`, `role == "admin"`). Comparing a client-controlled
// value (cookie/header/param) to one of these is the CWE-807 "reliance on untrusted input in a security
// decision" pattern: the attacker just sets the header/cookie to the privileged tier.
func privilegeLiteral(e nir.Expr) bool {
	c, ok := e.(nir.Const)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.Trim(c.Value, "\"'` ")) {
	case "lead", "admin", "administrator", "superuser", "super", "superadmin", "staff", "manager",
		"root", "owner", "privileged", "elevated", "internal", "ops", "moderator", "mod", "god",
		"supervisor", "operator", "sysadmin", "poweruser", "premium", "enterprise", "vip":
		return true
	}
	return false
}

// clientMarkerCompareOperand returns the NON-literal operand of a role-marker comparison
// (`badge == "lead"`), or "" if this BinOp isn't one. That operand is the (possibly tainted)
// client-controlled value; flowing it into a synthetic sink lets the taint solver confirm a
// cookie/header/param reaches the security decision.
func clientMarkerCompareOperand(ex nir.BinOp, left, right string) string {
	if ex.Op != "==" && ex.Op != "!=" && ex.Op != "in" {
		return ""
	}
	if privilegeLiteral(ex.Right) {
		return left
	}
	if privilegeLiteral(ex.Left) {
		return right
	}
	return ""
}

// Lower lowers a Program into a fresh in-memory USG. When resolveImports is
// false, calls resolve by SHORT NAME (the over-connecting baseline that case 16
// contrasts against).
func Lower(prog nir.Program, resolveImports bool) (usg.Store, error) {
	return LowerTyped(prog, resolveImports, nil)
}

// LowerTyped is Lower with a constructor→type table (callee path of a
// constructor → the type it returns, e.g. "pkg.Open" → "pkg.Handle"). A receiver
// assigned from a known constructor lets the lowering stamp `recv_type` on its
// method calls, which type-constrained sink binding applicators use for precision.
func LowerTyped(prog nir.Program, resolveImports bool, ctorTypes map[string]string) (usg.Store, error) {
	return LowerTypedDeferred(prog, resolveImports, ctorTypes, nil)
}

// LowerTypedDeferred is LowerTyped with a backing cache for identity-only modules and
// storage-backed function bodies. The cache changes only NIR lifetime: referenced chunks are
// expanded in source order and produce the same graph as inline bodies.
func LowerTypedDeferred(prog nir.Program, resolveImports bool, ctorTypes map[string]string, bodies BodyCache) (usg.Store, error) {
	l := newLowerer(prog, resolveImports, ctorTypes)
	l.parseCache = bodies
	if err := l.run(); err != nil {
		return nil, err
	}
	if l.storeErr != nil {
		return nil, fmt.Errorf("graph write: %w", l.storeErr)
	}
	return l.g, nil
}

// noteStoreErr keeps the first graph-write failure. Later ones are almost
// certainly the same cause, and the first is the one with useful context.
func (l *lowerer) noteStoreErr(err error) {
	if err != nil && l.storeErr == nil {
		l.storeErr = err
	}
}

// newLowerer builds a fresh lowerer with all maps initialised. Shared by LowerTyped and the
// incremental lowerer.
func newLowerer(prog nir.Program, resolveImports bool, ctorTypes map[string]string) *lowerer {
	return &lowerer{
		prog:             prog,
		selfName:         prog.Self(),
		resolveImports:   resolveImports,
		ctorTypes:        ctorTypes,
		fieldCtorTypes:   map[string]string{},
		ctorParamFields:  map[string][]ctorParamField{},
		ctorFieldArgs:    map[string]string{},
		globalCtorTypes:  map[string]string{},
		phiOperands:      map[string][]string{},
		g:                newGraphStore(estimateGraphNodeHint(prog)),
		modCtr:           map[string]int{},
		modOrder:         map[string]int{},
		modBranch:        map[string]int{},
		funcQual:         map[string]*funcInfo{},
		funcOverloads:    map[string][]*funcInfo{},
		funcShort:        map[string][]*funcInfo{},
		globalTypes:      map[string]string{},
		classQual:        map[string]bool{},
		classDefs:        map[string]map[string]bool{},
		classExported:    map[string]bool{},
		classFields:      map[string]map[string]string{},
		importTables:     map[string]map[string]importEntry{},
		aliasTables:      map[string]map[string]calleeAlias{},
		moduleTech:       map[string]string{},
		moduleGlobals:    map[string]map[string]string{},
		globalPkgRoots:   map[string]string{},
		classStatics:     map[string]string{},
		staticDeclMemo:   map[string]string{},
		ivarSlots:        map[string]string{},
		containers:       map[string]*containerInfo{},
		pendingReads:     map[string]map[string][]string{},
		structFields:     map[string]string{},
		importStoreSlots: map[string]string{},
		paramDeclType:    map[string]string{},
		templates:        map[string]templateInfo{},
		modStr:           map[string]string{},
		dynSQLVar:        map[string]bool{},
		debugPayloadVar:  map[string]bool{},
		lambdaParams:     map[string][]string{},
		lambdaThis:       map[string]string{},
		classSelf:        map[string]string{},
		classCtors:       map[string]string{},
		paramObjects:     map[string]bool{},
		directMembers:    map[string]map[string]bool{},
		classBaseNames:   map[string][]string{},
		derivedChildren:  map[string][]string{},
		overrideFamilies: map[string][]*funcInfo{},
		membersOfShort:   map[string]map[string]bool{},
		allMembersMemo:   map[string]map[string]bool{},
	}
}

func estimateGraphNodeHint(prog nir.Program) int {
	hint := len(prog.Modules) * 4
	for _, m := range prog.Modules {
		hint += len(m.Imports)
		hint += estimateStmtListNodes(m.Body)
	}
	if hint <= 0 {
		return 0
	}
	return hint
}

func estimateStmtListNodes(stmts []nir.Stmt) int {
	n := 0
	for _, st := range stmts {
		n += estimateStmtNodes(st)
	}
	return n
}

func estimateStmtNodes(st nir.Stmt) int {
	switch s := st.(type) {
	case nil:
		return 0
	case nir.Assign:
		return 1 + len(s.Targets) + estimateExprNodes(s.Value)
	case nir.AugAssign:
		return 2 + estimateExprNodes(s.Value)
	case nir.Return:
		return 1 + estimateExprNodes(s.Value)
	case nir.ExprStmt:
		return estimateExprNodes(s.Value)
	case nir.Defer:
		return estimateStmtListNodes(s.Body)
	case nir.FuncDef:
		return 2 + len(s.Params) + len(s.ParamEntries) + len(s.ResultEntries) + estimateStmtListNodes(s.Body)
	case nir.ClassDef:
		return 1 + estimateStmtListNodes(s.Body)
	case nir.Block:
		return estimateStmtListNodes(s.Stmts)
	case nir.If:
		return 2 + estimateExprNodes(s.Cond) + estimateStmtListNodes(s.Then) + estimateStmtListNodes(s.Else)
	case nir.Loop:
		return 2 + len(s.Vars) + estimateExprNodes(s.Cond) + estimateExprNodes(s.Iter) + estimateStmtListNodes(s.Body)
	case nir.Switch:
		total := 2 + estimateExprNodes(s.Subject) + estimateStmtListNodes(s.Default)
		for _, labels := range s.Labels {
			for _, label := range labels {
				total += estimateExprNodes(label)
			}
		}
		for _, arm := range s.Cases {
			total += estimateStmtListNodes(arm)
		}
		return total
	case nir.Try:
		total := 2 + len(s.HandlerParams) + estimateStmtListNodes(s.Body) + estimateStmtListNodes(s.Finally)
		for _, h := range s.Handlers {
			total += estimateStmtListNodes(h)
		}
		return total
	default:
		return 1
	}
}

func estimateExprNodes(ex nir.Expr) int {
	switch e := ex.(type) {
	case nil:
		return 0
	case nir.Name, nir.Const:
		return 1
	case nir.Attr:
		return 1 + estimateExprNodes(e.Base)
	case nir.Index:
		return 1 + estimateExprNodes(e.Base) + estimateExprNodes(e.Key)
	case nir.Call:
		total := 2 + len(e.Args) + estimateExprNodes(e.Callee)
		for _, a := range e.Args {
			total += estimateExprNodes(a)
		}
		return total
	case nir.Format:
		total := 1
		for _, p := range e.Parts {
			total += estimateExprNodes(p)
		}
		return total
	case nir.Seq:
		total := 1
		for _, p := range e.Parts {
			total += estimateExprNodes(p)
		}
		return total
	case nir.Pair:
		return 1 + estimateExprNodes(e.Value)
	case nir.Lambda:
		return 2 + len(e.Params) + len(e.ParamEntries) + estimateStmtListNodes(e.Body)
	case nir.Thru:
		return estimateExprNodes(e.Inner)
	case nir.BinOp:
		return 1 + estimateExprNodes(e.Left) + estimateExprNodes(e.Right)
	case nir.Unary:
		return 1 + estimateExprNodes(e.Operand)
	case nir.Ternary:
		return 1 + estimateExprNodes(e.Cond) + estimateExprNodes(e.Then) + estimateExprNodes(e.Else)
	default:
		return 1
	}
}

// --- graph helpers ------------------------------------------------------

// nid mints a node id that is STABLE per module: a module-local counter, namespaced by the
// module key. So a node's id depends only on its own module's content and processing order,
// not on global cross-module ordering — the prerequisite for reusing an unchanged module's
// lowered sub-graph (incremental dataflow). Distinct module keys can never collide.
func (l *lowerer) nid(prefix string) string {
	l.modCtr[l.curNS]++
	return l.curNS + "\x1f" + prefix + "#" + strconv.Itoa(l.modCtr[l.curNS])
}

// ModuleNS is a module's per-FILE node-id namespace, derived from the file path (unique per
// file) so node ids stay file-local and stable even for languages whose resolution Key is ""
// (PHP, Ruby, …). Cross-module references use the resolution Key; node ids use this.
//
// The namespace is a 64-bit hash of the path, not the path itself. Every node in a module
// carries the namespace in its id — and, via curNS, in its control-region path — so on deep
// source trees the raw path (over a hundred bytes on a typical Java repository) was being
// repeated per node; 17 bytes carries the same identity. Everything that consumes the
// namespace treats it as an opaque token (nid, NodeModule, graphsync.moduleOf, the
// incremental cache keys), and the shipped finding fingerprint hashes rule id + location +
// concept, so ids never reach a baseline file. checkModuleNSCollisions guards the one thing
// the path gave for free: no two files sharing a namespace.
func ModuleNS(m nir.Module) string {
	path := m.File
	if path == "" {
		path = m.Key
	}
	h := fnv.New64a()
	h.Write([]byte(path))
	var b [17]byte
	b[0] = 'm'
	hex.Encode(b[1:], h.Sum(nil))
	return string(b[:])
}

// checkModuleNSCollisions rejects a program in which two distinct files hash to the same
// node-id namespace — the collision would silently merge the two modules' nodes. With a
// 64-bit namespace the probability is ~n²/2⁶⁵ (about 3e-10 at a hundred thousand files),
// so this exists to turn "effectively never" into "never silently".
func checkModuleNSCollisions(mods []nir.Module) error {
	seen := make(map[string]string, len(mods))
	for _, m := range mods {
		path := m.File
		if path == "" {
			path = m.Key
		}
		if err := noteModuleNS(seen, ModuleNS(m), path); err != nil {
			return err
		}
	}
	return nil
}

// noteModuleNS records one namespace→path claim, rejecting a second path claiming the same
// namespace. Split from the loop above because the collision branch is not reachable
// through ModuleNS without an actual 64-bit hash collision, and an untestable error path
// is indistinguishable from a wrong one.
func noteModuleNS(seen map[string]string, ns, path string) error {
	if prev, ok := seen[ns]; ok && prev != path {
		return fmt.Errorf("module namespace collision: %q and %q both hash to %s — rename one file", prev, path, ns)
	}
	seen[ns] = path
	return nil
}

func moduleTech(file string) string {
	file = strings.ToLower(file)
	switch {
	case strings.HasSuffix(file, ".java"):
		return "java"
	case strings.HasSuffix(file, ".js"), strings.HasSuffix(file, ".jsx"), strings.HasSuffix(file, ".mjs"), strings.HasSuffix(file, ".cjs"), strings.HasSuffix(file, ".html"), strings.HasSuffix(file, ".htm"):
		return "javascript"
	case strings.HasSuffix(file, ".ts"), strings.HasSuffix(file, ".tsx"), strings.HasSuffix(file, ".mts"), strings.HasSuffix(file, ".cts"):
		return "typescript"
	case strings.HasSuffix(file, ".py"):
		return "python"
	case strings.HasSuffix(file, ".rb"):
		return "ruby"
	case strings.HasSuffix(file, ".php"):
		return "php"
	case strings.HasSuffix(file, ".cs"):
		return "csharp"
	case strings.HasSuffix(file, ".go"):
		return "go"
	default:
		return ""
	}
}

func compatibleTech(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}
	return jsFamily(a) && jsFamily(b)
}

func jsFamily(t string) bool {
	return t == "javascript" || t == "typescript" || t == "tsx"
}

func (l *lowerer) node(kind, loc string, props map[string]string) string {
	return l.nodeWithID(l.nid(kind), kind, loc, props)
}

func (l *lowerer) nodeInline(kind, loc string, props map[string]string, method, calleePath, strArgs, vkind string) string {
	return l.nodeInlineWithID(l.nid(kind), kind, loc, props, method, calleePath, strArgs, vkind)
}

// nodeWithID creates a node with an explicit id — used for signature nodes (Param/Return)
// whose ids are NAME-derived (sigID) so they survive a body edit and remain valid targets for
// cross-module call edges from other (possibly cached) modules.
func (l *lowerer) nodeWithID(id, kind, loc string, props map[string]string) string {
	return l.nodeInlineWithID(id, kind, loc, props, "", "", "", "")
}

func (l *lowerer) nodeInlineWithID(id, kind, loc string, props map[string]string, method, calleePath, strArgs, vkind string) string {
	if l.unwind > 0 && kind == "Call" {
		// A call inside a `finally` or a flushed `defer` runs on every path out of the
		// region it was registered in, abrupt ones included; the marker tells the CFG
		// solver not to read an early exit as skipping it.
		if props == nil {
			props = map[string]string{}
		}
		props[usg.UnwindProp] = "1"
	}
	ord := l.modOrder[l.curNS]
	l.modOrder[l.curNS]++
	// loc/region/order live inline on the Node; props (the freshly-built extras map, often empty)
	// becomes Props directly — nil/empty when there are no extras, so most nodes carry no map.
	var extras map[string]string
	if len(props) > 0 {
		extras = props
	}
	if !storeUsesInlineNodeProps(l.g) {
		extras = propsWithInline(extras, method, calleePath, strArgs, vkind)
	}
	l.noteStoreErr(l.g.AddNode(usg.Node{ID: id, Type: "code." + kind, Loc: loc, Region: l.region,
		Order: int32(ord), HasOrder: true, Props: extras, Scope: l.lexScope,
		Method: method, CalleePath: calleePath, StrArgs: strArgs, Vkind: vkind}))
	return id
}

func storeUsesInlineNodeProps(s usg.Store) bool {
	switch st := s.(type) {
	case *usg.IntStore:
		return true
	case *recordingStore:
		return storeUsesInlineNodeProps(st.Store)
	default:
		return false
	}
}

func propsWithInline(props map[string]string, method, calleePath, strArgs, vkind string) map[string]string {
	if method == "" && calleePath == "" && strArgs == "" && vkind == "" {
		return props
	}
	if props == nil {
		props = map[string]string{}
	}
	if method != "" {
		props["method"] = method
	}
	if calleePath != "" {
		props["callee_path"] = calleePath
	}
	if strArgs != "" {
		props["str_args"] = strArgs
	}
	if vkind != "" {
		props["vkind"] = vkind
	}
	return props
}

// sigID is the stable, name-derived id of a function's signature node (a Param or Return).
// Independent of the function body and of other modules, so cross-module references to it
// stay valid when the body changes or another module is reused from cache.
func sigID(modkey, qual, kind, name string) string {
	return modkey + "\x1f" + qual + "#" + kind + "#" + name
}

func (l *lowerer) flow(a, b string) {
	if a == "" || b == "" {
		return
	}
	if g, ok := l.g.(interface{ AddFlowEdgeIfPresent(string, string) bool }); ok {
		g.AddFlowEdgeIfPresent(a, b)
		return
	}
	if !l.exists(a) || !l.exists(b) {
		return
	}
	l.noteStoreErr(l.g.AddEdge(usg.Edge{Type: "FLOWS", Src: a, Dst: b}))
}

// exists is an existence-only check; on a disk-backed store it uses Has (no detail decode) so the
// build never reads node payload back from disk.
func (l *lowerer) exists(id string) bool {
	if h, ok := l.g.(interface{ Has(string) bool }); ok {
		return h.Has(id)
	}
	_, ok, _ := l.g.GetNode(id)
	return ok
}

// --- entry --------------------------------------------------------------

func (l *lowerer) run() error {
	if err := checkModuleNSCollisions(l.prog.Modules); err != nil {
		return err
	}
	for _, m := range l.prog.Modules {
		l.curModule, l.curClass, l.curNS, l.curFile = m.Key, "", ModuleNS(m), m.File
		body := l.bodyOf(m)
		l.moduleTech[m.Key] = moduleTech(body.File)
		l.importTables[m.Key] = importTable(body)
		for _, imp := range body.Imports {
			l.importNode(body, imp)
		}
		l.register(m.Key, body.Body, "")
		l.registerGlobals(m.Key, body.Body)
	}
	l.collectAddressTaken()
	l.collectGlobalCtorTypes() // before the field pass: a field write may construct through a factory-returned global
	l.collectFieldCtorTypes()
	l.collectCtorParamFields() // joins construction sites with the classes' own methods: settled before either lowers (see ctor_param_field.go)
	for _, m := range l.prog.Modules {
		l.curModule, l.curClass, l.curNS, l.curFile = m.Key, "", ModuleNS(m), m.File
		body := l.bodyOf(m)
		l.lowerModuleBody(body)
	}
	return nil
}

// lowerModuleBody lowers one module's statements and closes the facts that are only decidable
// once the whole module has been seen. A module is the unit those facts are keyed to: the
// incremental lowerer caches a module's nodes against that module's own content, so anything
// derived from another file would go stale with nothing to invalidate it.
func (l *lowerer) lowerModuleBody(body nir.Module) {
	l.mutGlobals = l.moduleMutatedGlobals(body.Body)
	l.collectGlobalPackageRoots(body)
	l.block(body.Body, l.moduleScope(body))
	l.emitRecursionCycles()
}

// moduleMutatedGlobals reports the module-level variables this module assigns from
// somewhere other than the top level -- a function body, a method, a class body.
//
// Const-propagation seeds a module scope from each top-level initializer and every
// function body lowered afterwards inherits it, so `static int debug = 0;` makes
// `if (debug)` fold to false in every function of the file. Folding a branch does not
// merely lose precision: the arm that disagrees is never lowered, so its calls and
// statements are absent from the graph, and a branch a second function in the same file
// enables by writing the flag is invisible to every binding and rule. A variable the
// module itself overwrites is not a compile-time constant, so its declaration-site value
// is refused as one (assignCnst).
//
// Only assignments the frontend did not mark as declarations count: a declaration
// introduces a new binding, and shadowing a global is not writing it. Frontends that do
// not distinguish the two (C, Python) lose the fold for a shadowing local as well, which
// keeps a branch rather than deleting one. A write from inside a LAMBDA body is not
// collected -- C, the language this was written for, has none.
func (l *lowerer) moduleMutatedGlobals(stmts []nir.Stmt) map[string]bool {
	top, inner := map[string]bool{}, map[string]bool{}
	l.collectModuleAssigned(stmts, false, top, inner)
	var out map[string]bool
	for name := range inner {
		if !top[name] {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[name] = true
	}
	return out
}

// collectModuleAssigned records the names assigned at a module's top level in top, and the
// names assigned below a function or class declaration in inner. Control flow at the top
// level stays top level; entering a body switches to inner and never switches back.
func (l *lowerer) collectModuleAssigned(stmts []nir.Stmt, nested bool, top, inner map[string]bool) {
	mark := func(name string) {
		if name == "" || strings.ContainsAny(name, ".[") {
			return
		}
		if nested {
			inner[name] = true
		} else {
			top[name] = true
		}
	}
	for _, s := range stmts {
		switch st := s.(type) {
		case nir.BodyRef:
			// A chunked body's summary does not carry its assignments, so read the chunks
			// themselves -- the same statements l.block decodes a moment later.
			l.eachDeferred(st, func(chunk []nir.Stmt) { l.collectModuleAssigned(chunk, nested, top, inner) })
		case nir.Assign:
			if st.Decl && nested {
				continue // a declaration in a body is that body's own binding
			}
			for _, t := range st.Targets {
				mark(t)
			}
		case nir.AugAssign:
			mark(st.Target)
		case nir.FuncDef:
			l.collectModuleAssigned(st.Body, true, top, inner)
		case nir.ClassDef:
			l.collectModuleAssigned(st.Body, true, top, inner)
		case nir.Block:
			l.collectModuleAssigned(st.Stmts, nested, top, inner)
		case nir.If:
			l.collectModuleAssigned(st.Then, nested, top, inner)
			l.collectModuleAssigned(st.Else, nested, top, inner)
		case nir.Loop:
			l.collectModuleAssigned(st.Body, nested, top, inner)
		case nir.Switch:
			for _, c := range st.Cases {
				l.collectModuleAssigned(c, nested, top, inner)
			}
			l.collectModuleAssigned(st.Default, nested, top, inner)
		case nir.Try:
			l.collectModuleAssigned(st.Body, nested, top, inner)
			for _, h := range st.Handlers {
				l.collectModuleAssigned(h, nested, top, inner)
			}
			l.collectModuleAssigned(st.Finally, nested, top, inner)
		case nir.Defer:
			l.collectModuleAssigned(st.Body, nested, top, inner)
		}
	}
}

// assignCnst records t's new constant value, or forgets the one it had when the value is
// not a compile-time constant. At module scope a value the module overwrites from one of
// its own bodies is refused, so no branch folds on it -- see moduleMutatedGlobals.
func (l *lowerer) assignCnst(sc *scope, t, cv string) {
	if cv == "" || (sc.funcDepth == 0 && l.mutGlobals[t]) {
		sc.delCnst(t)
		return
	}
	sc.setCnst(t, cv)
}

func (l *lowerer) moduleScope(m nir.Module) *scope {
	// Built here, at the one point that means "this module's body is about to
	// lower", rather than in pass 1 with the import table: only this module's
	// own body reads its alias table, so an unchanged module still replays from
	// the incremental cache without its NIR being decoded at all.
	if aliases := calleeAliasTable(m); len(aliases) != 0 {
		l.aliasTables[m.Key] = aliases
	}
	sc := newScope()
	if !usesModuleGlobalSlots(m.File) {
		return sc
	}
	globals := l.moduleGlobals[ModuleNS(m)]
	if globals == nil {
		globals = map[string]string{}
		l.moduleGlobals[ModuleNS(m)] = globals
	}
	for _, name := range topLevelAssignedNames(m.Body) {
		slot := globals[name]
		if slot == "" {
			slot = l.nodeInlineWithID(sigID(l.curNS, "__module", "var", name), "Name", m.File,
				map[string]string{"module_global": "true"}, name, name, "", "")
			globals[name] = slot
		}
		sc.setNode(name, slot)
	}
	return sc
}

func usesModuleGlobalSlots(file string) bool {
	return isJSLikeModule(file) || strings.HasSuffix(file, ".go")
}

func isJSLikeModule(file string) bool {
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs"} {
		if strings.HasSuffix(file, ext) {
			return true
		}
	}
	return false
}

func topLevelAssignedNames(stmts []nir.Stmt) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range stmts {
		a, ok := s.(nir.Assign)
		if !ok {
			continue
		}
		for _, t := range a.Targets {
			if t == "" || strings.ContainsAny(t, ".[") || seen[t] {
				continue
			}
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func (l *lowerer) moduleGlobalSlot(name string) string {
	if globals := l.moduleGlobals[l.curNS]; globals != nil {
		return globals[name]
	}
	return ""
}

// staticPropSep separates the class from the property in the canonical name the PHP frontend
// gives a class static property access (`Search_Model::$search_text`). No ordinary identifier
// contains it, so a name carrying it is always a static property and never a variable.
const staticPropSep = "::$"

// classStaticSlot returns the one node standing for a class static property, allocating it on
// first use, or "" for a name that is not one. A static property is storage on the CLASS: a
// write in one method and a read in another — or in another file — are the same location, and
// unlike an instance field there is no receiver to carry the taint between them. Every access
// therefore resolves to a single node, keyed by the DECLARING class so a subclass's `self::$p`
// meets the parent's write on the parent's slot.
func (l *lowerer) classStaticSlot(name string) string {
	i := strings.Index(name, staticPropSep)
	if i <= 0 {
		return ""
	}
	prop := name[i+len("::"):] // keeps the '$'
	key := l.staticDeclaringClass(name[:i], prop) + "::" + prop
	if slot := l.classStatics[key]; slot != "" {
		return slot
	}
	slot := l.nodeInlineWithID(sigID("", "__static", "var", key), "Name", l.curFile,
		map[string]string{"class_static": "true"}, key, key, "", "")
	l.classStatics[key] = slot
	return slot
}

// rubyIvarSlot returns the one node standing for ONE instance variable of ONE Ruby class,
// keyed by the class's name. A Ruby class is one class however many files reopen it, but
// the implicit-`this` node a member's element slot hangs off is per-file, so a write and a
// read of the same `@ivar` in different files — a controller and the ERB view the framework
// renders from it, which runs with a copy of that controller's instance variables — are two
// slots nothing joins. Every element slot minted for the member (see memberElemSlot) is
// bridged to this node in both directions, which makes the class's storage the class's and
// not the file's. The id is name-derived so a cached module's edges to it stay valid across
// runs (see nodeWithID); the node itself matches no path, having neither method nor callee.
func (l *lowerer) rubyIvarSlot(cls, ivar string) string {
	key := cls + "\x1f" + ivar
	if slot := l.ivarSlots[key]; slot != "" {
		return slot
	}
	slot := l.nodeInlineWithID(sigID("", "__ivar", "var", key), "Name", l.curFile,
		map[string]string{"ruby_ivar": "true"}, "", "", "", "")
	l.ivarSlots[key] = slot
	return slot
}

// memberElemSlot returns the receiver's element slot for one declared member of class cls,
// bridging it to the class-wide slot when the member is a Ruby instance variable (members
// that keep the `@` sigil — a shape no other language's member names have). Other members
// return the element slot unchanged.
func (l *lowerer) memberElemSlot(self, cls, member, loc string) string {
	slot := l.elemNode(self, member, loc)
	if !strings.HasPrefix(member, "@") {
		return slot
	}
	iv := l.rubyIvarSlot(cls, member)
	l.flow(slot, iv)
	l.flow(iv, slot)
	return slot
}

// staticDeclaringClass answers which class a static property is declared on. PHP does not
// redeclare an inherited static — `self::$p` in a subclass names the parent's storage and the
// subclass body says nothing about it — so the class named at the access is often not the one
// that owns the property. Prefer that class when it declares the property; otherwise take the
// one class in the program that does. Two classes declaring the same property name is an
// ambiguity, and the name as written stands, so unrelated statics never merge.
func (l *lowerer) staticDeclaringClass(cls, prop string) string {
	key := cls + "\x00" + prop
	if decl, ok := l.staticDeclMemo[key]; ok {
		return decl
	}
	decl := cls
	if !l.membersOfShort[cls][prop] {
		found, n := "", 0
		for c, members := range l.membersOfShort {
			if members[prop] {
				found, n = c, n+1
			}
		}
		if n == 1 {
			decl = found
		}
	}
	l.staticDeclMemo[key] = decl
	return decl
}

func (l *lowerer) importNode(m nir.Module, imp nir.Import) {
	props := map[string]string{
		"local":   imp.Local,
		"module":  imp.Module,
		"package": importPackageRoot(imp.Module),
	}
	if imp.Symbol != "" {
		props["symbol"] = imp.Symbol
	}
	if imp.IsModule {
		props["is_module"] = "true"
	} else {
		props["is_module"] = "false"
	}
	l.node("Import", m.File, props)
}

func importTable(m nir.Module) map[string]importEntry {
	out := map[string]importEntry{}
	for _, imp := range m.Imports {
		if imp.IsModule {
			out[imp.Local] = importEntry{kind: "mod", module: imp.Module}
		} else {
			out[imp.Local] = importEntry{kind: "sym", module: imp.Module, symbol: imp.Symbol}
		}
	}
	return out
}

func importPackageRoot(module string) string {
	module = strings.TrimSpace(module)
	if module == "" {
		return ""
	}
	if strings.HasPrefix(module, "@") {
		parts := strings.Split(module, "/")
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	}
	if i := strings.IndexByte(module, '/'); i > 0 {
		return module[:i]
	}
	return module
}

// declClass is the class a declaration belongs to: the one that lexically encloses it, or —
// for a language that writes a method apart from its type — the receiver type it names.
func declClass(enclosing string, st nir.FuncDef) string {
	if enclosing != "" {
		return enclosing
	}
	return st.Recv
}

// makeFuncInfo creates a function's signature nodes (Param/Return) with stable, name-derived
// ids and returns its funcInfo. Shared by pass-1 registration and the pass-2 nested-function
// fallback so both mint identical, body-independent signature ids — the anchor cross-module
// call edges (and reused modules) point at.
func (l *lowerer) makeFuncInfo(modkey, cls string, st nir.FuncDef) *funcInfo {
	prefix := ""
	if cls != "" {
		prefix = cls + "."
	}
	rel := prefix + st.Name // module-relative qualified name
	// signature node ids use the per-FILE namespace (curNS), so they are file-local and stable
	// even when the resolution key (modkey) is shared ("") across files.
	ns := l.curNS
	params := map[string]string{}
	order := make([]string, 0, len(st.Params))
	for _, p := range st.Params {
		props := map[string]string{"name": p, "func": st.Name}
		if typ := st.ParamTypes[p]; typ != "" {
			props["decl_type"] = typ
		}
		if st.Exported {
			// public-API parameter: a library entry point (see ParamSourceAdapter).
			props["exported"] = "true"
		}
		params[p] = l.nodeWithID(sigID(ns, rel, "param", p), "Param", st.Loc, props)
		l.paramObjects[params[p]] = true
		if typ := st.ParamTypes[p]; typ != "" {
			l.paramDeclType[params[p]] = typ
		}
		order = append(order, p)
	}
	fi := &funcInfo{
		paramNames: order,
		params:     params,
		paramTypes: st.ParamTypes,
		ret:        l.nodeWithID(sigID(ns, rel, "ret", ""), "Return", st.Loc, map[string]string{"func": st.Name}),
		retType:    st.Returns,
		module:     modkey, cls: cls, name: st.Name,
		paramEntries:  st.ParamEntries,
		resultEntries: st.ResultEntries,
		// an empty body marks an interface/abstract method: a call typed to it must dispatch
		// to the concrete implementations (whose bodies carry the taint).
		abstract: len(st.Body) == 0,
		static:   st.Static,
	}
	// A method (no explicit self param[0]) gets a STABLE `this` node, so the receiver at every
	// call site can be ALIASED to it (field mutations via this reach the receiver object —
	// object-sensitivity for fluent/builder mutators). Languages with an explicit self param
	// (Python/Go) keep param[0]; this is the implicit-this case.
	//
	// The node belongs to the CLASS, not to the method. A field is written by one call
	// (`this.p = v` in a constructor or a setter) and read by a separate, later one
	// (`this.p` in a renderer); with a node per method those are two unrelated containers
	// and the taint stops at the property. One node per class makes them one element slot.
	if cls != "" && (len(order) == 0 || order[0] != l.selfName) {
		fi.selfNode = l.classSelfNode(ns, cls, st.Loc)
	}
	fi.ctor = isConstructorName(st.Name, cls)
	return fi
}

// classSelfNode returns (creating on first use) the class's stable implicit-`this` node.
func (l *lowerer) classSelfNode(ns, cls, loc string) string {
	key := ns + "\x1f" + cls
	if id := l.classSelf[key]; id != "" {
		return id
	}
	id := l.nodeWithID(sigID(ns, cls, "self", ""), "Param", loc, map[string]string{"name": "this", "class": cls})
	l.classSelf[key] = id
	l.paramObjects[id] = true
	return id
}

// pyBareParamValue reports whether the expression is exactly a bare reference to a parameter
// of the current function. The shape matters because a parameter's taint is the caller's
// whole-object approximation (the wrapper rule puts every argument's taint on a constructed
// object, the receiver edge puts the receiver's on `self`): parking THAT in a slot every
// method of the class reads multiplies one imprecise node class-wide. A value the method
// DERIVES — a call, a field read, an operator — is what the slot is for; the parameter keeps
// its own arg→param route into every method that names it.
func (l *lowerer) pyBareParamValue(e nir.Expr, sc *scope) bool {
	nm, ok := e.(nir.Name)
	if !ok {
		return false
	}
	vn := sc.node[nm.ID]
	return vn != "" && l.paramObjects[vn]
}

// isConstructorName reports whether a method of `cls` is the class's constructor. A
// construction site names the CLASS, not the method, so resolving `new T(a)` to a body needs
// the declaration the language spells the constructor with: the class's own name (Java, C#,
// ActionScript, PHP 4-style) or one of the reserved names.
func isConstructorName(name, cls string) bool {
	if cls == "" || name == "" {
		return false
	}
	switch name {
	case "constructor", "__init__", "__construct":
		return true
	}
	return name == cls
}

// --- pass 1: registration ----------------------------------------------

// aliasReceiverSelf makes a method's stable `this` node share the receiver's container info, so
// a field mutation via `this` inside the method (this.X = …) reaches the RECEIVER object the
// method was called on, and vice versa (object-sensitivity for fluent/builder mutators like
// `req.AddParameter(p) => this.With(x => x.Parameters.Add(p))`). Merge-and-repoint, so it is
// independent of whether the call site or the callee body is lowered first.
func (l *lowerer) aliasReceiverSelf(recv, self string) {
	if recv == "" || self == "" {
		return
	}
	rc := l.cinfo(recv)
	if sc := l.containers[self]; sc != nil && sc != rc {
		for k, slot := range sc.elems {
			if slot == "" {
				continue
			}
			if rc.elems[k] == "" {
				rc.elems[k] = slot
			} else if rc.elems[k] != slot {
				l.flow(slot, rc.elems[k])
				l.flow(rc.elems[k], slot)
			}
		}
		if sc.dirty {
			rc.dirty = true
		}
		// the callee's own reads of `this.X` become reads of the receiver object: connect each
		// to the merged slot. This is the half that carries a stored value across two calls —
		// the setter's write and the getter's read are in different bodies, and the receiver at
		// the call site is the only thing that says they are the same object.
		for k, readers := range sc.reads {
			for _, reader := range readers {
				l.addFieldReader(rc, k, reader)
			}
		}
		if sc.modelsWrites {
			rc.modelsWrites = true
		}
	}
	l.containers[self] = rc // future this.X / recv.X accesses share the same slots
	l.adoptPendingReads(rc, self)
}

// classMemberSet returns the transitive data-member names of "modkey::Class": its declared
// members plus those inherited from base classes (resolved by short name across files, so an
// inherited property like RequestHeaders' `Parameters` from ParametersCollection<T> is included).
// Memoized; cycle-safe.
func (l *lowerer) classMemberSet(modkey, class string) map[string]bool {
	qual := modkey + "::" + class
	if m, ok := l.allMembersMemo[qual]; ok {
		return m
	}
	out := map[string]bool{}
	l.allMembersMemo[qual] = out // mark in-progress (cycle guard)
	for m := range l.directMembers[qual] {
		out[m] = true
	}
	for _, base := range l.classBaseNames[qual] {
		// resolve the base by short name: union the declared members of every class with that
		// name, and recurse through that class's own bases where it is defined.
		for m := range l.membersOfShort[base] {
			out[m] = true
		}
		for bq := range l.directMembers {
			if strings.HasSuffix(bq, "::"+base) {
				bmod := strings.TrimSuffix(bq, "::"+base)
				for m := range l.classMemberSet(bmod, base) {
					out[m] = true
				}
			}
		}
	}
	return out
}

// registerGlobals records the declared type of each MODULE-LEVEL variable. A module's own
// statements type its globals as they are lowered, but only in declaration order and only
// for its own scope: a package whose registry variable is declared in one file and used in
// another, or read from a different package entirely, has nothing to dispatch on. The
// declaration is a fact about the program, not about the order its files were walked, so it
// belongs to pass 1 with the other signatures. Only the top level counts — a local of the
// same shape inside a function is that function's, and register() recurses into bodies.
func (l *lowerer) registerGlobals(modkey string, stmts []nir.Stmt) {
	for _, s := range stmts {
		switch st := s.(type) {
		case nir.BodyRef:
			if st.Summarized {
				l.registerGlobals(modkey, st.Summary.Declarations)
			} else {
				l.eachDeferred(st, func(chunk []nir.Stmt) { l.registerGlobals(modkey, chunk) })
			}
		case nir.Assign:
			if st.Type == "" || len(st.Targets) != 1 {
				continue
			}
			name := st.Targets[0]
			if name == "" || strings.ContainsAny(name, ".[") {
				continue
			}
			l.globalTypes[modkey+"::"+name] = st.Type
			if l.p1 != nil {
				l.p1.Globals = append(l.p1.Globals, cfGob{modkey, name, st.Type})
			}
		}
	}
}

// globalClass is the class a module-level variable was declared to hold.
func (l *lowerer) globalClass(modkey, name string) ([2]string, bool) {
	typ := l.globalTypes[modkey+"::"+name]
	if typ == "" {
		return [2]string{}, false
	}
	if l.classQual[modkey+"::"+typ] {
		return [2]string{modkey, typ}, true
	}
	if mods := l.classDefs[typ]; len(mods) == 1 {
		for m := range mods {
			return [2]string{m, typ}, true
		}
	}
	return [2]string{}, false
}

// registerInvokedBodies registers the declarations of every immediately-invoked function
// expression reachable from e. The body of `(function () { … })()` is the lexical scope of
// the functions declared in it, and JavaScript hoists a function declaration to the top of
// its scope, so a call to a SIBLING declared LATER in the same body resolves — the
// revealing-module pattern `var M = (function () { function handler(p) { helper(p); }
// function helper(x) { … } return { handler: handler }; })();` is written that way as a
// matter of course. The frontend splices an IIFE written as a bare STATEMENT into the module,
// which is what put those declarations in front of pass 1; the assigned and argument forms
// stay expressions, so registering them here is what puts their declarations in front of
// pass 1 too, and a forward reference to a sibling resolves instead of dead-ending the call.
// Pass 2 lowers the body either way, so this
// only adds what hoisting already means: the declaration is known before the body runs.
func (l *lowerer) registerInvokedBodies(modkey string, e nir.Expr, cls string) {
	switch ex := e.(type) {
	case nir.Thru:
		l.registerInvokedBodies(modkey, ex.Inner, cls)
	case nir.Call:
		if lam, ok := calleeLambda(ex.Callee); ok {
			l.register(modkey, lam.Body, cls)
		}
		// `Namespace.mod = (function () { … })()` lowers the assignment to a write call whose
		// argument is the invocation, so the IIFE reaches pass 1 in argument position.
		for _, a := range ex.Args {
			l.registerInvokedBodies(modkey, a, cls)
		}
	}
}

func (l *lowerer) register(modkey string, stmts []nir.Stmt, cls string) {
	for _, s := range stmts {
		switch st := s.(type) {
		case nir.Assign:
			l.registerInvokedBodies(modkey, st.Value, cls)
		case nir.ExprStmt:
			l.registerInvokedBodies(modkey, st.Value, cls)
		case nir.BodyRef:
			if st.Summarized {
				l.register(modkey, st.Summary.Declarations, cls)
			} else {
				l.eachDeferred(st, func(chunk []nir.Stmt) { l.register(modkey, chunk, cls) })
			}
		case nir.ClassDef:
			l.classQual[modkey+"::"+st.Name] = true
			if l.classDefs[st.Name] == nil {
				l.classDefs[st.Name] = map[string]bool{}
			}
			l.classDefs[st.Name][modkey] = true
			if st.Exported {
				// the type-visibility fact a narrowing guard is attributed against: who can
				// construct the class (see type_narrowing.go). Only exported classes are
				// recorded -- not-exported is the zero value.
				l.classExported[modkey+"::"+st.Name] = true
				if l.p1 != nil {
					l.p1.ClassExported = append(l.p1.ClassExported, modkey+"::"+st.Name)
				}
			}
			if l.p1 != nil {
				l.p1.ClassQual = append(l.p1.ClassQual, modkey+"::"+st.Name)
				l.p1.ClassDefs = append(l.p1.ClassDefs, st.Name)
			}
			// inheritance-aware implicit-this: record declared members (by qual + by short name)
			// and base names, so a bare member ref in a method resolves to `this.<member>`.
			if len(st.Members) > 0 {
				qual := modkey + "::" + st.Name
				if l.directMembers[qual] == nil {
					l.directMembers[qual] = map[string]bool{}
				}
				if l.membersOfShort[st.Name] == nil {
					l.membersOfShort[st.Name] = map[string]bool{}
				}
				for _, m := range st.Members {
					l.directMembers[qual][m] = true
					l.membersOfShort[st.Name][m] = true
				}
			}
			if len(st.Bases) > 0 {
				qual := modkey + "::" + st.Name
				l.classBaseNames[qual] = st.Bases
				for _, base := range st.Bases {
					l.derivedChildren[shortClassName(base)] = append(l.derivedChildren[shortClassName(base)], qual)
				}
				if l.p1 != nil {
					l.p1.ClassBases = append(l.p1.ClassBases, cbGob{qual, st.Bases})
				}
			}
			// record field -> declared class type (for cross-file method resolution
			// on field receivers, e.g. Spring `@Autowired UserService svc; svc.m()`).
			for _, bs := range st.Body {
				if a, ok := bs.(nir.Assign); ok && a.Type != "" && len(a.Targets) == 1 {
					if l.classFields[modkey+"::"+st.Name] == nil {
						l.classFields[modkey+"::"+st.Name] = map[string]string{}
					}
					l.classFields[modkey+"::"+st.Name][a.Targets[0]] = a.Type
					if l.p1 != nil {
						l.p1.ClassFields = append(l.p1.ClassFields, cfGob{modkey + "::" + st.Name, a.Targets[0], a.Type})
					}
				}
			}
			l.register(modkey, st.Body, st.Name)
		case nir.FuncDef:
			cls := declClass(cls, st)
			prefix := ""
			if cls != "" {
				prefix = cls + "."
			}
			qual := modkey + "::" + prefix + st.Name
			info := l.makeFuncInfo(modkey, cls, st)
			if info.ctor {
				l.classCtors[modkey+"::"+cls] = qual
			}
			l.funcQual[qual] = info
			l.funcOverloads[qual] = append(l.funcOverloads[qual], info)
			l.funcShort[st.Name] = append(l.funcShort[st.Name], info)
			if l.p1 != nil {
				l.p1.Funcs = append(l.p1.Funcs, fiGob{
					Qual: qual, Short: st.Name, ParamNames: info.paramNames, Params: info.params,
					ParamTypes: info.paramTypes, Ret: info.ret, RetType: info.retType, Module: info.module, Cls: info.cls,
					Name: info.name, ParamEntries: info.paramEntries, ResultEntries: info.resultEntries, Abstract: info.abstract,
					SelfNode: info.selfNode, Static: info.static,
				})
			}
			// recurse into the body to register NESTED LOCAL FUNCTIONS (C# local functions, JS
			// inner function declarations) so a FORWARD reference resolves regardless of
			// declaration order.
			l.register(modkey, st.Body, cls)
		}
	}
}

// --- pass 2: statements ------------------------------------------------

func (l *lowerer) block(stmts []nir.Stmt, sc *scope) {
	for _, s := range stmts {
		l.stmt(s, sc)
	}
}

func (l *lowerer) stmt(s nir.Stmt, sc *scope) {
	switch st := s.(type) {
	case nir.BodyRef:
		l.eachDeferred(st, func(chunk []nir.Stmt) { l.block(chunk, sc) })
	case nir.ClassDef:
		prev := l.curClass
		l.curClass = st.Name
		l.classNest = append(l.classNest, st.Name)
		// The class's own field annotations go in ahead of the member walk: a field is not a
		// member the walk collects (it lowers to a bare assignment), and a class that declares
		// no methods at all -- the shape an entity whose fields carry validation constraints
		// usually takes -- would otherwise have no member evidence for them to ride on.
		memberTokens := append(append([]string{}, st.FieldAnnotations...), l.classMemberContextTokens(st.Body)...)
		l.classContextAnalysisEvent(st.Loc, st.Name, st.Bases, memberTokens)
		l.block(st.Body, newScope())
		l.classNest = l.classNest[:len(l.classNest)-1]
		l.curClass = prev
	case nir.FuncDef:
		// a method declared outside its type (Go's `func (c *T) M()`) belongs to that type
		// for the whole of its body: it registers, resolves and mints signature ids under
		// "module::T.M", exactly as a method nested in T's declaration would.
		if cls := declClass(l.curClass, st); cls != l.curClass {
			prev := l.curClass
			l.curClass = cls
			defer func() { l.curClass = prev }()
		}
		prefix := ""
		if l.curClass != "" {
			prefix = l.curClass + "."
		}
		rel := prefix + st.Name
		qual := l.curModule + "::" + rel
		info := l.funcQual[qual]
		// Overload set: funcQual keeps ONE declaration per name, so a body lowered against it
		// binds THIS declaration's parameters to a SIBLING overload's param nodes — every name
		// only this signature has goes unbound, and the body is cut off from every call site.
		// Bind the body to its own signature instead, but only when funcQual's pick genuinely
		// cannot serve it: two files declaring the same class and method identically (a PHP
		// vulnerable/fixed pair, a Java same-package duplicate) are NOT overloads, and they keep
		// sharing one signature exactly as before.
		if cands := l.funcOverloads[qual]; len(cands) > 1 && !hasParams(info, st.Params) {
			if own := overloadForSignature(cands, st.Params, sigID(l.curNS, rel, "ret", "")); own != nil {
				info = own
			}
		}
		if info == nil {
			info = l.makeFuncInfo(l.curModule, l.curClass, st)
			l.funcQual[qual] = info
			l.funcOverloads[qual] = append(l.funcOverloads[qual], info)
			l.funcShort[st.Name] = append(l.funcShort[st.Name], info)
		}
		l.promoteCapturedJSBindings(st.Body, st.Params, sc, st.Loc)
		// closure capture: a nested function sees the enclosing scope's bindings, so a free
		// variable's taint flows into the body. Params are reseeded below, shadowing.
		//
		// The body lowers against the ENCLOSING scope inside a function frame rather than
		// against a copy of it: every write is journaled and undone on exit, so the parent
		// is restored exactly while the body still reads the parent's bindings. The
		// promotion above stays outside the frame — a promoted lexical binding is meant to
		// outlive the function that triggered it.
		fm := sc.markFunc()
		inner := sc
		if info != nil {
			for name, id := range info.params {
				inner.setNode(name, id)
				if typ := info.paramTypes[name]; typ != "" {
					if pair, ok := l.resolveTypeName(typ, l.importTables[l.curModule]); ok {
						inner.setTyp(name, pair)
					}
				}
			}
			if argsParam := info.params[nir.JSArgumentsParam]; argsParam != "" {
				inner.setNode("arguments", argsParam)
			}
			inner.setNode("__ret__", info.ret)
		}
		if info != nil {
			for _, pe := range l.effectiveParamEntries(info) {
				if paramNode := info.params[pe.Param]; paramNode != "" {
					l.parameterEntry(paramNode, st.Loc, pe.Tokens)
				}
			}
		}
		if l.curClass != "" && len(st.Params) > 0 && st.Params[0] == l.selfName {
			inner.setTyp(l.selfName, [2]string{l.curModule, l.curClass})
		}
		// Go's receiver is declared outside the parameter list, so `r` in `func (r *Rule) M()`
		// is a free name in the body with no binding and no type. Record it for the duration of
		// the body so a field access through it is known to be a field of Rule.
		prevRecv := l.goRecv
		l.goRecv = [2]string{}
		if st.RecvName != "" && l.curClass != "" {
			l.goRecv = [2]string{st.RecvName, l.curClass}
		}
		defer func() { l.goRecv = prevRecv }()
		// languages with no explicit self param (C#) still need a STABLE `this` node per method
		// languages with no explicit self param (C#, Java, JS/TS, …) need a STABLE `this` node
		// so `this.Field` writes/reads — and inheritance-aware implicit-`this` member refs —
		// connect within the method, connect ACROSS the class's methods, and escape via
		// `return this`. Without it every `this` occurrence is a fresh node with its own
		// element slots, so a property one method writes is invisible to the method that
		// reads it. The node is also the alias target a call site merges its receiver into,
		// which is what carries a value a setter parked on a field to the getter that reads
		// it back. The keyword is "this" in every language that has no explicit self param
		// (the merged multi-language Program loses per-language SelfName), so key on "this";
		// PHP's `$this` maps onto the same node in eval.
		// Use the STABLE funcInfo.selfNode so call sites can alias the receiver to it.
		if l.curClass != "" && inner.node["this"] == "" && info != nil && info.selfNode != "" {
			inner.setNode("this", info.selfNode)
			inner.setTyp("this", [2]string{l.curModule, l.curClass})
		}
		// seed enclosing-class field receivers so `field.method()` resolves. In Java a method of
		// a NESTED class also sees the lexically enclosing classes' fields — an inner class holds
		// an implicit reference to the enclosing instance, and a static nested class reaches the
		// outer class's static fields the same way — so `field.method()` there is a call on the
		// OUTER class's field. Without those scopes the receiver has no type, resolution falls
		// back to keying the call by callee name alone, and a name declared more than once (an
		// interface plus its implementations) resolves to nothing. Java-only: a nested class in
		// Python/JS/C# does NOT see the enclosing class's fields, so seeding them there would
		// type a name the language resolves elsewhere. Go is excluded for the same reason by a
		// sharper edge: Go references a field through its receiver (`s.http`), never bare, and a
		// bare name that happens to match a field is usually something else entirely — the
		// `import "net/http"` alias inside a struct-wrapping client is the canonical `http`.
		// Go field-receiver calls take the declared-type route in resolveTargets instead.
		var classScopes []string
		if moduleTech(l.curFile) != "go" {
			classScopes = []string{l.curClass}
			if len(l.classNest) > 1 && moduleTech(l.curFile) == "java" {
				classScopes = l.classNest
			}
		}
		for _, cls := range classScopes {
			for fld, typ := range l.classFields[l.curModule+"::"+cls] {
				if pair, ok := l.resolveTypeName(typ, l.importTables[l.curModule]); ok {
					inner.setTyp(fld, pair)
				}
			}
		}
		// each function gets a distinct region ROOT, so structural dominance never spans
		// functions (cross-function flows fall back to presence semantics — conservative).
		saveRegion, saveRoot, saveCond := l.region, l.funcRoot, l.branchCond
		l.region = l.functionRegion()
		l.funcRoot = l.region
		l.branchCond = "" // a body of its own: the enclosing branch's condition is not its
		saveDecorators := l.curDecorators
		l.curDecorators = append(append([]string{}, st.ContextTokens...), st.Decorators...)
		l.functionContextAnalysisEvent(st.Loc, l.curDecorators)
		// Ahead of every body node, so a member a framework applies while building an
		// argument dominates each sink in this function (see parameterMemberAnalysisEvents).
		l.parameterMemberAnalysisEvents(info, st)
		saveStatic := l.curStatic
		l.curStatic = st.Static // a nested `def` is an instance method again, so this is not inherited
		saveFunc := l.curFunc
		l.curFunc = funcQualKey(info)
		l.deferred = append(l.deferred, nil)
		l.block(st.Body, inner)
		l.flushDeferred() // deferred bodies belong to THIS function, so flush inside the frame
		sc.undoFunc(fm)
		l.curStatic = saveStatic
		l.curFunc = saveFunc
		l.curDecorators = saveDecorators
		l.region, l.funcRoot, l.branchCond = saveRegion, saveRoot, saveCond
	case nir.Assign:
		val := l.eval(st.Value, sc)
		var typ [2]string
		hasTyp := false
		// the type a call RETURNS, when the call is not a constructor. It types the target
		// for RESOLUTION only (below), never for binding: `svc := registry.Service()` binds
		// the value the call produced, and calling that value a value of the declared result
		// type is an inference, not something the assignment says.
		var callTyp [2]string
		hasCallTyp := false
		if call, ok := st.Value.(nir.Call); ok {
			if t, ok := l.resolveCtor(call.Callee); ok {
				typ, hasTyp = t, true
			} else if len(st.Targets) == 1 { // a multi-value call types none of its targets
				callTyp, hasCallTyp = l.callResultClass(call, sc)
			}
		}
		if !hasTyp && st.Type != "" { // declared type (no/foreign RHS), e.g. Spring DI field
			if pair, ok := l.resolveTypeName(st.Type, l.importTables[l.curModule]); ok {
				typ, hasTyp = pair, true
			} else {
				// External/library declared types are still useful for binding receiver
				// constraints even when there is no project class body to resolve.
				typ, hasTyp = [2]string{"", st.Type}, true
			}
		}
		cv := constStr(st.Value)
		if cv == "" { // config read folded to its real value (e.g. getProperty("mode") -> "fast")
			if pv, ok := l.propConst(st.Value); ok {
				cv = pv
			}
		}
		if cv == "" { // foldable string/char value (e.g. switchTarget = "ABC".charAt(1) -> "B")
			if sv, ok := l.constStrVal(st.Value, sc); ok {
				cv = sv
			}
		}
		iterValues, iterOK := l.constIterationValues(st.Value, sc)
		for _, target := range st.Targets {
			if iterOK {
				sc.setIter(target, append([]string(nil), iterValues...))
			} else {
				sc.delIter(target)
			}
		}
		for _, t := range st.Targets {
			// a class static property write stores into the class's slot, which is where every
			// other method's read of the same property looks. Nothing else below applies: the
			// name is a class-qualified property, not a variable a scope can hold.
			if slot := l.classStaticSlot(t); slot != "" {
				l.flow(val, slot)
				continue
			}
			// Hardcoded secret (CWE-798): a secret-named target assigned a NON-TRIVIAL string literal,
			// directly, as an os.getenv(...,"default") fallback, or as the default argument of a
			// constructor/config call — all baked into source. Skip test/seed files.
			if secretNamedTarget(t) && !inTestOrSeedFile(st.Loc) {
				if plausibleSecretLiteral(cv) || plausibleSecretLiteral(envDefaultConst(st.Value, l)) ||
					plausibleSecretLiteral(ctorDefaultConst(st.Value)) {
					l.syntheticCall("analysis.secret.hardcoded", "hardcoded_secret", val, st.Loc, "secret="+t)
				}
			}
			// Debug enabled by default (CWE-489): DEBUG flag defaulting to a truthy value.
			if debugNamedTarget(t) && truthyDefault(st.Value, l) {
				l.syntheticCall("analysis.config.debug_on", "debug_on", val, st.Loc, "debug_default_true")
			}
			// Track module-level string constants (e.g. `PATTERN = r"((a)+)+"`) so a regex call
			// that references the name by identifier can resolve the literal for ReDoS detection.
			if l.region == "" && cv != "" {
				l.modStr[t] = cv
				// The Java constant route of the same weakness: hoisting the pattern into a
				// class-level `static final String` and handing the NAME to a wrapper that
				// compiles it is idiomatic, and at that call site no regex API and no literal
				// is visible, so the structure of the value is the only fact left. Reported
				// where the constant is declared, and gated on the tech for the same reason
				// the API routes are. The test guard reads the module's file: a Java loc
				// carries the base name only, so the statement's own loc cannot answer it.
				if moduleTech(l.curFile) == "java" && catastrophicRegex(javaUnescapeString(cv)) && !inTestOrSeedFile(l.curFile) {
					l.syntheticCall("analysis.dos.catastrophic_regex", "catastrophic_regex", val, st.Loc, "redos")
				}
			}
			// Track dynamically-built query strings for the deferred `q = f"..."; execute(q)` form.
			if isDynamicStringExpr(st.Value) {
				l.dynSQLVar[t] = true
			} else if cv != "" {
				delete(l.dynSQLVar, t)
			}
			// Track response payloads that leak internal config for the deferred
			// `payload = {...os.environ...}; return JsonResponse(payload)` form.
			if exposesInternalConfig(st.Value, 0) {
				l.debugPayloadVar[t] = true
			}
			// Plaintext password storage (CWE-256/312/916): an ORM model column named password
			// declared as a plain string type with no hashing.
			if plaintextPasswordColumn(t, st.Value) {
				l.syntheticCall("analysis.storage.plaintext_password", "plaintext_password", val, st.Loc, "password_column")
			}
			// Wildcard host/origin allow-list (CWE-16) and disabled TLS cert checking (CWE-295) —
			// both routed through the insecure-config sink.
			if allowedHostsWildcard(t, st.Value) {
				l.syntheticCall("analysis.config.insecure_header", "insecure_header", val, st.Loc, "header=allowed_hosts_wildcard")
			}
			// Module-level credential constant (CWE-798): an ALL-CAPS module constant named
			// PASSWORD/USERNAME/… assigned a plausible literal. Narrow (uppercase + module scope +
			// non-test) so lowercase form fields / test fixtures don't add noise; "password" is
			// otherwise excluded from secretNamedTarget for exactly that reason.
			if l.region == "" && credentialConstName(t) && !inTestOrSeedFile(st.Loc) {
				if plausibleSecretLiteral(cv) {
					l.syntheticCall("analysis.secret.hardcoded", "hardcoded_secret", val, st.Loc, "credential_const="+t)
				}
			}
			// Console email backend (CWE-532): reset/verification emails (with their tokens) are
			// printed to stdout/logs — `EMAIL_BACKEND = "...console.EmailBackend"`.
			if strings.EqualFold(t, "EMAIL_BACKEND") || strings.HasSuffix(strings.ToUpper(t), ".EMAIL_BACKEND") {
				if v, ok := litVal(st.Value); ok && strings.Contains(strings.ToLower(v), "console") && strings.Contains(v, "EmailBackend") {
					l.syntheticCall("analysis.disclosure.sensitive_log", "sensitive_log", val, st.Loc, "console_email_backend")
				}
			}
			if certCheckDisabled(t, st.Value) {
				l.syntheticCall("analysis.config.insecure_header", "insecure_header", val, st.Loc, "header=cert_check_disabled")
			}
			localDecl := st.Decl && l.region != ""
			targetTyp, targetHasTyp := typ, hasTyp
			if !targetHasTyp {
				if prev, ok := sc.typ[t]; ok && prev[1] != "" {
					targetTyp, targetHasTyp = prev, true
				}
			}
			targetVal := val
			if targetHasTyp && targetTyp[1] != "" {
				targetVal = l.typedBindingNode(val, targetTyp[1])
			}
			if !targetHasTyp && hasCallTyp {
				targetTyp, targetHasTyp = callTyp, true
			}
			if base, field, ok := splitFieldTarget(t); ok && !localDecl {
				// `r.Spec = v` on a value of a declared struct type: store into that type's
				// field slot, which a read of the same field anywhere pulls from.
				if !strings.Contains(field, ".") {
					if mod, typ, known := l.structFieldOwner(base, sc); known {
						l.flow(targetVal, l.structFieldSlot(mod, typ, field, st.Loc))
					}
					// `self.attr = v` (Python): the target names a field of the class's own object,
					// so the value has to land in the slot a later `self.attr` read draws its
					// taint from — the store the method-less field-write call already carries for
					// the frontends that model one. Without it the write only rebinds the dotted
					// name in this scope, and the read is a fresh Attr node joined to nothing.
					// The slot is the class's stable self node: `self` is a per-method parameter
					// there, so per-method slots would leave a constructor storing a value and
					// the method that reads it back as two unrelated containers — the join the
					// implicit-`this` languages already get from makeFuncInfo. Two shapes stay
					// out, both measured on the real-repository corpus:
					//
					// - a store on any other base (`obj.attr = v`): the base is a local or a
					//   parameter the caller may alias, and the receiver/alias machinery already
					//   joins what does join. Standing up per-field slots on every local object
					//   moved detections there, so the base this carries is the one object every
					//   method of the class shares by construction.
					// - a bare parameter as the value (pyBareParamValue): persisting the
					//   caller's whole-object approximation into a class-wide slot is what
					//   launders a tainted constructor argument through any method that reads
					//   the field back.
					if pyAttrStores(l.curFile) && l.curClass != "" && base == l.selfName &&
						!l.pyBareParamValue(st.Value, sc) {
						l.flow(targetVal, l.readFieldSlot(l.classSelfNode(l.curNS, l.curClass, st.Loc), field, st.Loc))
					}
				}
				if slot := l.moduleGlobalSlot(base); slot != "" {
					l.globalMutationAnalysisEvent(st.Loc, []string{
						"base:" + base,
						"field:" + field,
						"target:" + t,
					})
					l.flow(targetVal, slot)
				}
			}
			// bare member write `remoteAddr = value` — the spelling Java uses for what C# may
			// also write `this.remoteAddr = value`. A bare READ of a member already resolves to
			// ONE node for the whole class (the field's declaration, or the receiver's field slot
			// where the declaration produced no node), but a write that only rebinds the name
			// inside the method that makes it leaves a constructor storing a value and a getter
			// returning it as unrelated nodes. Route the value into the node a read of that member resolves
			// to — the same thing the lexical-binding case just below does for a write that
			// rebinds a captured name. A declaration introduces a local, which is not the field.
			if !st.Decl && !sc.lex[t] && !strings.Contains(t, ".") && l.curClass != "" &&
				l.classMemberSet(l.curModule, l.curClass)[t] {
				if d := sc.node[t]; d != "" {
					if d != targetVal {
						l.flow(targetVal, d)
					}
				} else if self := sc.node["this"]; self != "" {
					l.flow(targetVal, l.memberElemSlot(self, l.curClass, t, st.Loc))
				}
			}
			if sc.lex[t] && !st.Decl {
				l.flow(targetVal, sc.node[t])
				if targetHasTyp {
					sc.setTyp(t, targetTyp)
				}
				l.assignCnst(sc, t, cv)
				continue
			}
			if slot := l.moduleGlobalSlot(t); slot != "" && !localDecl {
				l.flow(targetVal, slot)
				sc.setNode(t, slot)
				if targetHasTyp {
					sc.setTyp(t, targetTyp)
				}
				l.assignCnst(sc, t, cv)
				continue
			}
			if st.Decl {
				delete(sc.lex, t)
			}
			sc.setNode(t, targetVal)
			if targetHasTyp {
				sc.setTyp(t, targetTyp)
			}
			l.assignCnst(sc, t, cv)
		}
	case nir.AugAssign:
		n := l.node("Concat", st.Loc, nil)
		l.flow(l.eval(st.Value, sc), n)
		// `Cls::$p .= v` reads the class's slot and writes it back.
		if slot := l.classStaticSlot(st.Target); slot != "" {
			l.flow(slot, n)
			l.flow(n, slot)
			return
		}
		l.flow(sc.node[st.Target], n)
		if sc.lex[st.Target] {
			l.flow(n, sc.node[st.Target])
			sc.delCnst(st.Target)
			return
		}
		if slot := l.moduleGlobalSlot(st.Target); slot != "" {
			l.flow(n, slot)
			sc.setNode(st.Target, slot)
			sc.delCnst(st.Target)
			return
		}
		// A bare member written with an operator — Ruby's `@x ||= v`, the memoization idiom, or
		// C#'s `field += v` — is the same member write the plain assignment arm above routes
		// into the node a read of that member resolves to. Merged value only: the read half is
		// the `sc.node` flow above, and the slot this adds is empty until some method writes it.
		if l.curClass != "" && !strings.Contains(st.Target, ".") && !sc.lex[st.Target] &&
			l.classMemberSet(l.curModule, l.curClass)[st.Target] {
			if d := sc.node[st.Target]; d != "" {
				if d != n {
					l.flow(n, d)
				}
			} else if self := sc.node["this"]; self != "" {
				l.flow(n, l.memberElemSlot(self, l.curClass, st.Target, st.Loc))
			}
		}
		sc.setNode(st.Target, n)
	case nir.Return:
		rv := l.eval(st.Value, sc)
		l.flow(rv, sc.node["__ret__"])
		// escape direction of cross-method field taint: returning an object whose field was
		// tainted (`h.X = src; return h`) flows each tainted slot into the ret node, so the
		// caller's result (ret → result edge) carries it and a later `o.X` read connects.
		// Edge-based → order-independent; only fires when slots exist.
		if ci := l.containers[rv]; ci != nil {
			for _, slot := range ci.elems {
				if slot != "" {
					l.flow(slot, sc.node["__ret__"])
				}
			}
		}
		retTokens := append([]string{}, l.curDecorators...)
		collectValTokens(st.Value, "", &retTokens)
		l.functionReturnAnalysisEvent(rv, "", retTokens)
		// A route handler's return value IS the HTTP response body. Flag config/env exposure
		// (CWE-215) and exception detail (CWE-209) in a bare `return {...}` — the FastAPI form
		// that has no JsonResponse(...) wrapper for the sink detectors to key on.
		if isRouteDecorated(l.curDecorators) {
			retLoc := ""
			if n, ok, _ := l.g.GetNode(rv); ok {
				retLoc = n.Loc
			}
			if exposesInternalConfig(st.Value, 0) {
				l.syntheticCall("analysis.disclosure.debug_info", "debug_info", rv, retLoc, "config_in_return")
			}
			if exposesExceptionDetail(st.Value, 0) {
				l.syntheticCall("analysis.disclosure.error_detail", "error_detail", rv, retLoc, "exception_in_return")
			}
			// SMELL (sensitive-data exposure): route returns a DB record/model — agent verifies
			// no over-exposed fields for this caller (CWE-200/201/359).
			if exposesRecordReturn(st.Value, 0) {
				l.syntheticCall("analysis.smell.data_exposure", "smell", rv, retLoc, "record_in_response")
			}
			// Reflected XSS via raw HTML string response (CWE-79): a route returns a dynamically
			// built string embedding HTML markup — bypasses template auto-escaping entirely.
			if buildsRawHTMLString(st.Value) {
				l.syntheticCall("analysis.xss.raw_html_response", "raw_html", rv, retLoc, "html_string_return")
			}
		}
		l.exitMarker(l.nodeLoc(rv))
	case nir.Terminate:
		l.eval(st.Value, sc)
		// Only when nothing here can catch it: a `raise`/`throw` inside a try body resumes
		// in that statement's handler, so it does not leave the function and the code after
		// the try still runs. A `return` is never caught, and is marked unconditionally.
		if len(l.tryExceptionTargets) == 0 {
			l.exitMarker(st.Loc)
		}
	case nir.Validation:
		l.applyValidation(st, sc)
	case nir.ExprStmt:
		callNode := l.eval(st.Value, sc)
		// Builder/accumulator calls fold their args into the object/buffer you
		// later read back. Model them as a taint-join on the mutated variable.
		if call, ok := st.Value.(nir.Call); ok && callNode != "" {
			if v := mutatedVar(call); v != "" {
				n := l.node("Concat", call.Loc, nil)
				if cur := sc.node[v]; cur != "" {
					l.flow(cur, n) // preserve the builder's existing taint (`var b` may be unbound)
				}
				l.flow(callNode, n) // call node carries its args' taint
				sc.setNode(v, n)
				sc.delCnst(v)
			}
		}
	case nir.Defer:
		if n := len(l.deferred); n > 0 {
			l.deferred[n-1] = append(l.deferred[n-1], deferredCall{body: st.Body, region: l.region, sc: sc.clone()})
			return
		}
		// Outside any function body there is no return to defer to, so the body is the
		// only thing left to model. Lowering it in place beats dropping it.
		l.block(st.Body, sc)
	case nir.Block:
		l.block(st.Stmts, sc)
	// Structured control flow (B1). Until the CFG lowering lands (B1.2), these flatten
	// like the frontends did before. l.eval is nil-safe, so a frontend that captured the
	// condition (python evaluated it) stays byte-identical, and one that did NOT (go) sets
	// Cond=nil and the eval is a no-op — each frontend keeps its exact prior node set.
	case nir.If:
		// A guard is where a depth budget is spent: the counter is compared here and the
		// branch that follows is what stops the descent (see recursion.go).
		l.noteDepthBudgetCondition(st.Cond)
		condNode := l.eval(st.Cond, sc)
		if pat, name, ok := unsoundContainmentGuard(st.Cond); ok && condNode != "" {
			observed := condNode
			if name != "" && sc.node[name] != "" {
				observed = sc.node[name]
			}
			l.guardObservation("analysis.guard.containment_check", "containment_check", observed, "", pat)
		}
		// opaque-predicate pruning: a compile-time-constant condition has a dead branch that
		// never executes — lower ONLY the live branch (no Phi join), so `if (const) x = src();
		// else x = "safe";` doesn't taint x from the dead arm. Only fires when the whole
		// condition is constant, so a live branch is never dropped.
		if live, ok := l.constBool(st.Cond, sc); ok {
			if live {
				l.block(st.Then, sc)
			} else {
				l.block(st.Else, sc)
			}
			return
		}
		b := l.nextBranch()
		// The post-merge guard below needs one variable's PRE-branch value; captured up
		// front, since the journal restores the map itself rather than keeping a copy.
		zgName, zgOK := zeroExitGuardName(st.Cond, st.Then, st.Else)
		zgBefore := ""
		if zgOK {
			zgBefore = sc.node[zgName]
		}
		// Both node bindings and iteration facts use journal marks: each arm is
		// restored before its sibling and each merge costs only what the arms wrote.
		mark, iterMark := sc.markNode(), len(sc.ji)
		sc.branchDepth++
		l.inRegion("if"+b+".t", func() {
			l.branchCond = condNode
			// Nothing is journaled yet, so sc.node still holds the pre-branch bindings here.
			if name, ok := allowlistMembershipVar(st.Cond); ok && sc.node[name] != "" {
				loc := st.Loc
				if loc == "" {
					loc = "?:0"
				}
				sc.setNode(name, l.node("AllowlistValue", loc, map[string]string{
					"name": name,
					"kind": "literal_membership",
				}))
			}
			// `x instanceof T` bounds x on THIS arm (the else arm when negated): route the
			// arm's reads through the guard relation so it sits on the taint path, carrying
			// the checked type and its visibility fact (see type_narrowing.go).
			if name, typ, neg, ok := typeNarrowingName(st.Cond); ok && !neg && sc.node[name] != "" {
				sc.setNode(name, l.typeNarrowingGuard(sc.node[name], typ, st.Loc))
				sc.delCnst(name)
			}
			l.block(st.Then, sc)
		})
		thenDelta, thenBefore := sc.nodeDelta(mark)
		thenIter := sc.iterDelta(iterMark)
		sc.undoNode(mark)
		sc.undoIter(iterMark)
		l.inRegion("if"+b+".e", func() {
			l.branchCond = condNode
			if name, typ, neg, ok := typeNarrowingName(st.Cond); ok && neg && sc.node[name] != "" {
				sc.setNode(name, l.typeNarrowingGuard(sc.node[name], typ, st.Loc))
				sc.delCnst(name)
			}
			l.block(st.Else, sc)
		})
		elseDelta, elseBefore := sc.nodeDelta(mark)
		elseIter := sc.iterDelta(iterMark)
		sc.undoNode(mark)
		sc.undoIter(iterMark)
		sc.branchDepth--
		sc.mergeIterationDeltas(thenIter, elseIter)
		befores := map[string]string{}
		maps.Copy(befores, thenBefore)
		maps.Copy(befores, elseBefore)
		l.mergeDeltas(sc, befores, []map[string]branchEnd{thenDelta, elseDelta},
			[]string{l.branchRegion("if" + b + ".t"), l.branchRegion("if" + b + ".e")})
		if zgOK {
			if observed := zgBefore; observed != "" {
				sc.setNode(zgName, l.guardObservation("analysis.guard.value_exclusion", "value_exclusion", observed, "", "value=0"))
				sc.delCnst(zgName)
			}
		}
	case nir.Loop:
		l.eval(st.Cond, sc)
		mark, iterMark := sc.markNode(), len(sc.ji)
		sc.branchDepth++
		iterNode := l.eval(st.Iter, sc)
		if iterNode != "" {
			for _, name := range st.Vars {
				if name == "" || name == "_" {
					continue
				}
				sc.setNode(name, iterNode)
				sc.delCnst(name)
			}
		}
		loopSeg := "loop" + l.nextBranch()
		loopRegion := l.branchRegion(loopSeg)
		l.inRegion(loopSeg, func() { l.block(st.Body, sc) })
		bodyDelta, bodyBefore := sc.nodeDelta(mark)
		bodyIter := sc.iterDelta(iterMark)
		sc.undoNode(mark)
		sc.undoIter(iterMark)
		sc.branchDepth--
		// A loop may not run, represented by the unchanged nil delta.
		sc.mergeIterationDeltas(nil, bodyIter)
		l.mergeDeltas(sc, bodyBefore, []map[string]branchEnd{bodyDelta}, []string{loopRegion})
	case nir.Switch:
		subject := l.eval(st.Subject, sc)
		// constant subject → lower only the matching case (or default), like if/ternary
		// pruning. `switch ("ABC".charAt(1)) { case 'A': x=src(); case 'B': x="safe"; }` runs
		// only case 'B'. Requires the frontend to have captured case labels.
		if len(st.Labels) == len(st.Cases) && len(st.Cases) > 0 {
			if subj, ok := l.constStrVal(st.Subject, sc); ok {
				matched := -1
				for i, labs := range st.Labels {
					for _, lab := range labs {
						if lv, ok := l.constStrVal(lab, sc); ok && lv == subj {
							matched = i
						}
					}
				}
				if matched >= 0 {
					l.block(st.Cases[matched], sc)
				} else {
					l.block(st.Default, sc)
				}
				return
			}
		}
		for _, labs := range st.Labels {
			for _, lab := range labs {
				l.flow(subject, l.eval(lab, sc))
			}
		}
		b := l.nextBranch()
		mark, iterMark := sc.markNode(), len(sc.ji)
		sc.branchDepth++
		var deltas []map[string]branchEnd
		befores := map[string]string{}
		var iterBranches []map[string]iterEnd
		var caseRegions []string
		for i, c := range st.Cases {
			seg := "sw" + b + ".c" + strconv.Itoa(i)
			caseRegions = append(caseRegions, l.branchRegion(seg))
			l.inRegion(seg, func() { l.block(c, sc) })
			d, bf := sc.nodeDelta(mark)
			iterDelta := sc.iterDelta(iterMark)
			sc.undoNode(mark) // each arm starts from the pre-switch bindings
			sc.undoIter(iterMark)
			deltas = append(deltas, d)
			maps.Copy(befores, bf)
			iterBranches = append(iterBranches, iterDelta)
		}
		caseRegions = append(caseRegions, l.branchRegion("sw"+b+".d"))
		l.inRegion("sw"+b+".d", func() { l.block(st.Default, sc) })
		d, bf := sc.nodeDelta(mark)
		iterDelta := sc.iterDelta(iterMark)
		sc.undoNode(mark)
		sc.undoIter(iterMark)
		deltas = append(deltas, d)
		maps.Copy(befores, bf)
		iterBranches = append(iterBranches, iterDelta)
		sc.branchDepth--
		sc.mergeIterationDeltas(iterBranches...)
		l.mergeDeltas(sc, befores, deltas, caseRegions)
	case nir.Try:
		b := l.nextBranch()
		exn := l.nodeInline("Exception", st.Loc, nil, "exception", "analysis.exception", "", "")
		l.tryExceptionTargets = append(l.tryExceptionTargets, exn)
		jcMark := len(sc.jc)
		tryRegion := l.branchRegion("try" + b)
		// A try BODY is its own lexical scope the way it was under the frontends that
		// flatten: whatever clause scope was open around this statement ends at its
		// body, and the handler/finalizer scopes opened below restore it after.
		outerLex := l.lexScope
		l.lexScope = ""
		l.inRegion("try"+b, func() { l.block(st.Body, sc) })
		l.tryExceptionTargets = l.tryExceptionTargets[:len(l.tryExceptionTargets)-1]
		for i, h := range st.Handlers {
			if i < len(st.HandlerParams) {
				if name := strings.TrimSpace(st.HandlerParams[i]); name != "" {
					sc.setNode(name, exn)
					sc.delCnst(name)
				}
			}
			l.inClauseScope(tryRegion, "try"+b+".h"+strconv.Itoa(i), func() { l.block(h, sc) })
		}
		// The body and every handler are control regions — either may be skipped or
		// left partway, so a variable whose constant was written (or cleared) inside
		// one of them is no longer a known constant after the statement. Without
		// this, the last write inside the region const-folds out and opaque-predicate
		// pruning drops a following `if (x)` as a dead branch — the same join the
		// if/loop merges perform through mergeDeltas' delCnst.
		touched := make(map[string]bool, len(sc.jc)-jcMark)
		for i := jcMark; i < len(sc.jc); i++ {
			touched[sc.jc[i].key] = true
		}
		for v := range touched {
			sc.delCnst(v)
		}
		// A `finally` runs on every path out of the try statement, so it belongs to the
		// region the statement itself sits in — lowered after the body and the handlers,
		// but NOT inside a region of its own. A control region means "may be skipped",
		// which is true of the body and every handler and false of this: given its own
		// region, `finally` reads as a conditional branch and a release written there
		// post-dominates nothing, so `lock(); try { … } finally { unlock(); }` reports a
		// lock that is never released.
		l.unwind++
		l.inFinallyScope(tryRegion, func() { l.block(st.Finally, sc) })
		l.unwind--
		l.lexScope = outerLex
		sc.clearIter()
	}
}

func splitFieldTarget(target string) (base, field string, ok bool) {
	if target == "" || target == "_" {
		return "", "", false
	}
	i := strings.IndexByte(target, '.')
	if i <= 0 || i == len(target)-1 {
		return "", "", false
	}
	return target[:i], target[i+1:], true
}

// --- expressions --------------------------------------------------------

func (l *lowerer) eval(e nir.Expr, sc *scope) string {
	switch ex := e.(type) {
	case nil:
		return ""
	case nir.Name:
		// a class static property is storage on the class, not a binding in any scope, so it
		// resolves to the class's slot from every method and every file that reads it.
		if slot := l.classStaticSlot(ex.ID); slot != "" {
			return slot
		}
		if v, ok := sc.node[ex.ID]; ok && v != "" {
			return v
		}
		// PHP spells the implicit self receiver `$this`; map it onto the stable self node
		// (the same node the C#-style `this` gate binds) so `$this->prop` stores and reads
		// share one receiver per method instead of a fresh node per occurrence.
		if l.curClass != "" && ex.ID == "$this" {
			if self := sc.node["this"]; self != "" {
				return self
			}
		}
		// inheritance-aware implicit-`this`: a bare identifier that is a (declared or inherited)
		// member of the enclosing class — and is NOT a local/param (checked above) — refers to
		// this.<member>. Resolve to the STABLE this-field SLOT so reads AND mutations connect and
		// the taint escapes via `return this`. (Static-type refs like File/Console aren't members,
		// so they stay untouched — sink matching is preserved.)
		if l.curClass != "" {
			if self := sc.node["this"]; self != "" && l.classMemberSet(l.curModule, l.curClass)[ex.ID] {
				return l.memberElemSlot(self, l.curClass, ex.ID, ex.Loc)
			}
		}
		var props map[string]string
		if typ, ok := sc.typ[ex.ID]; ok && typ[1] != "" {
			props = map[string]string{"decl_type": typ[1]}
		}
		return l.nodeInline("Name", ex.Loc, props, ex.ID, ex.ID, "", "")
	case nir.Const:
		strArgs := ""
		if v := unquoteLit(ex.Value); v != "" {
			strArgs = v
		}
		return l.nodeInline("Const", ex.Loc, nil, "", "", strArgs, "")
	case nir.Thru:
		return l.eval(ex.Inner, sc)
	case nir.Attr:
		base := l.eval(ex.Base, sc)
		// `method` carries the attribute NAME (last segment) so `source method "ssn"`
		// matches a field read like `user.ssn` regardless of receiver. Golden-neutral
		// (the NIR golden serializes callee_path, not method).
		var props map[string]string
		if t := l.recvType(base); t != "" {
			props = map[string]string{"recv_type": t}
		}
		n := l.nodeInline("Attr", ex.Loc, props, ex.Attr, ex.Path, "", "")
		l.flow(base, n)
		// field-sensitive read: if obj.field was written element-sensitively (directly or via
		// an alias sharing this base node), pull that slot's taint too.
		slot := ""
		if ci := l.containers[base]; ci != nil {
			slot = ci.elems[ex.Attr]
		}
		// A value that entered this function from OUTSIDE it (a parameter, or the implicit
		// `this`) is written by another function, and bodies are lowered in source order,
		// which is not execution order: the write may not have been seen yet. Materialize
		// the slot on the read as well, so the merge that later ties this parameter to the
		// caller's object (aliasReceiverSelf) connects the two slots in both directions.
		if slot == "" && l.paramObjects[base] {
			slot = l.readFieldSlot(base, ex.Attr, ex.Loc)
		}
		l.flow(slot, n)
		// `self.attr` inside a Python method reads a field of the class's own object. The base is
		// the METHOD's receiver parameter, so the slot above is per-method and joins nothing
		// across the class; the one a store through `self` in a sibling method filled sits on
		// the class's stable self node (see pyAttrStoreBase), which every method shares.
		if pyAttrStores(l.curFile) && l.curClass != "" {
			if nm, isName := ex.Base.(nir.Name); isName && nm.ID == l.selfName {
				l.flow(l.readFieldSlot(l.classSelfNode(l.curNS, l.curClass, ex.Loc), ex.Attr, ex.Loc), n)
			}
		}
		// Recorded rather than merely looked up, so a read on a base that is not (yet) a
		// tracked container — a local holding an object, not a parameter — still reaches a
		// write that only becomes visible later, when the base turns into a container or is
		// aliased with one at a call site.
		l.noteFieldRead(base, ex.Attr, n)
		// field of a SUBSCRIPTED element — `cmpinfo[cmp].bch`, the array-of-structs idiom the
		// C/C++ reader loop is written in. The base above is a fresh Subscript node per
		// occurrence, so the slot it addresses joins nothing; the one container both a write
		// and a read of that field are guaranteed to share is the ARRAY. Same lookup
		// discipline as the plain field above (existing slot, param materialisation, pending
		// read), on the array-field key.
		if idx, isIndex := ex.Base.(nir.Index); isIndex && ccArrayFields(l.curFile) {
			if arr := l.eval(idx.Base, sc); arr != "" {
				key := arrayFieldKey(ex.Attr)
				aslot := ""
				if ci := l.containers[arr]; ci != nil {
					aslot = ci.elems[key]
				}
				if aslot == "" && l.paramObjects[arr] {
					aslot = l.readFieldSlot(arr, key, ex.Loc)
				}
				l.flow(aslot, n)
				l.noteFieldRead(arr, key, n)
			}
		}
		// type-sensitive read: a field of a declared struct carries whatever any function
		// stored into that field, including one that reached the value through a pointer
		// parameter this method's receiver never passed through.
		if name, isName := ex.Base.(nir.Name); isName {
			if mod, typ, known := l.structFieldOwner(name.ID, sc); known {
				l.flow(l.structFieldSlot(mod, typ, ex.Attr, ex.Loc), n)
			}
		}
		return n
	case nir.Index:
		base := l.eval(ex.Base, sc)
		key := l.eval(ex.Key, sc)
		props := map[string]string{"arg0": key}
		var valToks []string
		collectValTokens(ex.Key, "", &valToks)
		strArgs := ""
		if len(valToks) > 0 {
			strArgs = strings.Join(valToks, "\x00")
		}
		n := l.nodeInline("Subscript", ex.Loc, props, "[]", ex.Path+".__subscript", strArgs, "")
		// element-sensitive: `lst[0]` after `lst.add(p); lst.add("safe")` reads slot 0 only.
		if !l.containerRead(base, n, ex.Key, sc) {
			l.flow(key, n)
			l.flow(base, n)
		}
		return n
	case nir.Call:
		n := l.evalCall(ex, sc)
		if isOwnershipHelperCall(ex) {
			l.syntheticCall("analysis.ownership.check", "ownership_check", n, ex.Loc, "ownership_helper")
		}
		// mass assignment (CWE-915): x.update(payload) on a MODEL/record (not a hash/context/session)
		// with a user-controlled arg. Emit a sink consuming the first arg so taint gates it.
		if ex.Method == "update" && len(ex.Args) >= 1 && !bulkUpdateSafeReceiver(ex.Callee) {
			l.syntheticCall("analysis.access.mass_assign", "mass_assign", l.eval(ex.Args[0], sc), ex.Loc, "bulk_update")
		}
		return n
	case nir.Format:
		var valToks []string
		if ex.Text != "" {
			valToks = append(valToks, ex.Text)
		}
		collectValTokens(ex, "", &valToks)
		strArgs := ""
		if len(valToks) > 0 {
			strArgs = strings.Join(valToks, "\x00")
		}
		n := l.nodeInline("Format", ex.Loc, nil, "", "", strArgs, "")
		// `"<…>%(key)s<…>" % locals()` reads the keys the template names out of the scope
		// snapshot, the way the same format reads them out of any mapping handed to it. Tying
		// the whole snapshot to the result instead would carry every binding in scope into the
		// string — a template naming only an escaped slot would report the raw one beside it.
		operand, keys := l.localsFormatOperand(ex, sc)
		for i, p := range ex.Parts {
			node := l.eval(p, sc)
			if i == operand && l.flowLocalsSlots(keys, n, sc) {
				continue
			}
			l.flow(node, n)
		}
		return n
	case nir.Seq:
		var valToks []string
		collectValTokens(ex, "", &valToks)
		collectKeyPathTokens(ex.KeyPath, &valToks)
		strArgs := ""
		if len(valToks) > 0 {
			strArgs = strings.Join(valToks, "\x00")
		}
		n := l.nodeInline("Seq", ex.Loc, nil, "", "__object_literal", strArgs, "")
		if staticLiteralSeq(ex) {
			return n
		}
		var ci *containerInfo
		for _, part := range ex.Parts {
			if _, ok := part.(nir.Pair); ok {
				ci = l.cinfo(n)
				break
			}
		}
		for i, p := range ex.Parts {
			elem := l.nodeInline("CollectionElement", ex.Loc, map[string]string{
				"collection_index": strconv.Itoa(i),
			}, "", "", "", nirKind(p))
			l.flow(l.eval(p, sc), elem)
			l.flow(elem, n)
			if ci == nil {
				continue
			}
			key := strconv.Itoa(i)
			if pair, ok := p.(nir.Pair); ok {
				if pair.DynamicKey {
					ci.dirty = true
				} else if pair.Key != "" {
					key = pair.Key
				}
			}
			ci.elems[key] = elem
		}
		return n
	case nir.BinOp:
		left := l.eval(ex.Left, sc)
		right := l.eval(ex.Right, sc)
		leftArg := l.nodeInline("Arg", ex.Loc, nil, "", "", "", nirKind(ex.Left))
		rightArg := l.nodeInline("Arg", ex.Loc, nil, "", "", "", nirKind(ex.Right))
		l.flow(left, leftArg)
		l.flow(right, rightArg)
		method := binopMethod(ex.Op)
		props := map[string]string{"op": ex.Op, "arg0": leftArg, "arg1": rightArg}
		var valToks []string
		collectValTokens(ex, "", &valToks)
		strArgs := ""
		if len(valToks) > 0 {
			strArgs = strings.Join(valToks, "\x00")
		}
		n := l.nodeInline("BinOp", ex.Loc, props, method, "__binop."+method, strArgs, "")
		l.flow(leftArg, n)
		l.flow(rightArg, n)
		l.flow(left, n)
		l.flow(right, n)
		if ex.Op == "in" && isPathResolveParents(ex.Right) {
			l.syntheticCall("analysis.path.access_check", "access_check", n, ex.Loc, "path.resolve.parents")
		}
		if isOwnershipComparison(ex) {
			l.syntheticCall("analysis.ownership.check", "ownership_check", n, ex.Loc, "obj.owner==principal")
		}
		if op := clientMarkerCompareOperand(ex, left, right); op != "" {
			// the client-controlled operand flows into the security-decision sink (CWE-807)
			l.syntheticCall("analysis.access.role_marker_compare", "role_marker_compare", op, ex.Loc, "client_marker==privilege")
		}
		// SMELL (broken access control): any comparison against a hardcoded role/privilege literal
		// (`x == "admin"`) is an authorization decision an agent should verify (CWE-285/863).
		if (ex.Op == "==" || ex.Op == "!=" || ex.Op == "in") && (privilegeLiteral(ex.Left) || privilegeLiteral(ex.Right)) {
			l.syntheticCall("analysis.smell.weak_authz", "smell", n, ex.Loc, "role_literal_compare")
		}
		return n
	case nir.Unary:
		operand := l.eval(ex.Operand, sc)
		method := unaryMethod(ex.Op)
		n := l.nodeInline("Unary", ex.Loc, map[string]string{"op": ex.Op, "arg0": operand}, method, "__unary."+method, "", "")
		l.flow(operand, n)
		return n
	case nir.Ternary:
		// `cond ? then : else` — prune the dead arm when the condition is a compile-time
		// constant; otherwise both arms flow (over-approximation).
		l.noteDepthBudgetCondition(ex.Cond) // a guard written in value position is still a guard
		cond := l.eval(ex.Cond, sc)
		if live, ok := l.constBool(ex.Cond, sc); ok {
			if live {
				if isMissingTernaryArm(ex.Then) {
					return cond
				}
				return l.eval(ex.Then, sc)
			}
			return l.eval(ex.Else, sc)
		}
		// Allowlist-membership guard: `LIT_SET.includes(x) ? x : default`. The true arm
		// returns a value provably drawn from a CONSTANT set (the selected value cannot escape
		// that fixed set), so x's taint does NOT survive into the result — a SOUND kill, not
		// an assumption. FN-safe: fires only when the tested value and the then-arm are the
		// same variable and the receiver is a literal of constants.
		if v, ok := allowlistMembershipVar(ex.Cond); ok {
			if tn, ok := ex.Then.(nir.Name); ok && tn.ID == v {
				n := l.node("Phi", ex.Loc, nil)
				l.flow(l.eval(ex.Else, sc), n) // only the bounded default arm carries through
				return n
			}
		}
		n := l.node("Phi", ex.Loc, nil)
		if isMissingTernaryArm(ex.Then) {
			l.flow(cond, n)
		} else {
			l.flow(l.eval(ex.Then, sc), n)
		}
		l.flow(l.eval(ex.Else, sc), n)
		return n
	case nir.Pair:
		// A named entry's value carries the taint; the key is metadata used only
		// by value-matching. Lower to the value so taint still flows (e.g. an
		// object property holding user input).
		return l.eval(ex.Value, sc)
	case nir.Lambda:
		l.promoteCapturedJSBindings(ex.Body, ex.Params, sc, ex.Loc)
		saveRegion, saveRoot, saveCond := l.region, l.funcRoot, l.branchCond
		l.region = l.functionRegion()
		l.funcRoot = l.region
		l.branchCond = "" // a body of its own: the enclosing branch's condition is not its
		l.functionContextAnalysisEvent(ex.Loc, ex.ContextTokens)
		// closure capture: the lambda body sees the enclosing scope (free vars carry taint);
		// params are reseeded fresh, shadowing. A sink inside an inline callback (res.format
		// thunk, .then, event handler) thus fires with the captured taint. Journaled and
		// undone on exit, as for a named function.
		fm := sc.markFunc()
		inner := sc
		var paramNodes []string
		paramByName := map[string]string{}
		for _, p := range ex.Params {
			props := map[string]string{"name": p}
			if typ := ex.ParamTypes[p]; typ != "" {
				props["decl_type"] = typ
			}
			pn := l.node("Param", ex.Loc, props)
			if typ := ex.ParamTypes[p]; typ != "" {
				l.paramDeclType[pn] = typ
			}
			paramByName[p] = pn
			inner.setNode(p, pn)
			if typ := ex.ParamTypes[p]; typ != "" {
				if pair, ok := l.resolveTypeName(typ, l.importTables[l.curModule]); ok {
					inner.setTyp(p, pair)
				}
			}
			paramNodes = append(paramNodes, pn)
		}
		for _, pe := range ex.ParamEntries {
			if paramNode := paramByName[pe.Param]; paramNode != "" {
				l.parameterEntry(paramNode, ex.Loc, pe.Tokens)
			}
		}
		// A callback that binds a `this` of its own (a JS function expression — an arrow keeps
		// the lexical one, so it never carries the mark) gets ONE stable this-node instead of a
		// fresh node per occurrence, but only where something actually invokes it with the
		// iterated element as `this`: an inline argument of an each/forEach call, the shape
		// the frontend's call_method mark names (eachElementCallback). Minted only for the
		// spelling whose ONLY channel is `this` — a callback that names no parameter and reads
		// `this` — because a callback that names its parameters holds the element by name, and
		// standing in one node for every `this` it reads merges flows the per-occurrence nodes
		// keep apart (a library plugin's receiver-anchored iteration reaches reads it should
		// not). A class method's `this` is a binding the body inherits, so it suppresses the
		// mint; an enclosing callback's minted node is not (this body binds its own), so it is
		// overridden. The node is what an iteration helper's element-as-`this` invocation
		// ($.each, forEach) is routed into below.
		var thisNode string
		if ex.BindsThis && l.eachElementCallback(ex) && len(paramNodes) == 0 &&
			(inner.node["this"] == "" || l.fnThis != "") &&
			l.freeNames(ex.Body, ex.Params)["this"] {
			thisNode = l.nodeInline("Name", ex.Loc, nil, "this", "this", "", "")
			inner.setNode("this", thisNode)
		}
		// A function expression that minted nothing still binds a `this` of its own at every
		// call, so an enclosing callback's minted node must not stand in for its `this` reads:
		// hide it for the body (a nested arrow then reads the same hidden binding, the
		// per-occurrence spelling it always had). A class method's `this` stays visible — a
		// nested function resolving it lexically is the approximation that codebase has
		// always had.
		savedFnThis := l.fnThis
		switch {
		case thisNode != "":
			l.fnThis = thisNode
		case ex.BindsThis && l.fnThis != "":
			inner.setNode("this", "")
			l.fnThis = ""
		}
		l.block(ex.Body, inner)
		l.fnThis = savedFnThis
		sc.undoFunc(fm)
		l.region, l.funcRoot, l.branchCond = saveRegion, saveRoot, saveCond
		fn := l.node("Func", ex.Loc, nil)
		l.lambdaParams[fn] = paramNodes // for higher-order callback dispatch
		l.lambdaThis[fn] = thisNode     // for element-as-`this` iteration dispatch
		return fn
	}
	return l.node("Const", "?:0", nil)
}

// A strings.Replacer builds a lookup trie on first use, so constructing one inside the
// function rebuilds and discards that trie on every call. Hoisted to build it once.
var binopNameReplacer = strings.NewReplacer(".", "_", "/", "div", "%", "mod", "*", "mul", "+", "add", "-", "sub")

// calleeLambda reports whether a call's callee expression is a function
// expression, unwrapping the parenthesized-expression chain around it: the
// immediately-invoked forms `(function () { ... })()` and `(function () {
// ... }())` differ only in where that chain sits, and both name the same
// invoked body.
func calleeLambda(e nir.Expr) (nir.Lambda, bool) {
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

// calleeCall reports whether a call's callee expression is itself a call,
// unwrapping the parenthesized-expression chain around it: the immediately-invoked
// constructor `(new Function(body))()` puts the constructor call behind that chain,
// exactly where `(function () { ... })()` puts the invoked body.
func calleeCall(e nir.Expr) (nir.Call, bool) {
	for {
		switch v := e.(type) {
		case nir.Thru:
			e = v.Inner
		case nir.Call:
			return v, true
		default:
			return nir.Call{}, false
		}
	}
}

func binopMethod(op string) string {
	switch op {
	case "+":
		return "add"
	case "-":
		return "sub"
	case "*":
		return "mul"
	case "/":
		return "div"
	case "%":
		return "mod"
	case "<<":
		return "shl"
	case ">>":
		return "shr"
	case "==":
		return "eq"
	case "!=":
		return "ne"
	case "<":
		return "lt"
	case "<=":
		return "le"
	case ">":
		return "gt"
	case ">=":
		return "ge"
	case "&&":
		return "and"
	case "||":
		return "or"
	}
	if op == "" {
		return "op"
	}
	return binopNameReplacer.Replace(op)
}

// A strings.Replacer builds a lookup trie on first use, so constructing one inside the
// function rebuilds and discards that trie on every call. Hoisted to build it once.
var unaryNameReplacer = strings.NewReplacer(".", "_", "/", "div", "%", "mod", "*", "deref", "+", "pos", "-", "neg")

func unaryMethod(op string) string {
	switch op {
	case "*":
		return "deref"
	case "&":
		return "addr"
	case "!":
		return "not"
	case "-":
		return "neg"
	case "+":
		return "pos"
	}
	if op == "" {
		return "op"
	}
	return unaryNameReplacer.Replace(op)
}

func isMissingTernaryArm(e nir.Expr) bool {
	c, ok := e.(nir.Const)
	return ok && c.Loc == "?:0" && c.Value == ""
}

func zeroExitGuardName(cond nir.Expr, thenStmts, elseStmts []nir.Stmt) (string, bool) {
	name, zeroOnThen, ok := zeroComparisonName(cond)
	if !ok {
		return "", false
	}
	if zeroOnThen && branchDefinitelyExits(thenStmts) {
		return name, true
	}
	if !zeroOnThen && branchDefinitelyExits(elseStmts) {
		return name, true
	}
	return "", false
}

func zeroComparisonName(cond nir.Expr) (name string, zeroOnThen bool, ok bool) {
	b, ok := peelThru(cond).(nir.BinOp)
	if !ok {
		return "", false, false
	}
	switch b.Op {
	case "==":
		name, ok = nameComparedToConst(b.Left, b.Right, "0")
		return name, true, ok
	case "!=":
		name, ok = nameComparedToConst(b.Left, b.Right, "0")
		return name, false, ok
	}
	return "", false, false
}

func nameComparedToConst(a, b nir.Expr, value string) (string, bool) {
	if n, ok := peelThru(a).(nir.Name); ok && isConstValue(b, value) {
		return n.ID, true
	}
	if n, ok := peelThru(b).(nir.Name); ok && isConstValue(a, value) {
		return n.ID, true
	}
	return "", false
}

func isConstValue(e nir.Expr, value string) bool {
	c, ok := peelThru(e).(nir.Const)
	return ok && unquoteLit(c.Value) == value
}

func peelThru(e nir.Expr) nir.Expr {
	for {
		t, ok := e.(nir.Thru)
		if !ok {
			return e
		}
		e = t.Inner
	}
}

func branchDefinitelyExits(stmts []nir.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	for i := len(stmts) - 1; i >= 0; i-- {
		switch st := stmts[i].(type) {
		case nir.Return:
			return true
		case nir.Terminate:
			return true
		case nir.Block:
			if branchDefinitelyExits(st.Stmts) {
				return true
			}
		case nir.If:
			return branchDefinitelyExits(st.Then) && branchDefinitelyExits(st.Else)
		}
	}
	return false
}

// allowlistMembershipVar recognizes a constant-set membership test — `["a","b"].includes(x)`,
// `.contains(x)`, `.has(x)` — over a LITERAL set of constants, returning the tested variable.
// Such a guard, when it gates the same variable in a ternary, bounds the value to the fixed
// allowlist (sound). The receiver must be a literal Seq of Consts so the checked value cannot
// influence the set.
func allowlistMembershipVar(cond nir.Expr) (string, bool) {
	switch c := cond.(type) {
	case nir.Call:
		// method form: `["a","b"].includes(x)` / `.contains(x)` / `.has(x)` (JS/Java/C#…)
		switch c.Method {
		case "includes", "contains", "has":
		default:
			return "", false
		}
		if len(c.Args) != 1 {
			return "", false
		}
		arg, ok := c.Args[0].(nir.Name)
		if !ok {
			return "", false
		}
		at, ok := c.Callee.(nir.Attr)
		if !ok {
			return "", false
		}
		return constSeqVar(at.Base, arg.ID)
	case nir.BinOp:
		// operator form: `x in ("a","b")` (Python/Ruby membership). Left is the tested
		// variable, Right is the literal set.
		if c.Op != "in" {
			return "", false
		}
		arg, ok := c.Left.(nir.Name)
		if !ok {
			return "", false
		}
		return constSeqVar(c.Right, arg.ID)
	}
	return "", false
}

// unsoundContainmentGuard recognizes a substring/containment BLOCKLIST guard condition —
// `'<const>' in <var>` / `<const> not in <var>` (Python/Ruby) — which filters by rejecting a
// bad substring and cannot be proven complete. It deliberately does NOT match the allowlist
// shape `<var> in <literal-set>` (that is the sound membership ternary): here the constant is
// the LEFT operand (the needle) and the variable the right (the haystack).
func unsoundContainmentGuard(cond nir.Expr) (string, string, bool) {
	b, ok := cond.(nir.BinOp)
	if !ok || (b.Op != "in" && b.Op != "not in") {
		return "", "", false
	}
	if _, lc := b.Left.(nir.Const); !lc {
		return "", "", false
	}
	rn, ok := b.Right.(nir.Name)
	if !ok {
		return "", "", false
	}
	return b.Op + " <const>", rn.ID, true
}

// constSeqVar confirms set is a fixed literal set of constants and returns varID,true. A set
// is either a collection literal (`[a,b]`, JS/Python) or a JVM constant-set factory call
// (`Arrays.asList(a,b)`, `List.of(a,b)`, `Set.of(a,b)`) — in every case with all-constant
// elements, so the checked value cannot influence the membership domain.
func constSeqVar(set nir.Expr, varID string) (string, bool) {
	switch s := set.(type) {
	case nir.Seq:
		if len(s.Parts) == 0 || !allConst(s.Parts) {
			return "", false
		}
		return varID, true
	case nir.Call:
		if len(s.Args) == 0 || !constSetFactory(s.Path, s.Method) || !allConst(s.Args) {
			return "", false
		}
		return varID, true
	}
	return "", false
}

func allConst(xs []nir.Expr) bool {
	for _, x := range xs {
		if _, ok := x.(nir.Const); !ok {
			return false
		}
	}
	return true
}

// constSetFactory matches the standard JVM immutable-collection constructors. `of` is matched
// only on a List/Set/Map receiver path so an unrelated `Foo.of(...)` is not mistaken for a set.
func constSetFactory(path, method string) bool {
	switch method {
	case "asList", "newHashSet", "newArrayList", "singletonList":
		return true
	case "of", "copyOf":
		return strings.HasSuffix(path, "List."+method) || strings.HasSuffix(path, "Set."+method) ||
			strings.HasSuffix(path, "Map."+method) || path == method
	}
	return false
}

// collectValTokens walks an argument expression and accumulates literal value
// tokens for named-value matching (`val`/`nval`). For each literal it emits the
// bare value, and — when it sits under a key (a kwarg, dict/object/hash entry, or
// struct field) — also a "key=value" token. Lists/objects are walked so nested
// literals are reached, so call(options={mode:["fast"]}) yields "fast" and
// "mode=fast". Pair keys are also emitted on their own so binding applicators can
// recognize structured-field sinks even when the field value is non-literal
// (`{ hypertext: userInput }`). Frontends that don't emit nir.Pair simply
// contribute bare values.
// recvMutators are stdlib accumulator METHODS whose receiver gains the args' taint
// (strings.Builder / bytes.Buffer in Go, StringBuilder/StringBuffer in Java/Kotlin/C#).
var recvMutators = map[string]bool{
	"WriteString": true, "WriteByte": true, "WriteRune": true, "Write": true,
	"append": true, "push": true, // StringBuilder.append / list-ish builders
}

// argMutators are C/stdlib accumulator functions whose first argument gains the
// other args' taint.
var argMutators = map[string]bool{
	"strcat": true, "strncat": true, "strlcat": true,
	"g_string_append": true, "g_string_append_printf": true, "g_string_append_len": true,
	"g_string_prepend": true, "g_string_insert": true,
}

// mutatedVar returns the variable a builder/accumulator call mutates: the
// receiver of a recvMutator method, or arg0 of an argMutator function. A fluent
// chain (`sb.append(c).append(t)`) takes the previous link's call result as its
// receiver, so the mutated variable is the one at the chain's base.
func mutatedVar(call nir.Call) string {
	if recvMutators[call.Method] {
		if at, ok := call.Callee.(nir.Attr); ok {
			if nm, ok := at.Base.(nir.Name); ok {
				return nm.ID
			}
			if inner, ok := at.Base.(nir.Call); ok && recvMutators[inner.Method] {
				if v := mutatedVar(inner); v != "" {
					return v
				}
			}
		}
	}
	if argMutators[lastDot(call.Path)] && len(call.Args) > 0 {
		if nm, ok := call.Args[0].(nir.Name); ok {
			return nm.ID
		}
	}
	return ""
}

func lastDot(p string) string {
	if i := strings.LastIndex(p, "."); i >= 0 {
		return p[i+1:]
	}
	return p
}

func collectKeyPathTokens(path []string, out *[]string) {
	if len(path) == 0 {
		return
	}
	for _, p := range path {
		if p != "" {
			*out = append(*out, p)
		}
	}
	*out = append(*out, strings.Join(path, "/"))
	*out = append(*out, strings.Join(path, "."))
}

func collectValTokens(e nir.Expr, key string, out *[]string) {
	switch ex := e.(type) {
	case nir.Const:
		if v := unquoteLit(ex.Value); v != "" {
			*out = append(*out, v)
			if key != "" {
				*out = append(*out, key+"="+v) // e.g. mode=fast, enabled=true
			}
		}
	case nir.Pair:
		if ex.Key != "" {
			*out = append(*out, ex.Key)
		}
		collectValTokens(ex.Value, ex.Key, out)
	case nir.Seq:
		for _, p := range ex.Parts {
			collectValTokens(p, key, out) // inherit key so list elements pair with it
		}
	case nir.Format:
		if ex.Text != "" {
			*out = append(*out, ex.Text)
		}
		for _, p := range ex.Parts {
			collectValTokens(p, key, out)
		}
	case nir.BinOp:
		collectValTokens(ex.Left, key, out)
		collectValTokens(ex.Right, key, out)
	case nir.Call:
		collectValTokens(ex.Callee, key, out)
		for _, a := range ex.Args {
			collectValTokens(a, key, out)
		}
	case nir.Name:
		// enum / named constant arg. Value-matched marks/sinks key off these symbolic
		// values, not just string literals, so capture the identifier for `val`/`nval`
		// matching.
		if ex.ID != "" {
			*out = append(*out, ex.ID)
			if key != "" {
				*out = append(*out, key+"="+ex.ID)
			}
		}
	case nir.Attr:
		// a qualified constant like Foo::Bar / pkg.CONST — match on the dotted path and leaf.
		if ex.Path != "" {
			*out = append(*out, ex.Path)
		}
		if ex.Attr != "" {
			*out = append(*out, ex.Attr)
			if key != "" {
				*out = append(*out, key+"="+ex.Attr)
			}
		}
		collectValTokens(ex.Base, key, out)
	case nir.Thru:
		collectValTokens(ex.Inner, key, out)
	case nir.Lambda:
		// A callback that only returns a constant IS a value: `setHostnameVerifier((h, s) ->
		// true)` is matched on `true`, not on the callback. Only a body that is one return
		// counts — which is exactly how an expression-bodied lambda lowers; a body that does
		// work is code, and folding its literals into the call's value tokens would make
		// every `val` match on a callback argument read the whole body.
		if len(ex.Body) == 1 {
			if ret, ok := ex.Body[0].(nir.Return); ok {
				collectValTokens(ret.Value, key, out)
			}
		}
	}
}

// unquoteLit strips one matching pair of surrounding string-literal delimiters
// (" ' `) so a key/value token reads `algorithms=none`, not `algorithms="none"`.
// Leaves bare literals (booleans, numbers, already-stripped text) untouched.
func unquoteLit(s string) string {
	if len(s) >= 2 {
		q := s[0]
		if (q == '"' || q == '\'' || q == '`') && s[len(s)-1] == q {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// nirKind returns a short tag for an expression's NIR shape (Thru unwrapped),
// recorded on Arg slots so binding applicators can reason about an argument's form.
func nirKind(e nir.Expr) string {
	switch ex := e.(type) {
	case nir.Thru:
		return nirKind(ex.Inner)
	case nir.Format:
		return "Format"
	case nir.Seq:
		return "Seq"
	case nir.Pair:
		// A keyword/hash/struct entry is a collection-shaped arg, like Seq — sinks must
		// treat it as a structured argument rather than a raw scalar,
		// NOT a raw value. Value-matching still sees it via str_args, and taint still
		// flows through eval(Pair)->eval(Value); only arg-slot sink selection is affected.
		return "Seq"
	case nir.Const:
		return "Const"
	case nir.Call:
		return "Call"
	case nir.Name:
		return "Name"
	case nir.Attr:
		return "Attr"
	case nir.Index:
		return "Index"
	case nir.Lambda:
		return "Lambda"
	}
	return ""
}

// recvType returns the inferred type of a receiver node if it was produced by a
// known constructor call (its callee path is in the constructor→type table), or by
// a construction through a module global that holds a factory-returned class.
func (l *lowerer) recvType(nodeID string) string {
	if nodeID == "" {
		return ""
	}
	n, ok, _ := l.g.GetNode(nodeID)
	if !ok {
		return ""
	}
	for _, key := range []string{"recv_type", "decl_type", "type"} {
		if t := n.Prop(key); t != "" {
			return t
		}
	}
	if len(l.ctorTypes) > 0 {
		if t := l.ctorTypes[n.Prop("callee_path")]; t != "" {
			return t
		}
	}
	// A construction through a module global's own name -- `new Todo()` where Todo holds the
	// class a factory returned -- is typed by that global's entry rather than by the table,
	// which keys on the callee path a binding can name. Only a call node: a bare name reading
	// as its own callee path is an identifier used as a value, and a shadowing local or
	// parameter of that name is not the global at all.
	if n.Type == "code.Call" && !strings.ContainsAny(n.Prop("callee_path"), ".[") {
		return l.globalCtorType(l.curNS, n.Prop("callee_path"))
	}
	return ""
}

// recvMergeCtorType returns the constructor type a control-flow merge carries when
// every value the merge joins is a call to the same known constructor. A receiver
// assigned in both arms of a branch, or in a loop body and used after the loop,
// reaches its uses through such a merge, and a merge holds no callee path of its
// own, so recvType leaves it untyped however the arms were built.
//
// This is a MAY-type and is deliberately weaker than recvType in three ways.
// Operands are read from the merge's recorded operand list, never from its FLOWS
// in-edges, so a mutator or an alias writing into the same node cannot join the
// vote. Only the constructor table is consulted on an operand -- never a declared
// or inferred type -- so a merge of locals declared at a supertype stays untyped
// rather than reporting the supertype. And every operand must be typed and must
// agree: one arm the table does not name, one arm holding a parameter or a null,
// or two arms built by different constructors all withhold the type, because the
// receiver may be any of them at the use.
//
// Because of that weakness it is stamped apart from recv_type, and only the
// receiver-constrained SOURCE path reads it. For a source a known type is what
// admits the label, so a may-type can only add; for a sink a known type is what
// withholds one, and a may-type is not the authoritative disproof that withholding
// requires.
func (l *lowerer) recvMergeCtorType(nodeID string) string {
	if nodeID == "" || len(l.ctorTypes) == 0 {
		return ""
	}
	operands := l.phiOperands[nodeID]
	if len(operands) == 0 {
		return ""
	}
	merged := ""
	for _, op := range operands {
		n, ok, _ := l.g.GetNode(op)
		if !ok {
			return ""
		}
		t := l.ctorTypes[n.Prop("callee_path")]
		if t == "" || (merged != "" && t != merged) {
			return ""
		}
		merged = t
	}
	return merged
}

func (l *lowerer) typedBindingNode(val, typ string) string {
	loc := ""
	if n, ok, _ := l.g.GetNode(val); ok {
		loc = n.Loc
	}
	typed := l.nodeInline("Name", loc, map[string]string{"decl_type": typ}, typ, typ, "", "")
	l.flow(val, typed)
	// The typed node stands for the SAME object under its declared type, so it holds the same
	// field slots. Without carrying them, `Holder h = new Holder(x); h.run()` loses the identity
	// between the object the constructor filled and the variable a later call reads it back on.
	if ci := l.containers[val]; ci != nil {
		l.containers[typed] = ci
	}
	return typed
}

func (l *lowerer) evalCall(call nir.Call, sc *scope) string {
	// Each argument SLOT is a distinct program point at the call site (an Arg
	// node), flowing from the argument value. This gives sinks the correct
	// location (the call, not where the value was defined) and lets a binding
	// label an arg position as a sink even when the value is itself a source —
	// e.g. call(input_value).
	var args []string
	var argVals []string // the eval'd value node per arg (a Func node for a callback)
	if len(call.Args) > 0 {
		var argsBuf [4]string
		var argValsBuf [4]string
		if len(call.Args) <= len(argsBuf) {
			args = argsBuf[:0]
			argVals = argValsBuf[:0]
		} else {
			args = make([]string, 0, len(call.Args))
			argVals = make([]string, 0, len(call.Args))
		}
	}
	var valToks []string // literal value tokens for value-matching sinks (`val`/`nval`)
	var argLitFirst []string
	var argLitFirstBuf [4]string
	litCount := 0
	for argIndex, a := range call.Args {
		av := l.eval(a, sc)
		argVals = append(argVals, av)
		// A keyword argument (`Delta(delta_path=p)`, `run(timeout=30)`) reaches the
		// slot as a key/value pair whose VALUE carries the taint. Name the slot after
		// the keyword so a binding can target the argument by the name the callee
		// documents rather than by a position that only exists when the caller passes
		// positionally.
		var slotProps map[string]string
		if pr, ok := a.(nir.Pair); ok && pr.Key != "" && !pr.DynamicKey {
			slotProps = map[string]string{"kwarg": pr.Key}
		}
		// Record the argument's NIR kind on the slot, so sink binding applicators can
		// distinguish a string-building position (Format/Const/Name/...) from a
		// collection literal (Seq).
		an := l.nodeInline("Arg", call.Loc, slotProps, "", "", "", nirKind(a))
		l.flow(av, an)
		args = append(args, an)
		tokStart := len(valToks)
		collectValTokens(a, "", &valToks)
		// value-flow: fold a const-propped variable, an array-literal index (['kind'][0]),
		// or an object-literal property ({name:'mode'}.name) to its string so it value-matches
		// like the inline literal — `factory(kind)`, `make(['kind'][0])`, etc.
		litFirst := ""
		if sv, ok := l.constStrVal(a, sc); ok {
			litFirst = sv
			if !containsString(valToks[tokStart:], sv) {
				valToks = append(valToks, sv)
			}
		}
		if litFirst == "" && len(valToks) > tokStart {
			litFirst = valToks[tokStart]
		}
		if litFirst != "" {
			if argLitFirst == nil {
				if len(call.Args) <= len(argLitFirstBuf) {
					argLitFirst = argLitFirstBuf[:len(call.Args)]
				} else {
					argLitFirst = make([]string, len(call.Args))
				}
			}
			argLitFirst[argIndex] = litFirst
			litCount++
		}
	}
	// A bare call to a `from mod import sym` alias is matched by bindings under its
	// resolved dotted path, so imported binding targets (e.g. `normalize` from
	// `pkg.normalize`, `run` from `runtime.run`) are recognized.
	calleePath := call.Path
	if l.resolveImports {
		if nm, ok := call.Callee.(nir.Name); ok {
			name := nm.ID
			// An identifier a module-level declaration bound to a callable
			// stands for that callable: `const runIt = exec` and
			// `const execAsync = promisify(exec)` both call `exec`, so the call
			// carries the path the direct call would have (see callee_alias.go).
			if aliased, ok := l.resolveCalleeAlias(name); ok {
				calleePath, name = aliased, aliased
			}
			if imp, ok := l.importTables[l.curModule][name]; ok {
				switch imp.kind {
				case "sym":
					calleePath = imp.module + "." + imp.symbol
				case "mod":
					// a default-export module called directly: f = require('pkg-name'); f(x)
					// resolves to the module's own path so module-named sinks/controls match.
					calleePath = imp.module
				}
			}
		}
	}
	strArgs := ""
	if len(valToks) > 0 {
		strArgs = strings.Join(valToks, "\x00")
	}
	// resolve the receiver once; if it was assigned from a known constructor,
	// stamp recv_type so type-constrained sink binding applicators can reason about it.
	// A receiver reached through a control-flow merge gets recv_may_type instead,
	// which only the receiver-constrained source path reads (see recvMergeCtorType).
	var recvNode string
	var recvType string
	var recvMayType string
	if attr, ok := call.Callee.(nir.Attr); ok {
		if mutatorMethods[call.Method] {
			if nm, ok := attr.Base.(nir.Name); ok && sc.node[nm.ID] == "" {
				sc.setNode(nm.ID, l.nodeInline("Name", nm.Loc, nil, nm.ID, nm.ID, "", ""))
			}
		}
		recvNode = l.eval(attr.Base, sc)
		recvType = l.recvType(recvNode)
		if recvType == "" {
			// a receiver read off a class field is typed by what every write of that field
			// built it from, not by anything the read's own node carries (see
			// receiver_field_type.go).
			recvType = l.receiverFieldCtorType(attr.Base, sc)
		}
		if recvType == "" {
			// a receiver naming one of the module's own top-level variables is typed the same
			// way: the name resolves to the module's slot, which carries nothing the
			// construction that filled it knew (see module_global_type.go).
			recvType = l.receiverGlobalCtorType(attr.Base, recvNode)
		}
		if recvType == "" {
			recvMayType = l.recvMergeCtorType(recvNode)
		}
	}
	// A call whose callee is itself a call — `f(x)(y)`, the curried and
	// immediate-invocation form — still contains a real call site for the
	// inner call: lower it so its arguments get Arg slots like the
	// assignment-equivalent form. Only the inner node is created; the outer
	// call's result does not flow from it. The inner call reaches the callee
	// slot either directly or wrapped in the parenthesized-expression chain —
	// `(new Function(body))()` — so unwrap that first.
	if inner, ok := calleeCall(call.Callee); ok {
		l.evalCall(inner, sc)
	}
	// A call whose callee is a function expression is the immediately-invoked
	// form `(function () { ... })()` / `(function () { ... }())`, the standard
	// module wrapper in browser JavaScript. The body is real program text with
	// its own scope, so lower it as a lambda: the function context and every
	// call inside it become visible. The invocation's result still does not
	// flow anywhere — the wrapper's return value is assigned by the enclosing
	// expression, not by this call node. The function expression reaches the
	// callee slot either directly or wrapped in the parenthesized-expression
	// chain, so unwrap that first.
	if lam, ok := calleeLambda(call.Callee); ok {
		l.eval(lam, sc)
	}
	propCount := len(args)
	propCount += litCount
	if recvNode != "" {
		propCount++
	}
	if recvType != "" {
		propCount++
	}
	if recvMayType != "" {
		propCount++
	}
	// Which package this call is made on, so a binding gated on package P can
	// require the call to be on P rather than on any receiver sharing the
	// method name.
	recvPackage := resolveReceiverPackage(calleePath, l.importTables[l.curModule])
	if recvPackage == "" {
		// the import table cannot see through a variable, and a module-level variable built
		// from an import still speaks for that import's package (see receiver_global_package.go)
		recvPackage = l.receiverGlobalPackage(calleePath)
	}
	if recvPackage != "" {
		propCount++
	}
	var props map[string]string
	if propCount > 0 {
		props = make(map[string]string, propCount)
		for i, a := range args { // arg0, arg1, … so sinks can target a non-first arg
			props[usg.ArgPropKey(i)] = a
		}
		// per-arg literal value (first literal token) — lets a `filter` directive read the
		// regex pattern (arg0) and replacement (arg1) of a replace(pattern, repl) call.
		for i, first := range argLitFirst {
			if first != "" {
				props[usg.LitPropKey(i)] = first
			}
		}
		if recvNode != "" {
			props["recv"] = recvNode
		}
		if recvType != "" {
			props["recv_type"] = recvType
		}
		if recvMayType != "" {
			props["recv_may_type"] = recvMayType
		}
		if recvPackage != "" {
			props["recv_package"] = recvPackage
		}
	}
	result := l.nodeInline("Call", call.Loc, props, call.Method, calleePath, strArgs, "")
	l.rememberTemplate(call, result, sc)
	// Python's locals() snapshots the enclosing scope: the bindings it holds flow into the
	// result, and the result's slots ARE those bindings, so a reader that names one — a
	// `locals()[key]` subscript, or the mapping operand of a `%(key)s` format — reads it
	// alone (see python_locals.go).
	if l.isLocalsSnapshot(call, sc) {
		l.lowerLocalsSnapshot(result, sc)
	}
	// Insecure HTTP response-header configuration (CWE-942/1021/16/319): `resp[hdr] = val`
	// stores lower to __setitem__; flag permissive CORS / disabled clickjacking & XSS
	// protections / weak CSP / disabled HSTS.
	if call.Method == "__setitem__" {
		if kind := l.insecureHeaderStore(call, sc); kind != "" {
			l.syntheticCall("analysis.config.insecure_header", "insecure_header", result, call.Loc, "header="+kind)
		}
	}
	// Hardcoded secret in a config subscript store — `app.config['SECRET_KEY'] = 'lit'` /
	// `cfg['JWT_SECRET_KEY'] = '...'` (CWE-798). The name-based assign check misses these because
	// the secret name is the subscript KEY, not an assignment target.
	if call.Method == "__setitem__" && len(call.Args) >= 2 && !inTestOrSeedFile(call.Loc) {
		if key, ok := l.constKey(call.Args[1], sc); ok && secretNamedTarget(key) {
			// the KEY already signals a secret, so accept any non-trivial literal (even a short
			// weak one like 'dvga') — a laxer bar than the name-based check.
			if v, isC := litVal(call.Args[0]); isC && keySignaledSecretLiteral(v) {
				l.syntheticCall("analysis.secret.hardcoded", "hardcoded_secret", result, call.Loc, "secret_key="+key)
			}
		}
	}
	// send_header(name, value) / set_header / add_header — method-call form of an insecure header.
	if (call.Method == "send_header" || call.Method == "set_header" || call.Method == "add_header") && len(call.Args) >= 2 {
		if kind := l.insecureHeaderPair(call.Args[0], call.Args[1], sc); kind != "" {
			l.syntheticCall("analysis.config.insecure_header", "insecure_header", result, call.Loc, "header="+kind)
		}
	}
	// Template auto-escaping disabled — `autoescape=False` (CWE-79/16); or a session/cookie store
	// created with `httponly=False` (CWE-1004/614). Both surface via a config kwarg token.
	for _, tk := range valToks {
		if strings.EqualFold(tk, "autoescape=false") {
			l.syntheticCall("analysis.config.insecure_header", "insecure_header", result, call.Loc, "header=autoescape_off")
			break
		}
		if strings.EqualFold(tk, "httponly=false") {
			l.syntheticCall("analysis.config.insecure_header", "insecure_header", result, call.Loc, "header=httponly_false")
			break
		}
	}
	// Catastrophic-backtracking regex — ReDoS (CWE-1333/400): a `re.<op>(pattern, …)` or
	// `re.compile(pattern)` whose pattern (inline, or a module-level constant referenced by name)
	// has nested-quantifier / overlapping-alternation structure.
	if len(call.Args) >= 1 && isRegexApply(calleePath, call.Method) {
		if pat, ok := l.resolveRegexPattern(call.Args[0], sc); ok && catastrophicRegex(pat) {
			l.syntheticCall("analysis.dos.catastrophic_regex", "catastrophic_regex", result, call.Loc, "redos")
		}
	}
	// The C# spelling of the same weakness: .NET passes the pattern as a string-literal argument
	// to the Regex constructor or one of the class's static helpers, rather than an `re.` call.
	// Gated on the file's tech so a `Regex` symbol in another language is not read as the BCL
	// class. A construction that passes the class's documented matchTimeout carries its own
	// bound on the backtracking and is not reported.
	if len(call.Args) >= 1 && moduleTech(l.curFile) == "csharp" {
		if i := csharpRegexPatternArg(calleePath, call.Method); i >= 0 && i < len(call.Args) {
			if pat, ok := l.resolveRegexPattern(call.Args[i], sc); ok && catastrophicRegex(csUnquoteVerbatim(pat)) &&
				!csRegexPassesMatchTimeout(call.Args, i) {
				l.syntheticCall("analysis.dos.catastrophic_regex", "catastrophic_regex", result, call.Loc, "redos")
			}
		}
	}
	// The Java spelling of the same weakness: java.util.regex is string-driven too, so the
	// pattern reaches a `Pattern.compile(pattern)` / `Pattern.matches(pattern, input)` or one
	// of String's own regex methods (`s.matches(pattern)`, `s.replaceAll`, `s.replaceFirst`)
	// as an argument. Gated on the file's tech for the same reason the C# arm is.
	if len(call.Args) >= 1 && moduleTech(l.curFile) == "java" {
		if i := javaRegexPatternArg(calleePath, call.Method); i >= 0 && i < len(call.Args) {
			if pat, ok := l.resolveRegexPattern(call.Args[i], sc); ok && catastrophicRegex(javaUnescapeString(pat)) {
				l.syntheticCall("analysis.dos.catastrophic_regex", "catastrophic_regex", result, call.Loc, "redos")
			}
		}
	}
	// Dynamic SQL — a query built by f-string / concat / .format() passed straight to an execute()
	// sink (CWE-89). Presence-based: f-stringed SQL is essentially never safe, so this fires even
	// when the interpolated value is a function parameter the taint engine can't trace to a source.
	if len(call.Args) >= 1 && isSQLSinkCall(calleePath, call.Method) {
		dyn := isDynamicStringExpr(call.Args[0])
		if !dyn {
			if nm, ok := call.Args[0].(nir.Name); ok && l.dynSQLVar[nm.ID] {
				dyn = true
			}
		}
		if dyn {
			l.syntheticCall("analysis.injection.dynamic_sql", "dynamic_sql", result, call.Loc, "dynamic_query")
		}
	}
	// Dynamic OS-command execution (CWE-78) — a dynamically-built command string reaching a shell
	// sink: os.system/os.popen (always a shell) or subprocess.<run|call|check_output|Popen>(…,
	// shell=True). Presence-based, same rationale as dynamic SQL.
	if len(call.Args) >= 1 {
		dynArg := isDynamicStringExpr(call.Args[0])
		if !dynArg {
			if nm, ok := call.Args[0].(nir.Name); ok && l.dynSQLVar[nm.ID] {
				dynArg = true
			}
		}
		if dynArg {
			// match the shell primitive by METHOD name too, so an aliased import
			// (`import os as _os; _os.system(...)`) can't dodge a path-only check.
			alwaysShell := calleePath == "os.system" || strings.HasPrefix(calleePath, "os.popen") ||
				call.Method == "system" || strings.HasPrefix(call.Method, "popen")
			subprocShell := false
			switch call.Method {
			case "run", "call", "check_output", "check_call", "Popen":
				for _, tk := range valToks {
					if strings.EqualFold(tk, "shell=true") {
						subprocShell = true
						break
					}
				}
			}
			if alwaysShell || subprocShell {
				l.syntheticCall("analysis.injection.dynamic_command", "dynamic_command", result, call.Loc, "dynamic_cmd")
			}
		}
	}
	// Debug media exposure (CWE-552): serving user-uploaded media through Django's static() helper
	// (`urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)`) bypasses
	// document authorization.
	if call.Method == "static" {
		for _, tk := range valToks {
			lt := strings.ToLower(tk)
			if strings.Contains(lt, "media_url") || strings.Contains(lt, "media_root") {
				l.syntheticCall("analysis.debug.media_exposure", "media_exposure", result, call.Loc, "static_media")
				break
			}
		}
	}
	// Plaintext sensitive data written to a log/print sink (CWE-532) — presence-based: a logging
	// call whose argument names a password/secret/token/PII field.
	if isLogSinkCall(calleePath, call.Method) && logsSensitiveIdentifier(valToks) {
		l.syntheticCall("analysis.disclosure.sensitive_log", "sensitive_log", result, call.Loc, "sensitive_in_log")
	}
	// Sensitive data serialized into an HTTP response body (CWE-200/312) — a response constructor
	// whose payload names a secret/PII field (password/ssn/credit_card/…).
	if isResponseSinkCall(calleePath, call.Method) && respLeaksSensitiveField(valToks) {
		l.syntheticCall("analysis.disclosure.sensitive_response", "sensitive_response", result, call.Loc, "sensitive_in_response")
	}
	// SMELL (user enumeration): auth error response disclosing account existence.
	if isResponseSinkCall(calleePath, call.Method) && enumerationErrorResponse(valToks) {
		l.syntheticCall("analysis.smell.user_enum", "smell", result, call.Loc, "existence_disclosing_error")
	}
	// SMELL (user enumeration), the same weakness with no status code and no message: a
	// credential-recovery view repopulates the account identifier from the framework's
	// FLASHED PREVIOUS INPUT (Laravel's `old('email')`). A framework flashes that input on
	// the validation-failure branch only, so whether the field comes back filled in is
	// itself the differential response — the unknown-account probe re-renders the form with
	// the address in it, the known-account probe redirects with a status and nothing
	// flashed. Nothing in the application writes a status or a string for the check above
	// to find; the presence of the echo is the whole oracle.
	if len(call.Args) >= 1 && isFlashedPreviousInputCall(call.Method) && isCredentialRecoveryView(l.curFile) {
		if field, ok := l.constStrVal(call.Args[0], sc); ok && accountIdentityField(field) {
			l.syntheticCall("analysis.smell.user_enum", "smell", result, call.Loc, "flashed_input_differential", "field="+strings.ToLower(field))
		}
	}
	// SMELL (business-logic gap): a user-controlled value assigned to a business-state field in a
	// route (`ledger["state"] = payload.get("state")`) — agent verifies the transition is validated.
	if call.Method == "__setitem__" && len(call.Args) >= 2 && isRouteDecorated(l.curDecorators) {
		if key, ok := l.constKey(call.Args[1], sc); ok && businessStateKey(key) {
			if _, isConst := litVal(call.Args[0]); !isConst {
				l.syntheticCall("analysis.smell.business_logic", "smell", result, call.Loc, "unvalidated_state_field")
			}
		}
	}
	// Error/exception detail serialized into an HTTP response (CWE-209) — str(exc) /
	// exc.__class__.__name__ / traceback.format_exc() reaching a response constructor.
	if isResponseSinkCall(calleePath, call.Method) {
		for _, a := range call.Args {
			if exposesExceptionDetail(a, 0) {
				l.syntheticCall("analysis.disclosure.error_detail", "error_detail", result, call.Loc, "exception_in_response")
				break
			}
		}
		// Debug/config info exposure (CWE-215): env/path detail serialized into a response,
		// directly or via a payload variable built earlier.
		for _, a := range call.Args {
			leak := exposesInternalConfig(a, 0)
			if !leak {
				if nm, ok := a.(nir.Name); ok && l.debugPayloadVar[nm.ID] {
					leak = true
				}
			}
			if leak {
				l.syntheticCall("analysis.disclosure.debug_info", "debug_info", result, call.Loc, "config_in_response")
				break
			}
		}
	}
	// SMELL (missing authz / validation / CSRF): a state-mutating persistence call inside a route
	// handler — agent verifies the mutation is authorized, validated, and CSRF-protected.
	if stateMutatingMethod(call.Method) && isRouteDecorated(l.curDecorators) {
		l.syntheticCall("analysis.smell.state_change", "smell", result, call.Loc, "mutation_in_route")
	}
	// Also a raw-SQL write (execute("UPDATE/INSERT/DELETE …")) — the CSRF/state-change shape even in
	// undecorated HTTP handlers. Taint-gated downstream, so it stays tied to request-driven writes.
	if isSQLSinkCall(calleePath, call.Method) {
		for _, tk := range valToks {
			u := strings.ToUpper(tk)
			if strings.Contains(u, "UPDATE ") || strings.Contains(u, "INSERT ") || strings.Contains(u, "DELETE ") || strings.Contains(u, "INSERT\n") || strings.Contains(u, "UPDATE\n") {
				l.syntheticCall("analysis.smell.state_change", "smell", result, call.Loc, "mutating_sql")
				break
			}
		}
	}
	// XSS-escape bypass (CWE-79/80): marking NON-constant data as safe HTML — `mark_safe(field)`,
	// `Markup(user_value)` — disables auto-escaping on attacker-influenced data.
	if (call.Method == "mark_safe" || call.Method == "Markup") && len(call.Args) >= 1 {
		if _, isConst := litVal(call.Args[0]); !isConst {
			l.syntheticCall("analysis.xss.raw_html_response", "raw_html", result, call.Loc, "mark_safe_dynamic")
		}
	}
	// TLS certificate validation disabled — ssl._create_unverified_context() (CWE-295/16).
	if call.Method == "_create_unverified_context" {
		l.syntheticCall("analysis.config.insecure_header", "insecure_header", result, call.Loc, "header=ssl_unverified")
	}
	// Debug mode enabled via a `debug=True` keyword argument to an app/server constructor or
	// run() call (CWE-489/16) — complements the DEBUG=True module-assignment detection.
	for _, tk := range valToks {
		if strings.EqualFold(tk, "debug=true") {
			l.syntheticCall("analysis.config.debug_on", "debug_on", result, call.Loc, "debug_kwarg_true")
			break
		}
	}
	if recvNode != "" { // receiver taint (chained calls)
		// higher-order callback dispatch for a callback passed BY NAME (`args.map(escapeCmdArgs)`):
		// the receiver's elements reach the named function's parameter and, for a transforming
		// method, the result is built from what that function RETURNS. Routing it through the
		// body is what puts a control written inside the body (an escape helper's `replace`) on
		// the flow — see namedCallbackTargets.
		var cbResultRouted bool
		if len(call.Args) > 0 && elementCallbackMethods[call.Method] {
			for _, cb := range l.namedCallbackTargets(call, argVals, sc) {
				if pnode := l.firstValueParam(cb.target); pnode != "" {
					l.flow(recvNode, pnode)
					if callbackResultMethods[call.Method] && cb.target.ret != "" {
						l.flow(cb.target.ret, result)
						cbResultRouted = true
					}
				}
			}
		}
		// a container get with a CONSTANT key reads only that slot (element-sensitive), so
		// `m.put("kB", p); m.get("kA")` stays clean. Anything else flows the whole receiver
		// (chained-call taint / dynamic key — over-approximation).
		if !l.keyedContainerGet(call, recvNode, result, sc) && !cbResultRouted {
			l.flow(recvNode, result)
		}
		// a collection/builder MUTATOR taints its receiver from the added value, so a
		// later read or a sink fed the whole container sees the taint. Element-sensitive
		// per constant key.
		if mutatorMethods[call.Method] {
			l.containerWrite(call, args, recvNode, sc)
			// `base.field.add(v)` — the receiver is a member access, so the mutator taints a
			// transient Attr read node, not the FIELD SLOT. Also route the added value(s) into
			// elemNode(base, field) so a later `base.field` read (or an aliased receiver) sees
			// the mutation, not just chained reads off this exact expression.
			if outer, ok := call.Callee.(nir.Attr); ok {
				if inner, ok := outer.Base.(nir.Attr); ok && inner.Attr != "" {
					slot := l.elemNode(l.eval(inner.Base, sc), inner.Attr, call.Loc)
					for _, a := range args {
						l.flow(a, slot)
					}
				}
			}
		} else if ci := l.containers[recvNode]; ci != nil && !modeledContainerMethod(call.Method) {
			l.containerInvalidate(call, recvNode, sc) // precise index-shift where unambiguous, else dirty
		}
		// field write `obj.field = v` (the frontend models it as a Method-less call on the
		// base): store into the per-field slot so a read of obj.field — or of an ALIAS that
		// shares obj's node (const a = obj; a.field = v) — sees the taint. Field-sensitive:
		// sibling fields stay clean.
		if call.Method == "" && len(args) > 0 {
			if attr, ok := call.Callee.(nir.Attr); ok && attr.Attr != "" {
				l.flow(args[0], l.elemNode(recvNode, attr.Attr, call.Loc))
				// a field of a SUBSCRIPTED element (`arr[i].field = v`) also slots on the
				// ARRAY, where the matching read looks — the per-occurrence element node the
				// line above addressed joins nothing. readFieldSlot rather than elemNode: it
				// claims nothing about modelling the array's WRITES, so a whole-element read
				// `arr[k]` keeps the whole-base fallback it always had instead of turning
				// element-sensitive (and clean) because a field was stored.
				if idx, isIndex := attr.Base.(nir.Index); isIndex && ccArrayFields(l.curFile) {
					if arr := l.eval(idx.Base, sc); arr != "" {
						l.flow(args[0], l.readFieldSlot(arr, arrayFieldKey(attr.Attr), call.Loc))
					}
				}
			}
		}
		// higher-order callback dispatch: `recv.forEach(cb)` / `arr.map(cb)` / `p.then(cb)`
		// invoke cb with a value derived from the receiver, so route the receiver's taint into
		// the callback's first parameter (cb's body was lowered with that param node, so the
		// existing edges carry it onward). FN-safe over-approximation.
		if elementCallbackMethods[call.Method] {
			for _, av := range argVals {
				if ps := l.lambdaParams[av]; len(ps) > 0 {
					l.flow(recvNode, ps[0])
				}
			}
		}
		// `recv.forEach(cb)` also invokes cb with the element as `this` in the jQuery-heritage
		// spelling, so a callback that reads `this` instead of naming a parameter still
		// receives the element (see lambdaThis for which callbacks that is).
		if call.Method == "forEach" {
			for _, av := range argVals {
				if tn := l.lambdaThis[av]; tn != "" {
					l.flow(recvNode, tn)
				}
			}
		}
		// self-passing scope functions (`recv.With/Also/Apply/Tap/Let(x => …)` — C# fluent
		// helpers, Kotlin scope functions) invoke the lambda WITH THE RECEIVER, so the lambda's
		// param IS the receiver: alias them so a field mutation via the param (`x.Field = …`)
		// reaches the receiver object. The closure already captured the outer scope.
		if selfPassingMethods[call.Method] && recvNode != "" {
			for _, av := range argVals {
				if ps := l.lambdaParams[av]; len(ps) > 0 {
					l.aliasReceiverSelf(recvNode, ps[0])
				}
			}
		}
	}
	// higher-order call: a callback handed to a call is invoked BY THE CALLEE, and what it is
	// invoked with comes from the same call's other arguments — `apply(v -> sink(v), input)`,
	// `each(items, x -> …)`, `forIn(obj, copy, target)`. Route those values into the callback's
	// parameters. Without this the body is reachable only through what it captured, so a value
	// handed to the call is followed only where the call's own return carries it and every sink
	// inside the body is dark. The receiver-anchored dispatch above is the same move for
	// `recv.forEach(cb)`; this is its argument side, and it needs no method list because the
	// callback argument itself is the evidence that the call is higher-order. FN-safe
	// over-approximation.
	l.flowArgsIntoCallbackParams(call, argVals, sc)
	l.flowEachCallbackThis(call, argVals)
	l.applyTargetArgsCallback(call, argVals, sc)
	// Interprocedural taint. An arg routed into a RESOLVED local function flows through that
	// function's body (arg → param → … → ret → result), so an in-body transform is
	// honoured — `bar = my_wrapper(p)` where my_wrapper transforms p is clean. Only an
	// arg NOT mapped to any resolved param keeps the conservative direct `arg → result` edge
	// (unknown/library callee, or a vararg beyond the param list), preserving recall there.
	targets, reachOnly := l.resolveTargets(call.Callee, sc)
	additive := false
	if !reachOnly && len(targets) == 0 {
		// every receiver-typed route and the unique-method-name fallback found nothing; a
		// call on the implicit receiver still has the one runtime answer — the receiver's
		// own class — resolved so that it only ever ADDS flow to the unresolved call.
		// An abstract declaration on that class is the exception: its family comes back
		// reach-only, and keeps the reach-only discipline.
		var selfReachOnly bool
		targets, selfReachOnly = l.resolveSelfReceiverTargets(call.Callee, sc)
		if selfReachOnly {
			reachOnly = true
		} else if len(targets) > 0 {
			additive = true
		}
	}
	// A construction has no syntactic receiver: the object the constructor runs on is the
	// call's own result. Standing it in as the receiver is what maps the arguments past an
	// explicit `self` parameter and aliases the new object with the class's `this`, so a
	// property the constructor stores is readable from every other method of the class.
	ctorCall := recvNode == "" && len(targets) > 0 && targets[0].ctor
	recvForTargets := recvNode
	if ctorCall {
		recvForTargets = result
	}
	// resolution keys a call by name, which cannot tell two declarations of the same name
	// apart; the call site's own argument count can. See selectOverloads.
	targets = l.selectOverloads(targets, len(args), recvForTargets)
	// ... and when a class declares a static and an instance method of the same name, the
	// argument count cannot tell them apart either, but the receiver can. See selectStaticOverloads.
	targets = l.selectStaticOverloads(targets, call.Callee, len(args), recvForTargets)
	// The resolved edge of the module's own call graph, recorded where it is known: a cycle
	// through it is what a recursive descent is (see recursion.go).
	if !reachOnly {
		for _, target := range targets {
			l.noteRecursionCall(target, result, call.Loc)
		}
	}
	if len(targets) == 0 {
		l.noteModuleLocalRecursionCall(call.Callee, result, call.Loc)
	}
	dynamicCallback := len(targets) == 0 && l.dynamicFunctionParamCall(call.Callee, sc)
	if dynamicCallback {
		targets = l.dynamicCallbackTargets()
	}
	// `this.<field>(...)` whose field is filled from a constructor parameter: the call's real
	// callee is the function value a construction site passed for that parameter, which no
	// declaration names. Route the arguments to the per-(class, field) node those sites'
	// function literals are fed from (see ctor_param_field.go); the call keeps every edge it
	// had as an unresolved call.
	if len(targets) == 0 {
		l.flowCtorFieldArgs(call, args)
	}
	mapped := l.flowTemplateRender(call, argVals, recvNode, result)
	for _, target := range targets {
		if reachOnly {
			// interface/abstract dispatch: the args reach every implementor's body (any
			// of them is a possible runtime continuation), but nothing flows back — the
			// implementors' param and return nodes are shared across call sites, so
			// routing the shared return to this call's result would merge taint from
			// other sites into this one. The call's own args keep the conservative
			// arg→result edge below (mapped stays unset), matching an unresolved call.
			paramOffset := l.paramOffset(target, recvNode)
			for i, a := range args {
				if i+paramOffset < len(target.paramNames) {
					l.flow(a, target.params[target.paramNames[i+paramOffset]])
				}
			}
			continue
		}
		if additive {
			// self-receiver dispatch the name-keyed fallback could not answer: the args
			// reach the receiver's own body and the return reaches the call result, but
			// mapped stays unset so the call's own args keep the conservative arg→result
			// edge below — exactly the edges the unresolved call had. The resolution is
			// therefore pure addition: an in-body transform does not silence the call,
			// it only adds the return route on top. See resolveSelfReceiverTargets.
			paramOffset := l.paramOffset(target, recvNode)
			for i, a := range args {
				if i+paramOffset < len(target.paramNames) {
					l.flow(a, target.params[target.paramNames[i+paramOffset]])
				}
			}
			l.flow(target.ret, result)
			continue
		}
		if dynamicCallback {
			for i, a := range args {
				l.flowValueToAllParams(a, target)
				mapped[i] = true
			}
			l.flow(target.ret, result)
			continue
		}
		paramOffset := l.paramOffset(target, recvForTargets)
		if paramOffset == 1 {
			selfParam := target.params[target.paramNames[0]]
			// A construction's `self` is the fresh object: the arguments' taint already enters
			// the constructor through its own parameter edges, and the wrapper rule already puts
			// it on the constructed object for the CALLER to read. Flowing the fresh object's
			// node taint into `self` as well re-enters every argument's taint as blanket
			// receiver taint inside the constructor — every `self.attr` read there inherits it,
			// and a value derived from such a read persists it class-wide through the field
			// slots. Python only: an implicit-`this` constructor reads `this`, whose node is
			// the class's own and not the call's result, so it is not this shape.
			if !(ctorCall && pyAttrStores(l.curFile)) {
				l.flow(recvForTargets, selfParam)
			}
			if l.containers[recvForTargets] != nil {
				l.aliasReceiverSelf(recvForTargets, selfParam)
			}
		}
		for i, a := range args {
			paramIndex := i + paramOffset
			if paramIndex < len(target.paramNames) {
				pnode := target.params[target.paramNames[paramIndex]]
				l.flow(a, pnode)
				// cross-method object identity: an object argument is a reference, so a field
				// mutation inside the callee (`p.field = …` / `p.list.Add(…)`) is visible to the
				// CALLER's object. Share the container (field slots) between the arg and the param
				// — bidirectional, so both the callee reading the arg's existing field taint AND
				// the caller seeing the callee's mutations work. It fires when EITHER side has a
				// field so far: the caller's object when the write is in the caller, the parameter
				// when the write is inside the callee. A scalar has fields on neither side, so it
				// is still unaffected.
				if l.containers[argVals[i]] != nil || l.containers[pnode] != nil {
					l.aliasReceiverSelf(argVals[i], pnode)
				}
				mapped[i] = true
			}
		}
		if argsParam := target.params[nir.JSArgumentsParam]; argsParam != "" {
			for _, a := range args {
				l.flow(a, argsParam)
			}
		}
		// A C/C++ variadic tail. The frontend appends the synthetic tail parameter LAST, so
		// the positional loop above bound the first argument past the named parameters to it;
		// every argument after that one belongs to the same tail and binds to the same node.
		// Without this, only the conservative arg→result edge below carried a tail argument,
		// which never enters the callee — a printf-style logging wrapper returns nothing for
		// it to flow through, so every route into the wrapper's own body was dark. va_start
		// binds the body's va_list onto the node (see the C frontend's exprStmt), which is
		// what carries the tail to the v-formatted call the wrapper hands it to.
		if varargsParam := target.params[nir.CVarargsParam]; varargsParam != "" {
			for i := len(target.paramNames) - paramOffset; i < len(args); i++ {
				l.flow(args[i], varargsParam)
				mapped[i] = true
			}
		}
		l.flow(target.ret, result)
		// object-sensitivity: alias the receiver with the callee's stable `this` node so field
		// mutations performed via `this` inside the method reach the receiver object (and reads
		// of the receiver's fields are visible inside the method). Enables fluent/builder
		// mutators whose bodies update fields on the receiver.
		if recvForTargets != "" && target.selfNode != "" {
			l.aliasReceiverSelf(recvForTargets, target.selfNode)
		}
		for _, entry := range target.resultEntries {
			if len(entry.Tokens) > 0 {
				result = l.syntheticCall(analysisFunctionResult.path, analysisFunctionResult.method, result, call.Loc, entry.Tokens...)
			}
		}
	}
	// a construction site is where a function-typed constructor parameter gets its value:
	// join this site's function-literal arguments with the `this.<field>(...)` dispatches of
	// the class being built. See ctor_param_field.go.
	for _, target := range targets {
		l.pairCtorFieldArgs(target, recvForTargets, argVals)
	}
	// string-keyed dispatch: `presets.apply('env')` runs whatever a plugin registered under
	// that key, an edge no callee name reaches. See dispatch_key.go.
	l.flowDispatchKeyCall(call, args, result, sc)
	for i, a := range args {
		if !mapped[i] {
			l.flow(a, result)
		}
	}
	l.captureTryExceptionTaint(result, args, recvNode)
	// wrapper-object taint: `new T(taintedArg)` builds an object that CONTAINS its args, so the
	// constructed object (result) carries each arg's taint — even when the ctor body is resolved
	// (args mapped to params). Lets a tainted value wrapped in an object propagate through it
	// FN-safe over-approximation. ctorCall carries the same fact for the languages whose
	// frontend does not mark `new` on the call.
	if call.IsCtor || ctorCall {
		for _, av := range argVals {
			l.flow(av, result)
		}
	}
	l.applyCallEffects(call, args, argVals, result, recvNode, sc)
	return result
}

func containsString(vals []string, want string) bool {
	for _, v := range vals {
		if v == want {
			return true
		}
	}
	return false
}

func (l *lowerer) captureTryExceptionTaint(result string, args []string, recvNode string) {
	if len(l.tryExceptionTargets) == 0 {
		return
	}
	for _, exn := range l.tryExceptionTargets {
		if recvNode != "" {
			l.flow(recvNode, exn)
		}
		for _, arg := range args {
			l.flow(arg, exn)
		}
		if result != "" {
			l.flow(result, exn)
		}
	}
}

// callbackArg is one argument of a call that is a CALLBACK — a function the callee invokes, not
// this call site — together with the parameter nodes that invocation binds.
type callbackArg struct {
	arg    int
	params []string
}

// flowArgsIntoCallbackParams routes a higher-order call's ordinary argument values into the
// parameters of the callbacks passed alongside them. The callback is either a lambda written at
// the call site (lambdaParams is keyed on the Func node it lowered to) or a first-class
// reference to a declared function (namedCallbackTargets resolves it): `forIn(obj, copy, target)`
// hands its iterated object to `copy` exactly as `each(items, x -> …)` hands it to the lambda,
// and the bare form has no receiver the receiver-anchored dispatch could route in its place.
// Which parameter receives which value is the callee's business and is not visible here (a
// resolved callee may forward them in any order, an unresolved library one is opaque), so every
// non-callback value reaches every parameter of every callback argument. A callback passed as
// data to another callback is not a value it is invoked with, so callback arguments are skipped
// as sources.
func (l *lowerer) flowArgsIntoCallbackParams(call nir.Call, argVals []string, sc *scope) {
	if len(argVals) < 2 {
		return // a lone argument leaves no other value to route anywhere
	}
	var cbBuf [4]callbackArg
	cbs := cbBuf[:0]
	for i, av := range argVals {
		if ps := l.lambdaParams[av]; len(ps) > 0 {
			cbs = append(cbs, callbackArg{i, ps})
		}
	}
	for _, nc := range l.namedCallbackTargets(call, argVals, sc) {
		if ps := l.allValueParams(nc.target); len(ps) > 0 {
			cbs = append(cbs, callbackArg{nc.arg, ps})
		}
	}
	if len(cbs) == 0 {
		return
	}
	isCallback := func(j int) bool {
		for _, cb := range cbs {
			if cb.arg == j {
				return true
			}
		}
		return false
	}
	for _, cb := range cbs {
		for j, val := range argVals {
			if j == cb.arg || val == "" || isCallback(j) {
				continue
			}
			for _, p := range cb.params {
				l.flow(val, p)
			}
		}
	}
}

// flowEachCallbackThis routes the iterated collection into the `this` node of an
// argument-anchored iteration helper's callback: `$.each(coll, cb)` / `each(coll, cb)` /
// `forEach(coll, cb)` invoke cb with the element as `this` (jQuery's documented spelling),
// so a callback that reads `this` — including one with no named parameters at all —
// receives the collection's taint. The collection is the call's first argument, and a lone
// argument is the receiver-anchored `recv.forEach(cb)` spelling, which the receiver-side
// dispatch above already carries. FN-safe over-approximation.
func (l *lowerer) flowEachCallbackThis(call nir.Call, argVals []string) {
	if call.Method != "each" && call.Method != "forEach" || len(argVals) < 2 {
		return
	}
	coll := argVals[0]
	if coll == "" || len(l.lambdaParams[coll]) > 0 {
		return // the first argument is itself a callback, not the iterated collection
	}
	for _, av := range argVals[1:] {
		if tn := l.lambdaThis[av]; tn != "" {
			l.flow(coll, tn)
		}
	}
}

// eachElementCallback reports whether this lambda is an inline argument of an each/forEach
// call — the frontend's call_method mark names the method of the call a direct-argument
// lambda was handed to. Those are the callbacks an iteration helper invokes with the
// iterated element as `this`; a function value nothing routes that way (an object-literal
// method, an event handler) is called with a `this` the graph has no fact about, so minting
// a stable this-node for it would invent flows rather than model an invocation.
func (l *lowerer) eachElementCallback(ex nir.Lambda) bool {
	for _, tok := range ex.ContextTokens {
		if tok == "call_method:each" || tok == "call_method:forEach" {
			return true
		}
	}
	return false
}

func (l *lowerer) applyTargetArgsCallback(call nir.Call, argVals []string, sc *scope) {
	if len(call.Args) != len(argVals) {
		return
	}
	targetExpr, argsVal, ok := targetArgsPair(call.Args, argVals)
	if !ok {
		return
	}
	targets, _ := l.resolveTargets(targetExpr, sc)
	for _, target := range targets {
		l.flowValueToAllParams(argsVal, target)
	}
}

func targetArgsPair(args []nir.Expr, argVals []string) (nir.Expr, string, bool) {
	var target nir.Expr
	argsVal := ""
	for i, arg := range args {
		pair, ok := arg.(nir.Pair)
		if !ok {
			continue
		}
		switch pair.Key {
		case "target":
			target = pair.Value
		case "args":
			argsVal = argVals[i]
		}
	}
	return target, argsVal, target != nil && argsVal != ""
}

func (l *lowerer) dynamicFunctionParamCall(callee nir.Expr, sc *scope) bool {
	name, ok := callee.(nir.Name)
	if !ok {
		return false
	}
	id := sc.node[name.ID]
	if id == "" {
		return false
	}
	// A JS/TS closure reads an enclosing parameter through the lexical slot the capture was
	// promoted into, not the parameter node itself, so the slot's source is what decides
	// whether this call is of a parameter. Without this the dispatch below never fires for a
	// callback invoked inside a nested closure.
	if under, ok := l.lexSrc[id]; ok {
		id = under
	}
	n, ok, _ := l.g.GetNode(id)
	return ok && n.Type == "code.Param"
}

// dynamicCallbackTargets returns the over-approximate target set for a call of a
// function-valued parameter (a callback whose concrete target is unknown). A function can
// only be bound to such a parameter if it is referenced as a VALUE somewhere (passed as an
// argument, assigned, returned, stored, …) — i.e. its name is address-taken. Functions that
// are only ever called directly can never be the dynamic target, so they are excluded. This
// is sound (a real callback target is always address-taken) and collapses the fan-out from
// "every function in the program" to the small address-taken set — the fix for superlinear
// lowering of driver-heavy trees (the kernel), where function-pointer calls are pervasive.
// The set is invariant per current tech, so it is memoized.
func (l *lowerer) dynamicCallbackTargets() []*funcInfo {
	curTech := l.moduleTech[l.curModule]
	if cached, ok := l.dynCallbackMemo[curTech]; ok {
		return cached
	}
	var out []*funcInfo
	for name, funcs := range l.funcShort {
		if l.addrTakenReady && !l.addrTaken[name] {
			continue // never referenced as a value → cannot be a dynamic callback target
		}
		out = append(out, l.sameTechFuncInfos(funcs)...)
	}
	out = dedupeFuncInfos(out)
	if l.dynCallbackMemo == nil {
		l.dynCallbackMemo = map[string][]*funcInfo{}
	}
	l.dynCallbackMemo[curTech] = out
	return out
}

// collectAddressTaken records every function-name candidate that is referenced as a value
// (so could be bound to a callback parameter). Inline and storage-backed bodies are walked
// sequentially, so the set stays complete without retaining the whole program. The only
// position that does NOT take a function's address is the direct callee of a call by name
// (an ordinary direct call).
func (l *lowerer) collectAddressTaken() {
	l.addrTaken = make(map[string]bool, 256)
	for _, m := range l.prog.Modules {
		body := l.bodyOf(m)
		l.addrTakenStmts(body.Body)
	}
	l.addrTakenReady = true
}

func (l *lowerer) addrTakenStmts(stmts []nir.Stmt) {
	for _, s := range stmts {
		switch st := s.(type) {
		case nir.BodyRef:
			if st.Summarized {
				for _, name := range st.Summary.AddressTaken {
					l.addrTaken[name] = true
				}
			} else {
				l.eachDeferred(st, func(chunk []nir.Stmt) { l.addrTakenStmts(chunk) })
			}
		case nir.ExprStmt:
			l.addrTakenExpr(st.Value)
		case nir.Assign:
			l.addrTakenExpr(st.Value)
		case nir.AugAssign:
			l.addrTakenExpr(st.Value)
		case nir.Return:
			l.addrTakenExpr(st.Value)
		case nir.Validation:
			l.addrTakenExpr(st.Evidence)
		case nir.Terminate:
			l.addrTakenExpr(st.Value)
		case nir.FuncDef:
			l.addrTakenStmts(st.Body)
		case nir.ClassDef:
			l.addrTakenStmts(st.Body)
		case nir.Block:
			l.addrTakenStmts(st.Stmts)
		case nir.If:
			l.addrTakenExpr(st.Cond)
			l.addrTakenStmts(st.Then)
			l.addrTakenStmts(st.Else)
		case nir.Loop:
			l.addrTakenExpr(st.Cond)
			l.addrTakenExpr(st.Iter)
			l.addrTakenStmts(st.Body)
		case nir.Switch:
			l.addrTakenExpr(st.Subject)
			for _, c := range st.Cases {
				l.addrTakenStmts(c)
			}
			for _, labels := range st.Labels {
				for _, e := range labels {
					l.addrTakenExpr(e)
				}
			}
			l.addrTakenStmts(st.Default)
		case nir.Try:
			l.addrTakenStmts(st.Body)
			for _, h := range st.Handlers {
				l.addrTakenStmts(h)
			}
			l.addrTakenStmts(st.Finally)
		case nir.Defer:
			l.addrTakenStmts(st.Body)
		}
	}
}

func (l *lowerer) addrTakenExpr(e nir.Expr) {
	switch x := e.(type) {
	case nil:
	case nir.Name:
		l.addrTaken[x.ID] = true
	case nir.Attr:
		l.addrTaken[x.Attr] = true
		l.addrTakenExpr(x.Base)
	case nir.Index:
		l.addrTakenExpr(x.Base)
		l.addrTakenExpr(x.Key)
	case nir.Call:
		// A direct call by name does not take the callee's address; a method/computed
		// callee's receiver IS a value, so recurse into it (but not the method name).
		switch c := x.Callee.(type) {
		case nir.Name:
			// direct call: do not mark the callee
		case nir.Attr:
			l.addrTakenExpr(c.Base)
		default:
			l.addrTakenExpr(x.Callee)
		}
		for _, a := range x.Args {
			l.addrTakenExpr(a)
		}
	case nir.Format:
		for _, p := range x.Parts {
			l.addrTakenExpr(p)
		}
	case nir.Seq:
		for _, p := range x.Parts {
			l.addrTakenExpr(p)
		}
	case nir.Pair:
		l.addrTakenExpr(x.Value)
	case nir.Lambda:
		l.addrTakenStmts(x.Body)
	case nir.Thru:
		l.addrTakenExpr(x.Inner)
	case nir.BinOp:
		l.addrTakenExpr(x.Left)
		l.addrTakenExpr(x.Right)
	case nir.Unary:
		l.addrTakenExpr(x.Operand)
	case nir.Ternary:
		l.addrTakenExpr(x.Cond)
		l.addrTakenExpr(x.Then)
		l.addrTakenExpr(x.Else)
	case nir.Const:
	}
}

func staticLiteralSeq(ex nir.Seq) bool {
	if len(ex.Parts) == 0 {
		return true
	}
	for _, p := range ex.Parts {
		if !staticLiteralExpr(p) {
			return false
		}
	}
	return true
}

func staticLiteralExpr(e nir.Expr) bool {
	switch x := e.(type) {
	case nil:
		return true
	case nir.Const:
		return true
	case nir.Pair:
		return staticLiteralExpr(x.Value)
	case nir.Seq:
		return staticLiteralSeq(x)
	case nir.Thru:
		return staticLiteralExpr(x.Inner)
	default:
		return false
	}
}

// namedCallback is an argument a call passes as a first-class function REFERENCE —
// `args.map(escapeCmdArgs)` — together with the single declaration that reference resolves to.
type namedCallback struct {
	arg    int
	target *funcInfo
}

// namedCallbackTargets returns the declarations a higher-order call receives as first-class
// function REFERENCES — `args.map(escapeCmdArgs)`, where the callback is a name bound to a
// function rather than a lambda written at the call site. lambdaParams only knows the inline
// form (it is keyed on the Func node an inline Lambda lowers to), so a callback passed by name
// needs its own route into the body: the receiver's elements reach the named function's
// parameter, and everything the callback does to the value — an escape helper's `replace` —
// becomes a node the taint passes through, so a repository that escapes in a named helper is
// no longer indistinguishable from one that does not.
//
// Only an argument that is a bare name resolving to exactly ONE declaration counts. A name that
// already lowered to an inline lambda is left to lambdaParams, and an ambiguous name keeps the
// conservative receiver→result edge rather than betting the flow on a guessed body.
func (l *lowerer) namedCallbackTargets(call nir.Call, argVals []string, sc *scope) []namedCallback {
	var out []namedCallback
	for i, arg := range call.Args {
		expr := arg
		if thru, ok := expr.(nir.Thru); ok {
			expr = thru.Inner
		}
		if _, ok := expr.(nir.Name); !ok {
			continue
		}
		if i < len(argVals) && len(l.lambdaParams[argVals[i]]) > 0 {
			continue // an inline lambda held in a local — lambdaParams already routes it
		}
		targets, reachOnly := l.resolveTargets(expr, sc)
		if reachOnly || len(targets) != 1 || targets[0] == nil {
			continue
		}
		out = append(out, namedCallback{i, targets[0]})
	}
	return out
}

// firstValueParam is the node of a function's first parameter that carries a VALUE — the
// position a callback's element/resolved value arrives at — skipping an explicit self/this.
func (l *lowerer) firstValueParam(target *funcInfo) string {
	for _, pname := range target.paramNames {
		if pname == l.selfName {
			continue
		}
		return target.params[pname]
	}
	return ""
}

// allValueParams is the node of every parameter that carries a VALUE — the positions the values
// a higher-order call is invoked with arrive at — skipping an explicit self/this.
func (l *lowerer) allValueParams(target *funcInfo) []string {
	if target == nil {
		return nil
	}
	var out []string
	for _, pname := range target.paramNames {
		if pname == l.selfName {
			continue
		}
		if pnode := target.params[pname]; pnode != "" {
			out = append(out, pnode)
		}
	}
	return out
}

func (l *lowerer) flowValueToAllParams(value string, target *funcInfo) {
	if value == "" || target == nil {
		return
	}
	for _, pnode := range l.allValueParams(target) {
		l.flow(value, pnode)
	}
}

var CallEffects func(loc, path, method string) []nir.CallEffect

func (l *lowerer) applyCallEffects(call nir.Call, args, argVals []string, result, recvNode string, sc *scope) {
	effects := call.Effects
	if len(effects) == 0 && CallEffects != nil {
		effects = CallEffects(call.Loc, call.Path, call.Method)
	}
	for _, effect := range effects {
		if effect.Receiver {
			l.flow(recvNode, result)
			continue
		}
		if effect.DestArg < 0 || effect.DestArg >= len(call.Args) {
			continue
		}
		dest := callEffectDestName(call.Args[effect.DestArg])
		if dest == "" {
			continue
		}
		// In-place mutation: the call rewrote the storage `dest` names, so a read of it after
		// this call reads what the call left there. Re-bind to the ARGUMENT SLOT rather than to
		// the value that was passed in, which is what puts the call on the later read's path:
		// binding a check at this argument then covers those reads, where re-binding to the
		// value would leave them siblings of the check off the shared definition.
		if effect.InPlace {
			if effect.DestArg < len(args) {
				sc.setNode(dest, args[effect.DestArg])
				sc.delCnst(dest)
			}
			continue
		}
		if effect.SourceResult {
			sc.setNode(dest, result)
			sc.delCnst(dest)
			continue
		}
		if effect.SourceArg < 0 || effect.SourceArg >= len(argVals) {
			continue
		}
		if effect.Identity {
			sc.setNode(dest, argVals[effect.SourceArg])
			sc.delCnst(dest)
			continue
		}
		n := l.node("Concat", call.Loc, nil)
		if cur := sc.node[dest]; cur != "" {
			l.flow(cur, n)
		}
		for i := effect.SourceArg; i < len(argVals); i++ {
			l.flow(argVals[i], n)
		}
		sc.setNode(dest, n)
		sc.delCnst(dest)
	}
}

func callEffectDestName(e nir.Expr) string {
	switch ex := e.(type) {
	case nir.Name:
		return ex.ID
	case nir.Thru:
		return callEffectDestName(ex.Inner)
	case nir.Unary:
		return callEffectDestName(ex.Operand)
	}
	return ""
}

// --- call resolution (shared; docs/10 §"Call resolution") -------------

// resolveTargets returns the callee targets for a call, and whether those
// targets are reach-only: interface/abstract dispatch, where the args reach the
// implementors' bodies but the call result keeps the unresolved conservative
// semantics (see the abstract-method branch below).
func (l *lowerer) resolveTargets(callee nir.Expr, sc *scope) ([]*funcInfo, bool) {
	if !l.resolveImports {
		var name string
		switch c := callee.(type) {
		case nir.Attr:
			name = c.Attr
		case nir.Name:
			name = c.ID
		}
		return l.funcShort[name], false
	}
	imports := l.importTables[l.curModule]
	switch c := callee.(type) {
	case nir.Name:
		nm := c.ID
		if imp, ok := imports[nm]; ok && imp.kind == "sym" {
			if f := l.funcQual[imp.module+"::"+imp.symbol]; f != nil {
				return []*funcInfo{f}, false
			}
		}
		// In Ruby a bare call dispatches on self, so the enclosing class's own method is what
		// runs and a same-named top-level def — reachable only as Object's last-resort private
		// — must not capture it. Ruby keys every file to the one module "", so a top-level def
		// anywhere in the program (a spec's `klass = Class.new(X) do def nm…end end` stub)
		// sits in that flat namespace and, winning the module-level lookup below, silently
		// stole calls the class makes to its own private methods. Class first, module second.
		// Left in today's order for the languages that spell a bare call as a module function
		// (a Python or JavaScript method call is `self.nm` / `this.nm`, never bare `nm`).
		if moduleTech(l.curFile) == "ruby" && l.curClass != "" {
			if f := l.funcQual[l.curModule+"::"+l.curClass+"."+nm]; f != nil {
				return []*funcInfo{f}, false
			}
		}
		if f := l.funcQual[l.curModule+"::"+nm]; f != nil {
			return []*funcInfo{f}, false
		}
		// a bare call inside a class resolves to the enclosing class's own method (e.g. a
		// `private static String doSomething(...)` called as `doSomething(...)`). Without this
		// the call is unresolved and the conservative arg→result edge over-taints the result.
		if l.curClass != "" {
			if f := l.funcQual[l.curModule+"::"+l.curClass+"."+nm]; f != nil {
				// An ABSTRACT declaration has no body for the arguments to run through: they
				// were binding into a bodyless declaration's parameters, where nothing reads
				// them. What runs is an overriding body — the same family dispatch
				// resolveOnType gives a receiver typed to this class, reported reach-only for
				// the same reason it is there (the overrides' param and return nodes are
				// shared across call sites). With no override in the scan, stay unresolved so
				// the call keeps the conservative arg→result edge a bodyless declaration
				// cannot replace.
				if f.abstract {
					if derived := l.resolveDerivedMethods(l.curClass, nm); len(derived) > 0 {
						return derived, true
					}
					return nil, false
				}
				return []*funcInfo{f}, false
			}
		}
		// `new T(a)` — and, in languages that spell construction as a plain call, `T(a)` —
		// runs T's constructor. The callee names the CLASS, so no lookup keyed by the method
		// name can find that body; without this the arguments never reach it and a property
		// the constructor stores is not tainted by what was passed in.
		if cm, ok := l.classModule(nm, imports); ok {
			if qual := l.classCtors[cm+"::"+nm]; qual != "" {
				return l.funcOverloads[qual], false
			}
		}
		if f, ok := l.uniqueTechFuncInfo(l.funcShort[nm]); ok { // guarded fallback
			return []*funcInfo{f}, false
		}
		return nil, false
	case nir.Attr:
		// `new T().method()` — receiver is a constructor call; resolve T's method.
		baseExpr := c.Base
		if thru, ok := baseExpr.(nir.Thru); ok {
			baseExpr = thru.Inner
		}
		if call, ok := baseExpr.(nir.Call); ok {
			// The receiver is a call result: `new T().method()`, and equally
			// `registry.Service().method()` — the type it dispatches on is the type the
			// inner call evaluates to, resolved through exactly the routes a receiver held
			// in a local goes through. Only the constructor spelling used to be followed
			// here, so every other call-result receiver — the service-registry indirection
			// every Go web application writes — reached no route at all, not even the
			// unique-method-name fallback below.
			if t, ok := l.callResultClass(call, sc); ok {
				if targets, reachOnly, settled := l.resolveOnType(t, c.Attr); settled {
					return targets, reachOnly
				}
			}
			// and no further: a receiver whose type is unknown does NOT reach the
			// unique-method-name fallback the routes below give a receiver held in a local.
			// A name-keyed guess needs the receiver to be a project value to be worth making,
			// and a call result is most often a library's — `ESAPI.encoder().encodeForHTML(x)`
			// would resolve to the project's own encodeForHTML helper and route a library
			// call through a body that never runs. Measured: doing that costs four true
			// positives in the Java benchmark's trustbound category and gains none.
			return nil, false
		}
		if qual, ok := baseExpr.(nir.Attr); ok {
			// `pkg.Registry.method()` — the receiver is another package's variable, and what
			// it holds is that package's declaration to state.
			if mod, ok := qual.Base.(nir.Name); ok {
				if imp, ok := imports[mod.ID]; ok && imp.kind == "mod" {
					if t, ok := l.globalClass(imp.module, qual.Attr); ok {
						if targets, reachOnly, settled := l.resolveOnType(t, c.Attr); settled {
							return targets, reachOnly
						}
					}
				}
			}
			// `s.field.method()` on a declared struct field — Go's client-wrapper idiom
			// (`type APIClient struct { http *httpClient }`, then `s.http.get(...)`). The
			// struct declaration wrote the field's type down (classFields, the same table a
			// Java declared field fills), and structFieldOwner names the type that owns the
			// root: the enclosing method's receiver, or a local/parameter declared to that
			// type. That is a declaration rather than the inference the routes below guess
			// at, so it answers first — and it answers where the unique-method-name guess
			// cannot, because a name like `get` is declared on a second type in any program
			// large enough to wrap its HTTP client. The callee gains the ordinary resolved
			// edges, whose return attribution is the whole point of the wrapper: the wrapped
			// call's result must reach the wrapper's caller.
			if root, ok := qual.Base.(nir.Name); ok {
				if mod, typ, ok := l.structFieldOwner(root.ID, sc); ok {
					if ft := l.classFields[mod+"::"+typ][qual.Attr]; ft != "" {
						if cm, ok := l.classModule(ft, imports); ok {
							if targets, reachOnly, settled := l.resolveOnType([2]string{cm, ft}, c.Attr); settled {
								return targets, reachOnly
							}
						}
					}
				}
				// `Class.FIELD.method()` — the receiver roots at a CLASS NAME and reads one
				// of that class's declared fields: the singleton idiom
				// (`HttpArtifactFetcher.INSTANCE.fetch(u)`), the field inherited from a base
				// when the class named at the call site does not declare it itself
				// (`DerivedFetcher.INSTANCE` with INSTANCE on the fetcher base), which is how
				// Java resolves the name and what classFieldType walks. The field's declared
				// type is the class's own statement of what the receiver holds (classFields,
				// the same table the struct-field route above reads), so this is a
				// declaration the scan owns rather than a guess — which matters because the
				// root is neither a local the scope types nor the implicit receiver, so every
				// other route on a member receiver, including the project-value guess below,
				// refuses a class name by construction.
				if cm, ok := l.classModule(root.ID, imports); ok {
					if ft := l.classFieldType(cm, root.ID, qual.Attr); ft != "" {
						if fmod, ok := l.classModule(ft, imports); ok {
							if targets, reachOnly, settled := l.resolveOnType([2]string{fmod, ft}, c.Attr); settled {
								return targets, reachOnly
							}
						}
					}
				}
			}
			// `$this->model->list_items()` — a method invoked on a PROPERTY of a project
			// value. Nothing declares what the property holds (an untyped property is the
			// norm in PHP, and a framework that assigns the property from a loader declares
			// nothing anywhere), so no type route exists and the unique-method-name guess
			// is what puts a controller's call into its model on the flow — without it a
			// sink written in the model's own body is unreachable from the controller's
			// parameter. The receiver is the project's own
			// object, which is exactly the condition the receiver-in-a-local route below
			// takes its unique-method-name guess under, so take the same guess here.
			// Restricted to a chain rooted at a project value: a root that is an import or
			// a name nothing in scope holds names a library, and there the guess would run
			// a project body the program never runs (see the call-result case above).
			if l.receiverRootIsProjectValue(baseExpr, sc, imports) {
				if f, ok := l.uniqueTechFuncInfo(l.funcShort[c.Attr]); ok {
					return []*funcInfo{f}, false
				}
				// The name is declared more than once, so no single body is THE callee. When
				// those declarations are a method and its overrides, though, they are one
				// method dispatched over a hierarchy — a model base class and the models that
				// override it — and each is a possible runtime continuation. Report the family
				// reach-only, exactly as an interface-typed receiver's implementors are
				// reported: the args reach every body, so a sink written in any of them is
				// coverable, and nothing flows back, so bodies shared across call sites do not
				// merge their return taint into this one.
				if family := l.overrideFamily(c.Attr); len(family) > 0 {
					return family, true
				}
			}
			return nil, false
		}
		base, isName := baseExpr.(nir.Name)
		if !isName {
			return nil, false
		}
		obj, attr := base.ID, c.Attr
		if obj == "super" && l.curClass != "" {
			return l.resolveBaseMethods(l.curModule, l.curClass, attr), false
		}
		if imp, ok := imports[obj]; ok && imp.kind == "mod" { // module.func
			if f := l.funcQual[imp.module+"::"+attr]; f != nil {
				return []*funcInfo{f}, false
			}
		}
		if cm, ok := l.classModule(obj, imports); ok { // Class.method (static)
			if m := l.funcQual[cm+"::"+obj+"."+attr]; m != nil {
				return []*funcInfo{m}, false
			}
		}
		typ, hasReceiverType := sc.typ[obj]
		if !hasReceiverType { // a global of this module declared in another file, or later in this one
			typ, hasReceiverType = l.globalClass(l.curModule, obj)
		}
		if hasReceiverType { // instance/self method
			if targets, reachOnly, settled := l.resolveOnType(typ, attr); settled {
				return targets, reachOnly
			}
		}
		// Cross-file fallback: the receiver type is unresolved (common with dynamically-typed
		// `$this->getIp()` / `obj.helper()` where the helper lives in another file), but the
		// method name is UNIQUE across the whole program. Route through it so a tainted return
		// value connects to the call result — the canonical interprocedural-across-files miss.
		// The uniqueness guard avoids mis-resolving same-named methods on different types.
		if f, ok := l.uniqueTechFuncInfo(l.funcShort[c.Attr]); ok {
			return []*funcInfo{f}, false
		}
		// The one ambiguity that guard over-counts: a class declaring a CLASS-LEVEL method of
		// the name beside an INSTANCE one is two declarations of the name but one candidate for
		// a receiver that is not the class itself. See uniqueInstanceFuncInfo.
		if f, ok := l.uniqueInstanceFuncInfo(l.funcShort[c.Attr]); ok {
			return []*funcInfo{f}, false
		}
	}
	return nil, false
}

// resolveSelfReceiverTargets resolves a member call on the implicit receiver that every
// receiver-typed route and the unique-method-name fallback above left unresolved: the call
// site spells the receiver in the language's own spelling — PHP's `$this` — while the body
// scopes key its type under the language-independent "this" (see the FuncDef arm: the merged
// multi-language Program drops the per-language SelfName), so the typed route never ran; and
// the fallback refuses when the name is declared on a second unrelated class, the shape every
// framework's entity-plus-helper pair produces. For the implicit receiver there is still one
// answer at runtime — the receiver's own class — so the call resolves there, and reports it
// as ADDITIVE: the call site keeps every edge the unresolved call had. The arguments reach
// the resolved body and the return reaches the call result, but the call's own arguments
// also keep the conservative arg→result edge, so an in-body transform is an ADDED route and
// never a replacement — closing the resolution gap cannot take a flow, and therefore a
// finding, away. A declaration with no body of its own (an interface or abstract method) is
// the one exception: the typed route answers it reach-only, and so does this one — the
// implementors' param and return nodes are shared across call sites, so routing a shared
// return here would merge taint from other sites into this call result.
func (l *lowerer) resolveSelfReceiverTargets(callee nir.Expr, sc *scope) ([]*funcInfo, bool) {
	c, ok := callee.(nir.Attr)
	if !ok {
		return nil, false
	}
	baseExpr := c.Base
	if thru, ok := baseExpr.(nir.Thru); ok {
		baseExpr = thru.Inner
	}
	base, ok := baseExpr.(nir.Name)
	if !ok || base.ID == "super" || !isSelfNameID(base.ID, l.selfName) {
		return nil, false
	}
	if _, typed := sc.typ[base.ID]; typed {
		return nil, false // the receiver's own spelling carried its type; the typed route answered
	}
	typ, ok := sc.typ["this"]
	if !ok {
		return nil, false
	}
	if _, resolvable := l.uniqueTechFuncInfo(l.funcShort[c.Attr]); resolvable {
		return nil, false // the name-keyed fallback already resolves this call
	}
	targets, reachOnly, settled := l.resolveOnType(typ, c.Attr)
	if !settled {
		return nil, false
	}
	return targets, reachOnly
}

// maxNameKeyedCandidates bounds the work overrideFamily does for one call site. A short name
// shared by more declarations than this (`read`, `init`, `probe` across a kernel tree) names
// no dispatch family in any useful sense, and walking every declaration's subclasses at every
// call site is the dominant cost of lowering a large single-language tree.
const maxNameKeyedCandidates = 64

// overrideFamily returns the declarations of `attr` when they are ONE method dispatched over a
// class hierarchy: the declaration whose own overrides account for every other declaration of
// the name that has overrides. A same-named declaration with no overrides of its own is
// coincidence rather than dispatch — a library class's `list_items` beside a model base
// class's — so it neither joins the family nor vetoes it. Two unrelated hierarchies do veto:
// there the name genuinely dispatches two ways and the call is left unresolved.
func (l *lowerer) overrideFamily(attr string) []*funcInfo {
	// The answer depends only on the name and the technology asking, and every declaration
	// is registered before any body lowers, so it is computed once per pair rather than at
	// each call site.
	memoKey := l.moduleTech[l.curModule] + "\x00" + attr
	if fam, ok := l.overrideFamilies[memoKey]; ok {
		return fam
	}
	fam := l.computeOverrideFamily(attr)
	l.overrideFamilies[memoKey] = fam
	return fam
}

func (l *lowerer) computeOverrideFamily(attr string) []*funcInfo {
	cands := l.sameTechFuncInfos(l.funcShort[attr])
	if len(cands) < 2 || len(cands) > maxNameKeyedCandidates {
		return nil
	}
	var best []*funcInfo
	for _, c := range cands {
		if c == nil || c.cls == "" {
			continue
		}
		derived := l.resolveDerivedMethods(c.cls, attr)
		if len(derived) == 0 {
			continue // nothing overrides it: this declaration dispatches nowhere
		}
		if fam := dedupeFuncInfos(append([]*funcInfo{c}, derived...)); len(fam) > len(best) {
			best = fam
		}
	}
	if len(best) == 0 {
		return nil
	}
	inBest := map[*funcInfo]bool{}
	for _, f := range best {
		inBest[f] = true
	}
	for _, c := range cands {
		if c == nil || c.cls == "" || inBest[c] {
			continue
		}
		if len(l.resolveDerivedMethods(c.cls, attr)) > 0 {
			return nil // a second hierarchy the winner does not contain
		}
	}
	return best
}

// receiverRootIsProjectValue reports whether a property-access receiver chain roots at a
// value this project owns — the enclosing method's `this`, or a local or parameter the
// scope holds. `$this->model`, `$conn->handle` and `$rows[0]->row` all qualify; `pkg.Cfg`
// and a bare unknown global do not, because what they name is declared elsewhere.
//
// The scope is consulted before the import table, because a binding the scope holds is
// the language's own answer to which of the two the name means: a function's assignment
// or parameter shadows a module-level import for the whole function (`from helpers
// import audit` then `audit = Profile()`), and a package-level declaration shadows a
// Go import the same way. Reading the table first made the shadowed spelling name a
// library, which is how a handler-to-service call through that local stopped resolving.
func (l *lowerer) receiverRootIsProjectValue(e nir.Expr, sc *scope, imports map[string]importEntry) bool {
	for {
		switch v := e.(type) {
		case nir.Thru:
			e = v.Inner
		case nir.Attr:
			e = v.Base
		case nir.Index:
			e = v.Base
		case nir.Name:
			if sc.node[v.ID] != "" { // a local or parameter holds it
				return true
			}
			if _, isImport := imports[v.ID]; isImport {
				return false
			}
			// the implicit receiver, in the spellings `eval` maps onto the stable self node:
			// a scan's merged Program drops the per-language SelfName (see the FuncDef arm),
			// so `this` and PHP's `$this` are recognised by name rather than through it.
			return l.curClass != "" &&
				(v.ID == "this" || v.ID == "$this" || v.ID == l.selfName || v.ID == "$"+l.selfName)
		default:
			return false
		}
	}
}

// resolveOnType returns the targets of `attr` called on a receiver of the given type, and
// whether that type SETTLES the call — an unsettled call carries on to the name-keyed routes
// below, because a type that declares no such method says nothing about where it goes.
func (l *lowerer) resolveOnType(typ [2]string, attr string) (targets []*funcInfo, reachOnly, settled bool) {
	var out []*funcInfo
	if m := l.funcQual[typ[0]+"::"+typ[1]+"."+attr]; m != nil {
		if m.abstract {
			// interface/abstract method — never route through this empty body (which
			// would sink the taint). A receiver of an interface type holds some
			// implementing class, so the implementors' bodies are possible runtime
			// continuations: report them as reach-only targets (args flow in, the
			// call result keeps the unresolved conservative semantics at the call site)
			// so a sink inside an implementor body is coverable without merging the
			// implementors' shared return taint across call sites. With no
			// implementor in the scan, stay fully unresolved.
			if derived := l.resolveDerivedMethods(typ[1], attr); len(derived) > 0 {
				return derived, true, true
			}
			return nil, false, true
		}
		out = append(out, m)
	}
	out = append(out, l.resolveDerivedMethods(typ[1], attr)...)
	if len(out) > 0 {
		return dedupeFuncInfos(out), false, true
	}
	if bases := l.resolveBaseMethods(typ[0], typ[1], attr); len(bases) > 0 {
		return bases, false, true
	}
	return nil, false, false
}

// callResultClass is the class a call evaluates to: the constructed type when the callee is
// a constructor, otherwise the declared result type its targets agree on, resolved against
// the classes the scan defines. A declaration that states no result type, targets that
// disagree, and a type no module declares all leave the call untyped — the caller falls back
// to its name-keyed routes rather than guessing.
func (l *lowerer) callResultClass(call nir.Call, sc *scope) ([2]string, bool) {
	if t, ok := l.resolveCtor(call.Callee); ok {
		return t, true
	}
	name := ""
	targets, _ := l.resolveTargets(call.Callee, sc)
	for _, fi := range targets {
		if fi == nil || fi.retType == "" {
			continue
		}
		if name != "" && name != fi.retType {
			return [2]string{}, false
		}
		name = fi.retType
	}
	if name == "" {
		return [2]string{}, false
	}
	if pair, ok := l.resolveTypeName(name, l.importTables[l.curModule]); ok {
		return pair, true
	}
	return [2]string{}, false
}

func dedupeFuncInfos(in []*funcInfo) []*funcInfo {
	seen := map[*funcInfo]bool{}
	var out []*funcInfo
	for _, f := range in {
		if f == nil || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

func (l *lowerer) sameTechFuncInfos(in []*funcInfo) []*funcInfo {
	if len(in) == 0 {
		return nil
	}
	curTech := l.moduleTech[l.curModule]
	out := make([]*funcInfo, 0, len(in))
	for _, info := range in {
		if info == nil || compatibleTech(curTech, l.moduleTech[info.module]) {
			out = append(out, info)
		}
	}
	return out
}

// --- overloads ---------------------------------------------------------
//
// A name declared more than once at the same qualified key is an OVERLOAD SET. funcQual
// keys a declaration by "modkey::Class.method" with nothing about the signature in it, so
// it holds exactly one of them — the last registered — and every call to that name lands
// on that one whatever it passes. The set is kept beside it in funcOverloads so a body can
// be lowered against its own signature (see the nir.FuncDef arm of stmt) and a call site
// can name the declaration its own argument count names (selectOverloads).

// funcQualKey rebuilds the "modkey::qual" registration key of a declaration.
func funcQualKey(fi *funcInfo) string {
	if fi.cls != "" {
		return fi.module + "::" + fi.cls + "." + fi.name
	}
	return fi.module + "::" + fi.name
}

// hasParams reports whether fi's parameter list is exactly `params`.
func hasParams(fi *funcInfo, params []string) bool {
	if fi == nil || len(fi.paramNames) != len(params) {
		return false
	}
	for i, p := range fi.paramNames {
		if p != params[i] {
			return false
		}
	}
	return true
}

// overloadForSignature returns the declaration in `in` whose parameter list is exactly
// `params`, preferring the one declared in the file that mints `retID` — signature node ids
// are per-file, so that is what tells a local declaration from a same-named one in another
// file when a whole overload set is visible under one resolution key.
func overloadForSignature(in []*funcInfo, params []string, retID string) *funcInfo {
	var any *funcInfo
	for _, fi := range in {
		if !hasParams(fi, params) {
			continue
		}
		if fi.ret == retID {
			return fi
		}
		if any == nil {
			any = fi
		}
	}
	return any
}

// paramOffset is 1 when the callee declares its receiver as an explicit first parameter
// (Python/Go style `self`), so the call's own arguments start at param 1.
func (l *lowerer) paramOffset(fi *funcInfo, recvNode string) int {
	if recvNode != "" && fi.cls != "" && len(fi.paramNames) > 0 && fi.paramNames[0] == l.selfName {
		return 1
	}
	return 0
}

// callArity is how many arguments a call site has to pass to name this declaration: its
// declared parameters, less an explicit receiver parameter and less the JavaScript
// frontend's synthetic `arguments` parameter, neither of which is ever passed.
func (l *lowerer) callArity(fi *funcInfo, recvNode string) int {
	n := len(fi.paramNames) - l.paramOffset(fi, recvNode)
	if _, ok := fi.params[nir.JSArgumentsParam]; ok {
		n--
	}
	if _, ok := fi.params[nir.CVarargsParam]; ok {
		n--
	}
	return n
}

// selectOverloads re-points a resolved target at the declaration of its own name that this
// call site's argument count names. It only ever moves within one overload set, and only
// when the choice is forced: a name declared once is left alone, and so is a call whose
// argument count matches no declaration (a vararg or defaulted call) or more than one (two
// same-arity overloads, told apart by parameter TYPES, which resolution does not carry).
// Everything else keeps exactly the target it had.
func (l *lowerer) selectOverloads(targets []*funcInfo, argc int, recvNode string) []*funcInfo {
	cloned := false
	for i, t := range targets {
		if t == nil {
			continue
		}
		cands := l.funcOverloads[funcQualKey(t)]
		if len(cands) < 2 || l.callArity(t, recvNode) == argc {
			continue
		}
		var match *funcInfo
		for _, c := range cands {
			if c == nil || l.callArity(c, recvNode) != argc {
				continue
			}
			if match != nil {
				match = nil // two declarations at this arity — the argument count decides nothing
				break
			}
			match = c
		}
		if match == nil {
			continue
		}
		if !cloned { // resolveTargets can hand back a slice the lowerer keeps (funcShort)
			targets = append([]*funcInfo(nil), targets...)
			cloned = true
		}
		targets[i] = match
	}
	return targets
}

// receiverName returns the dotted name the call's RECEIVER was written as — "Repo" in
// `Repo.checkout(x)`, "Foo.Repo" in `Foo::Repo.checkout(x)`, which the Ruby frontend flattens to
// a dotted path. It reports false for a call with no receiver, and for a receiver that is not a
// name at all (a call result, a literal), which is never the class.
func receiverName(callee nir.Expr) (string, bool) {
	attr, ok := callee.(nir.Attr)
	if !ok {
		return "", false
	}
	var recv string
	switch base := attr.Base.(type) {
	case nir.Name:
		recv = base.ID
	case nir.Attr:
		recv = base.Path
		if recv == "" {
			recv = base.Attr
		}
	default:
		return "", false
	}
	if recv == "" {
		return "", false
	}
	return recv, true
}

// callNamesClassLevel reports whether this call site names the CLASS-LEVEL declaration of the
// method rather than the instance one. A receiver that is the class itself — the class constant,
// possibly namespaced (`Repo.checkout(x)`, `Foo::Repo.checkout(x)`) — names the class-level
// declaration. A call with NO receiver is the same question one level up: written inside a
// class-level body it names the class-level method, written inside an instance body the instance
// one. Every other receiver is an instance.
func callNamesClassLevel(callee nir.Expr, cls string, inStatic bool) bool {
	recv, ok := receiverName(callee)
	if !ok {
		return inStatic // bare call — the enclosing declaration's own kind decides
	}
	if i := strings.LastIndexByte(recv, '.'); i >= 0 {
		recv = recv[i+1:]
	}
	return recv == cls
}

// selectStaticOverloads re-points a resolved target at the declaration of its own name that
// this call site's RECEIVER names. A class may declare a class-level method and an instance
// method with the same name (Ruby's `class << self` / `def self.x` beside a plain `def x`),
// and those are two different methods with two different bodies. Resolution keys both on
// "Class.name" and keeps the last, and selectOverloads only tells declarations apart by
// argument count, so a same-arity pair leaves the earlier body with no edge from any call
// site at all — the taint into it is dropped.
//
// `Repo.checkout(url)` names the class-level one, anything else the instance one; see
// callNamesClassLevel, which also answers it for a call with no receiver. The move is made only
// when it is forced: exactly one declaration of the wanted kind, or — if several — exactly one of
// those at this call's arity. An overload set that is all one kind, which is every set in every
// language whose frontend does not set the flag, is left exactly as it was.
func (l *lowerer) selectStaticOverloads(targets []*funcInfo, callee nir.Expr, argc int, recvNode string) []*funcInfo {
	cloned := false
	for i, t := range targets {
		if t == nil || t.cls == "" {
			continue
		}
		cands := l.funcOverloads[funcQualKey(t)]
		if len(cands) < 2 {
			continue
		}
		wantStatic := callNamesClassLevel(callee, t.cls, l.curStatic)
		if t.static == wantStatic {
			continue // resolution already landed on a declaration of the right kind
		}
		var kind []*funcInfo
		for _, c := range cands {
			if c != nil && c.static == wantStatic {
				kind = append(kind, c)
			}
		}
		match := soleFuncInfo(kind)
		if match == nil {
			var byArity []*funcInfo
			for _, c := range kind {
				if l.callArity(c, recvNode) == argc {
					byArity = append(byArity, c)
				}
			}
			match = soleFuncInfo(byArity)
		}
		if match == nil {
			continue
		}
		if !cloned { // resolveTargets can hand back a slice the lowerer keeps (funcShort)
			targets = append([]*funcInfo(nil), targets...)
			cloned = true
		}
		targets[i] = match
	}
	return targets
}

// soleFuncInfo returns the only element of `in`, or nil when there is not exactly one.
func soleFuncInfo(in []*funcInfo) *funcInfo {
	if len(in) == 1 {
		return in[0]
	}
	return nil
}

// uniqueTechFuncInfo returns the single tech-compatible info in `in`, if exactly
// one exists. It short-circuits at the second match, so a short name shared by
// thousands of definitions (e.g. `read`/`init`/`probe` across the kernel) costs
// O(1) instead of allocating and scanning the whole slice — the dominant cost of
// lowering a large single-language tree, where the guarded fallback callers below
// only ever use the result when it is unambiguous.
func (l *lowerer) uniqueTechFuncInfo(in []*funcInfo) (*funcInfo, bool) {
	if len(in) == 0 {
		return nil, false
	}
	curTech := l.moduleTech[l.curModule]
	var found *funcInfo
	for _, info := range in {
		if info != nil && !compatibleTech(curTech, l.moduleTech[info.module]) {
			continue
		}
		if found != nil {
			return nil, false // ambiguous — second compatible match
		}
		found = info
	}
	return found, found != nil
}

// uniqueInstanceFuncInfo is uniqueTechFuncInfo over the INSTANCE declarations only: a
// class-level declaration of the name (`def self.x`, `class << self`) is not a candidate for a
// member call whose receiver is not the class itself, which is the one call shape that asks —
// every route that could have named the class has already failed by then (see callNamesClassLevel:
// "every other receiver is an instance"). So a name that is unique among instance methods is not
// made ambiguous by a class-level method of it, whether that one sits in the same class or —
// the shape a Struct block produces, where the instance half is attributed to the enclosing
// module — in another. The uniqueness guard itself is unchanged: a second INSTANCE declaration
// of the name, on any class, still refuses.
func (l *lowerer) uniqueInstanceFuncInfo(in []*funcInfo) (*funcInfo, bool) {
	if len(in) == 0 {
		return nil, false
	}
	curTech := l.moduleTech[l.curModule]
	var found *funcInfo
	for _, info := range in {
		if info == nil || info.static || !compatibleTech(curTech, l.moduleTech[info.module]) {
			continue
		}
		if found != nil {
			return nil, false // ambiguous — second compatible instance declaration
		}
		found = info
	}
	return found, found != nil
}

func (l *lowerer) resolveDerivedMethods(class, method string) []*funcInfo {
	var out []*funcInfo
	seenClass := map[string]bool{}
	var walk func(string)
	walk = func(parentClass string) {
		for _, qual := range l.derivedChildren[shortClassName(parentClass)] {
			if seenClass[qual] {
				continue
			}
			childMod, childClass, ok := splitClassQual(qual)
			if !ok {
				continue
			}
			seenClass[qual] = true
			if f := l.funcQual[childMod+"::"+childClass+"."+method]; f != nil {
				out = append(out, f)
			}
			walk(childClass)
		}
	}
	walk(class)
	return dedupeFuncInfos(out)
}

func (l *lowerer) effectiveParamEntries(info *funcInfo) []nir.ParamEntry {
	if info == nil {
		return nil
	}
	out := append([]nir.ParamEntry{}, info.paramEntries...)
	if info.cls == "" {
		return out
	}
	seen := map[string]bool{}
	for _, pe := range out {
		seen[paramEntryKey(pe)] = true
	}
	for _, base := range l.classBaseNames[info.module+"::"+info.cls] {
		for _, baseInfo := range l.baseMethodInfos(info.module, base, info.name) {
			if baseInfo == nil || !baseInfo.abstract || len(baseInfo.paramNames) != len(info.paramNames) {
				continue
			}
			for _, pe := range baseInfo.paramEntries {
				inherited, ok := remapParamEntry(pe, baseInfo.paramNames, info.paramNames)
				if !ok {
					continue
				}
				key := paramEntryKey(inherited)
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, inherited)
			}
		}
	}
	return out
}

func (l *lowerer) baseMethodInfos(modkey, base, method string) []*funcInfo {
	var out []*funcInfo
	if f := l.funcQual[modkey+"::"+base+"."+method]; f != nil {
		out = append(out, f)
	}
	if mods := l.classDefs[base]; len(mods) == 1 {
		for bm := range mods {
			if f := l.funcQual[bm+"::"+base+"."+method]; f != nil {
				out = append(out, f)
			}
		}
	}
	return dedupeFuncInfos(out)
}

func remapParamEntry(pe nir.ParamEntry, fromNames, toNames []string) (nir.ParamEntry, bool) {
	idx := -1
	for i, name := range fromNames {
		if name == pe.Param {
			idx = i
			break
		}
	}
	if idx < 0 || idx >= len(toNames) {
		return nir.ParamEntry{}, false
	}
	param := toNames[idx]
	tokens := append([]string{}, pe.Tokens...)
	for i, tok := range tokens {
		if strings.HasPrefix(tok, "param_name:") {
			tokens[i] = "param_name:" + param
		}
	}
	return nir.ParamEntry{Param: param, Tokens: tokens}, true
}

func paramEntryKey(pe nir.ParamEntry) string {
	return pe.Param + "\x00" + strings.Join(pe.Tokens, "\x00")
}

func splitClassQual(qual string) (modkey, class string, ok bool) {
	i := strings.LastIndex(qual, "::")
	if i < 0 {
		return "", "", false
	}
	return qual[:i], qual[i+2:], true
}

// maxInheritedLookupDepth bounds how far up a base chain resolveBaseMethods walks, the same
// bound fieldCtorType applies to an inherited field.
const maxInheritedLookupDepth = 8

// resolveBaseMethods returns the declarations of `method` that a call on `class` inherits from
// its base classes. The walk is transitive: a method declared only on a grandparent is still
// the body a call on the subclass runs, and stopping at the first level left those calls to
// the name-keyed fallbacks -- which an ambiguous short name (the same method declared on the
// base and on an unrelated class, as a framework's entity and validation classes both declare
// setValues) does not resolve. Each branch stops at the nearest declaration: a base that
// declares `method` shadows whatever a higher ancestor declares, so that ancestor's body is
// not a possible runtime continuation. Cycle-safe.
func (l *lowerer) resolveBaseMethods(modkey, class, method string) []*funcInfo {
	var out []*funcInfo
	seen := map[*funcInfo]bool{}
	add := func(fi *funcInfo) {
		if fi == nil || fi.abstract || seen[fi] {
			return
		}
		seen[fi] = true
		out = append(out, fi)
	}
	visited := map[string]bool{}
	var walk func(modkey, class string, depth int)
	walk = func(modkey, class string, depth int) {
		qual := modkey + "::" + class
		if visited[qual] || depth >= maxInheritedLookupDepth {
			return
		}
		visited[qual] = true
		for _, base := range l.classBaseNames[qual] {
			baseMod := modkey
			if !l.classQual[modkey+"::"+base] {
				mods := l.classDefs[base]
				if len(mods) != 1 {
					continue // base unknown or ambiguous by short name: nowhere to walk
				}
				for bm := range mods {
					baseMod = bm
				}
			}
			if f := l.funcQual[baseMod+"::"+base+"."+method]; f != nil {
				add(f)
				continue // this base declares it: it shadows its own ancestors
			}
			walk(baseMod, base, depth+1)
		}
	}
	walk(modkey, class, 0)
	return out
}

// classFieldType is the declared type of one class field, as the class that DECLARES it
// wrote it down. A field need not be declared on the class the call site spells: Java
// resolves `Derived.FIELD` through the hierarchy, so a static singleton a base declares is
// the subclass's to name (`DerivedFetcher.INSTANCE.fetch(u)` with INSTANCE on the fetcher
// base). The walk is resolveBaseMethods' — nearest declaration first, so a base declaring
// the field shadows whatever a higher ancestor declares, cycle-safe, cross-module by short
// name — applied to classFields, the declaration table, rather than to methods.
func (l *lowerer) classFieldType(modkey, cls, fld string) string {
	if cls == "" || fld == "" {
		return ""
	}
	visited := map[string]bool{}
	var walk func(modkey, cls string, depth int) string
	walk = func(modkey, cls string, depth int) string {
		qual := modkey + "::" + cls
		if visited[qual] || depth >= maxInheritedLookupDepth {
			return ""
		}
		visited[qual] = true
		if t := l.classFields[qual][fld]; t != "" {
			return t
		}
		for _, base := range l.classBaseNames[qual] {
			baseMod := modkey
			if !l.classQual[modkey+"::"+base] {
				mods := l.classDefs[base]
				if len(mods) != 1 {
					continue // base unknown or ambiguous by short name: nowhere to walk
				}
				for bm := range mods {
					baseMod = bm
				}
			}
			if t := walk(baseMod, base, depth+1); t != "" {
				return t
			}
		}
		return ""
	}
	return walk(modkey, cls, 0)
}

// classModule returns the module key a class name resolves to (ok=false if it
// is not a known class). "" is a valid module key (e.g. Ruby global namespace).
func (l *lowerer) classModule(name string, imports map[string]importEntry) (string, bool) {
	if l.classQual[l.curModule+"::"+name] {
		return l.curModule, true
	}
	if imp, ok := imports[name]; ok && imp.kind == "sym" && l.classQual[imp.module+"::"+imp.symbol] {
		return imp.module, true
	}
	// Cross-module fallback: a class referenced without an import (e.g. Java
	// same-package classes). Only when EXACTLY ONE module defines that name, to
	// avoid wrongly linking same-named classes in unrelated files.
	if mods := l.classDefs[name]; len(mods) == 1 {
		for m := range mods {
			return m, true
		}
	}
	return "", false
}

// resolveTypeName resolves a DECLARED type name to the module that declares the
// class and the class's own (short) name. A name spelled with its package
// qualifier -- Go's `repository.Repository`, how every imported type is declared --
// resolves by splitting the qualifier off and routing it through the import
// table, the same way resolveCtor resolves a qualified constructor call. The
// short name is what every downstream key uses (funcQual's "mod::Class.method",
// the derived-children walk, struct field slots), so a dotted name that resolved
// to no class left its variable untyped and every method call on it unresolved
// ("callee not traced"). A dotted name no import declares resolves to nothing --
// it can never be a class's own name -- and an undotted name keeps classModule's
// routes untouched.
func (l *lowerer) resolveTypeName(name string, imports map[string]importEntry) ([2]string, bool) {
	if i := strings.LastIndexByte(name, '.'); i > 0 && i < len(name)-1 {
		imp, ok := imports[name[:i]]
		if !ok || imp.kind != "mod" {
			return [2]string{}, false
		}
		short := name[i+1:]
		if l.classQual[imp.module+"::"+short] {
			return [2]string{imp.module, short}, true
		}
		return [2]string{}, false
	}
	if cm, ok := l.classModule(name, imports); ok {
		return [2]string{cm, name}, true
	}
	return [2]string{}, false
}

func (l *lowerer) resolveCtor(callee nir.Expr) ([2]string, bool) {
	imports := l.importTables[l.curModule]
	switch c := callee.(type) {
	case nir.Name:
		if cm, ok := l.classModule(c.ID, imports); ok {
			return [2]string{cm, c.ID}, true
		}
	case nir.Attr:
		if base, ok := c.Base.(nir.Name); ok {
			if imp, ok := imports[base.ID]; ok && imp.kind == "mod" && l.classQual[imp.module+"::"+c.Attr] {
				return [2]string{imp.module, c.Attr}, true
			}
		}
		// qualified dotted constructor `pkg.mod.ClassName(...)` (a nested attribute, so the
		// base isn't a simple module Name) — resolve by the class name (the last segment)
		// when exactly one module defines it.
		if cm, ok := l.classModule(c.Attr, imports); ok {
			return [2]string{cm, c.Attr}, true
		}
	}
	return [2]string{}, false
}
