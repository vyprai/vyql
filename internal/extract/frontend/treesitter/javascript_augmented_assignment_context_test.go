package treesitter_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
)

// The two revisions of nanoid's draw differ only in how the count reaches the
// pool: `fillPool(size)` hands the caller's value on as it arrived, while
// `fillPool((size -= 0))` collapses it to one numeric read first. An augmented
// assignment is a distinct node kind from a plain assignment in the JavaScript
// grammar, so the context walker's assignment arm never sees one -- and the
// taint path is identical either way. The operator an augmented assignment
// carries is the one fact that separates the revisions, so the walker records
// it verbatim, in its own family: which spellings count as a reduction is a
// judgement for definitions, not for the frontend.
const jsPoolCountPreamble = `
let crypto = require('crypto')
const POOL_SIZE_MULTIPLIER = 128
let pool, poolOffset
let fillPool = bytes => {
  if (!pool || pool.length < bytes) {
    pool = Buffer.allocUnsafe(bytes * POOL_SIZE_MULTIPLIER)
    crypto.randomFillSync(pool)
    poolOffset = 0
  } else if (poolOffset + bytes > pool.length) {
    crypto.randomFillSync(pool)
    poolOffset = 0
  }
  poolOffset += bytes
}
let random = bytes => {
  fillPool(bytes)
  return pool.subarray(poolOffset - bytes, poolOffset)
}
`

func TestJavaScriptAugmentedAssignmentContextToken(t *testing.T) {
	dir := t.TempDir()
	bare := filepath.Join(dir, "bare.js")
	coerced := filepath.Join(dir, "coerced.js")
	if err := os.WriteFile(bare, []byte(jsPoolCountPreamble+`
let nanoid = (size = 21) => {
  fillPool(size)
  let id = ''
  for (let i = poolOffset - size; i < poolOffset; i++) {
    id += urlAlphabet[pool[i] & 63]
  }
  return id
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coerced, []byte(jsPoolCountPreamble+`
let nanoid = (size = 21) => {
  fillPool((size -= 0))
  let id = ''
  for (let i = poolOffset - size; i < poolOffset; i++) {
    id += urlAlphabet[pool[i] & 63]
  }
  return id
}
let sizedDraw = (bytes = 16) => {
  fillPool((bytes -= 0))
  return pool.subarray(poolOffset - bytes, poolOffset)
}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	prog, err := treesitter.ExtractJavaScript([]string{bare, coerced}, dir)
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
	moduleTokens := map[string]string{}
	functionTokens := map[string]string{}
	for _, n := range nodes {
		if n.Type != "code.Call" {
			continue
		}
		switch n.Prop("callee_path") {
		case "analysis.module.context":
			if strings.Contains(n.Prop("loc"), "bare.js") {
				moduleTokens["bare"] = n.Prop("str_args")
			} else {
				moduleTokens["coerced"] = n.Prop("str_args")
			}
		case "analysis.function.context":
			if name, ok := jsContextFunctionNames(n.Prop("str_args")); ok {
				key := "bare:" + name
				if strings.Contains(n.Prop("loc"), "coerced.js") {
					key = "coerced:" + name
				}
				functionTokens[key] = n.Prop("str_args")
			}
		}
	}
	for _, file := range []string{"bare", "coerced"} {
		if moduleTokens[file] == "" {
			t.Fatalf("module context for %s.js missing; nodes=%#v", file, nodes)
		}
	}
	// Both revisions advance the pool offset with an ordinary augmented
	// assignment, so both name it; the coercion of the count is what only the
	// fixed revision carries.
	for _, file := range []string{"bare", "coerced"} {
		if !strings.Contains(moduleTokens[file], "augassign:poolOffset+=bytes") {
			t.Fatalf("%s.js module context missing augassign:poolOffset+=bytes; tokens=%q", file, moduleTokens[file])
		}
	}
	if strings.Contains(moduleTokens["bare"], "augassign:size") || strings.Contains(moduleTokens["bare"], "augassign:bytes") {
		t.Fatalf("bare revision names a coercion it does not perform; tokens=%q", moduleTokens["bare"])
	}
	for _, want := range []string{"augassign:size-=0", "augassign:bytes-=0"} {
		if !strings.Contains(moduleTokens["coerced"], want) {
			t.Fatalf("coerced revision module context missing %s; tokens=%q", want, moduleTokens["coerced"])
		}
	}
	if !strings.Contains(functionTokens["coerced:nanoid"], "augassign:size-=0") {
		t.Fatalf("coerced nanoid function context missing augassign:size-=0; tokens=%q", functionTokens["coerced:nanoid"])
	}
	if !strings.Contains(functionTokens["coerced:sizedDraw"], "augassign:bytes-=0") {
		t.Fatalf("coerced sizedDraw function context missing augassign:bytes-=0; tokens=%q", functionTokens["coerced:sizedDraw"])
	}
	if strings.Contains(functionTokens["bare:nanoid"], "augassign:size") {
		t.Fatalf("bare nanoid context names a coercion it does not perform; tokens=%q", functionTokens["bare:nanoid"])
	}
	if _, ok := functionTokens["bare:nanoid"]; !ok {
		t.Fatalf("bare nanoid function context missing; collected=%#v", functionTokens)
	}
}

// TypeScript shares the grammar's augmented_assignment_expression, so the same
// walker records the same token for a typed draw.
func TestTypeScriptAugmentedAssignmentContextToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "draw.ts")
	if err := os.WriteFile(path, []byte(`
let pool: Buffer, poolOffset: number
let fillPool = (bytes: number): void => {
  poolOffset += bytes
}
let nanoid = (size: number = 21): string => {
  fillPool((size -= 0))
  return pool.subarray(poolOffset - size, poolOffset).toString('utf8')
}
`), 0o600); err != nil {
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
		if strings.Contains(tokens, "name=nanoid") {
			if !strings.Contains(tokens, "augassign:size-=0") {
				t.Fatalf("typescript nanoid context missing augassign:size-=0; tokens=%q", tokens)
			}
			return
		}
	}
	t.Fatalf("typescript nanoid function context missing; nodes=%#v", nodes)
}

// jsContextFunctionNames reads the name a function context was collected for
// from its leading lang/name token (`lang=javascript\x00name=nanoid`).
func jsContextFunctionNames(tokens string) (string, bool) {
	for _, tok := range strings.Split(tokens, "\x00") {
		if name, ok := strings.CutPrefix(tok, "name="); ok && name != "" && name != "<lambda>" {
			return name, true
		}
	}
	return "", false
}
