module github.com/vyprai/vyql

go 1.26.6

// The go directive is the floor a toolchain has to clear to build the module,
// and the toolchain line is the one to select when nothing pins one. The
// standard-library advisory fixes govulncheck is held to live in the toolchain
// rather than in the directive, so 1.26.11 rides the toolchain line: CI gets a
// Go the advisories are fixed in, and an older toolchain that cannot download
// another still builds the module.
toolchain go1.26.11

// A published version cannot be removed from the module proxy, only retracted:
// proxy.golang.org has it cached and sum.golang.org has recorded its hash, both
// permanently. Retracting stops the toolchain selecting it and carries the
// reason to anyone who pinned it.
// `go install` produces a binary that cannot locate its data directory: it
// lands in GOBIN alone, and that version does not look in the module cache.
// Follow with `vyql update -yes`, or use install.sh / a release archive.
retract v0.1.0

require (
	github.com/bmatcuk/doublestar/v4 v4.10.1
	github.com/dgraph-io/badger/v4 v4.9.6
	github.com/tree-sitter-grammars/tree-sitter-kotlin v1.1.0
	github.com/tree-sitter-grammars/tree-sitter-lua v0.5.0
	github.com/tree-sitter/go-tree-sitter v0.25.0
	github.com/tree-sitter/tree-sitter-bash v0.25.1
	github.com/tree-sitter/tree-sitter-c v0.24.2
	github.com/tree-sitter/tree-sitter-c-sharp v0.24.0
	github.com/tree-sitter/tree-sitter-cpp v0.23.4
	github.com/tree-sitter/tree-sitter-haskell v0.23.1
	github.com/tree-sitter/tree-sitter-java v0.23.5
	github.com/tree-sitter/tree-sitter-javascript v0.25.0
	github.com/tree-sitter/tree-sitter-php v0.25.2
	github.com/tree-sitter/tree-sitter-python v0.25.0
	github.com/tree-sitter/tree-sitter-ruby v0.23.1
	github.com/tree-sitter/tree-sitter-rust v0.24.2
	github.com/tree-sitter/tree-sitter-scala v0.26.14
	github.com/tree-sitter/tree-sitter-typescript v0.23.2
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dgraph-io/ristretto/v2 v2.2.0 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/google/flatbuffers v25.2.10+incompatible // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/mattn/go-pointer v0.0.1 // indirect
	go.opentelemetry.io/auto/sdk v1.2.1 // indirect
	go.opentelemetry.io/otel v1.47.0 // indirect
	go.opentelemetry.io/otel/log v1.47.0 // indirect
	go.opentelemetry.io/otel/metric v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
	google.golang.org/protobuf v1.36.7 // indirect
)

// Upstream renamed the repository to tree-sitter-grammars/tree-sitter-haskell
// without renaming the module, and has tagged nothing since v0.23.1. That tag
// carries a parser generated for language ABI 14, and its external scanner
// corrupts the heap (a malloc abort, which takes the scan with it) under the
// ABI 15 runtime go-tree-sitter v0.25.0 ships. The rename's HEAD is generated
// for ABI 15 and parses broken source without it, so the replacement follows
// the rename to that commit. When upstream tags again, replace the version on
// both sides and drop this comment.
replace github.com/tree-sitter/tree-sitter-haskell => github.com/tree-sitter-grammars/tree-sitter-haskell v0.0.0-20260612044253-98aedbd2d694
