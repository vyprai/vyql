package sca

import (
	"os"
	"path/filepath"
	"strings"
)

// A project is not only a consumer of packages; it is also a package. The tree being
// scanned is frequently the affected release itself — certifi's own clone is certifi —
// and a distribution declares no dependency on itself, so the identity it declares
// about itself has to reach the graph separately from the manifests that carry its
// dependencies. The readers here supply that half.

// ParseSetupPySelf reads the identity a Python distribution declares about itself in
// setup.py: the name and version handed to setup(). A version the call states as a
// literal is read straight from it; one it names a symbol for is resolved where
// setuptools documents a release being single-sourced from — a literal assignment in
// the same file, or the __version__ literal in the distribution's own package module
// beside it.
//
// A version that is stated none of those ways yields no Dep at all: emitting "*" would
// turn an unread release into an unpinned range, which every min_safe advisory matches.
func ParseSetupPySelf(path, content string) []Dep {
	body, ok := setupCallBody(content)
	if !ok {
		return nil
	}
	name, _ := setupKeywordArg(body, "name")
	// The distribution's own package directory is named by the distribution name,
	// which is one path element; a "name" carrying a separator is not a name.
	if name == "" || strings.ContainsAny(name, `/\`) {
		return nil
	}
	version, computedFrom := setupKeywordArg(body, "version")
	if version == "" && computedFrom != "" {
		// setup.py names a symbol rather than stating a release, which is the
		// single-sourcing setuptools documents: read it where the release lives.
		version = assignedLiteral(content, computedFrom)
		if version == "" {
			version = packageModuleVersion(filepath.Dir(path), name)
		}
	}
	if version == "" {
		return nil
	}
	return []Dep{{NormalizePackageName(name), version}}
}

// setupCallBody returns the argument list of the setup(...) call. Scoping the read to
// it keeps the module-level names a project computes its version with — VERSION,
// version_regex — out of a scan that is only asking what the call declares.
func setupCallBody(content string) (string, bool) {
	const key = "setup"
	for off := 0; off < len(content); {
		i := strings.Index(content[off:], key)
		if i < 0 {
			return "", false
		}
		i += off
		off = i + len(key)
		// the "setup" inside setuptools is not the call, and neither is a bare
		// reference to the function
		if !identifierBoundary(content, i, off) {
			continue
		}
		j := skipSpace(content, off)
		if j >= len(content) || content[j] != '(' {
			continue
		}
		body, _, ok := balancedLiteralBody(content, j)
		return body, ok
	}
	return "", false
}

// setupKeywordArg reads one `key = value` argument from a setup(...) argument list.
// The value is either a quoted literal (returned as literal) or the bare name the
// value is computed from (returned as symbol); anything else a Python expression can
// spell is neither, because the file does not state it.
func setupKeywordArg(body, key string) (literal, symbol string) {
	for off := 0; off < len(body); {
		i := strings.Index(body[off:], key)
		if i < 0 {
			return "", ""
		}
		i += off
		off = i + len(key)
		// long_description and package_name are not the name, and neither is the word
		// "name" inside a description string: a keyword argument follows the '(' that
		// opens the call or a ',' separating it from the one before it.
		if !identifierBoundary(body, i, off) || !opensArgument(body, i) {
			continue
		}
		j := skipSpace(body, off)
		if j >= len(body) || body[j] != '=' || comparisonOperator(body, j) {
			continue
		}
		j = skipSpace(body, j+1)
		if j >= len(body) {
			return "", ""
		}
		if quote := body[j]; quote == '\'' || quote == '"' {
			literals := quotedLiterals(body[j:])
			if len(literals) == 0 {
				return "", ""
			}
			return literals[0], ""
		}
		end := j
		for end < len(body) && isNameByte(body[end]) {
			end++
		}
		if end == j {
			return "", ""
		}
		return "", body[j:end]
	}
	return "", ""
}

// opensArgument reports whether the identifier ending at s[i] is preceded by the
// delimiter that starts a call argument, so a word inside a value's own text cannot
// pose as one. Index 0 is the first character of the argument list, which the '('
// that was cut off to make it used to precede.
func opensArgument(s string, i int) bool {
	for i > 0 {
		switch c := s[i-1]; c {
		case ' ', '\t', '\r', '\n':
			i--
			continue
		case '(', ',':
			return true
		}
		return false
	}
	return true
}

// assignedLiteral reads `symbol = "literal"` from the same file, which is where a
// setup.py that hands a name to setup() states the release it builds. The symbol has
// to open the line: an occurrence inside another statement's text is not an
// assignment to it.
func assignedLiteral(content, symbol string) string {
	for _, raw := range strings.Split(content, "\n") {
		i := strings.Index(raw, symbol)
		if i < 0 || strings.TrimSpace(raw[:i]) != "" {
			continue
		}
		j := skipSpace(raw, i+len(symbol))
		if j >= len(raw) || raw[j] != '=' || comparisonOperator(raw, j) {
			continue
		}
		if literals := quotedLiterals(raw[j:]); len(literals) > 0 {
			return literals[0]
		}
	}
	return ""
}

// packageModuleVersion reads the __version__ a distribution's own package declares in
// its __init__.py, the module a setup.py without a literal version single-sources the
// release from. Only a literal is a version the reader can report.
func packageModuleVersion(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name, "__init__.py"))
	if err != nil {
		return ""
	}
	const versionAttr = "__version__"
	for _, raw := range strings.Split(string(b), "\n") {
		i := strings.Index(raw, versionAttr)
		// __version_info__ is a tuple rather than the release string, and an
		// occurrence inside another statement's text is not this module's version
		if i < 0 || strings.TrimSpace(raw[:i]) != "" || !identifierBoundary(raw, i, i+len(versionAttr)) {
			continue
		}
		j := skipSpace(raw, i+len(versionAttr))
		if j >= len(raw) || raw[j] != '=' || comparisonOperator(raw, j) {
			continue
		}
		if literals := quotedLiterals(raw[j:]); len(literals) > 0 {
			return literals[0]
		}
	}
	return ""
}

// comparisonOperator reports whether the '=' at s[i] is part of a comparison or an
// augmented assignment rather than a plain one.
func comparisonOperator(s string, i int) bool {
	return i+1 < len(s) && strings.IndexByte("=<>!~", s[i+1]) >= 0
}

func isNameByte(b byte) bool {
	return b == '_' || b == '.' || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9')
}
