package sca

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/usg"
)

// manifestParsers maps a dependency-manifest pattern to its ecosystem and reader.
// A pattern is a basename, unless it starts with "*": the remainder is then a
// filename suffix, for manifests named after the package they describe — a gem's
// gemspec is netaddr.gemspec, so no basename could name it.
//
// self, where it is set, reads the identity the manifest declares about the project
// itself rather than about what it depends on. A package declares no dependency on
// itself, so without it a repository that IS the affected release produces no sbom
// node an advisory for that package could match.
var manifestParsers = []struct {
	pattern string
	eco     string
	parse   func(string) []Dep
	self    func(path, content string) []Dep
}{
	{"requirements.txt", "pypi", ParseRequirements, nil},
	{"setup.py", "pypi", ParseSetupPy, ParseSetupPySelf},
	{"setup.cfg", "pypi", ParseSetupCfg, nil},
	{"package.json", "npm", ParsePackageJSON, nil},
	{".npmrc", "npm", ParseNpmrc, nil},
	{"composer.lock", "php", ParseComposerLock, nil},
	{"go.mod", "go", ParseGoMod, nil},
	{"pom.xml", "maven", ParsePomXML, nil},
	{"cargo.lock", "git", ParseCargoLockGit, nil},
	{"*.gemspec", "rubygems", ParseGemspec, nil},
}

// Apply discovers dependency manifests under the scanned paths, adds SBOM nodes to the graph,
// then runs the package reputation pipeline per ecosystem and links reachability.
//
// This lived in package main while every manifest reader it dispatches to lived here, so adding
// an ecosystem meant editing the CLI and the table could not be exercised without it.
func Apply(g usg.Store, paths []string) {
	ecos := map[string]bool{}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		root := scanRootFor(p, info)
		entries := entriesForSCAPath(p, info)
		for _, mp := range manifestParsers {
			for _, f := range manifestFiles(entries, mp.pattern) {
				b, err := os.ReadFile(f)
				if err != nil {
					continue
				}
				deps := mp.parse(string(b))
				if mp.self != nil {
					deps = append(deps, mp.self(f, string(b))...)
				}
				if len(deps) == 0 {
					continue
				}
				if BuildSBOM(g, mp.eco, deps, relFrom(p, f)) == nil {
					ecos[mp.eco] = true
				}
			}
		}
		for _, root := range scaRoots(p, info) {
			gm := filepath.Join(root, ".gitmodules")
			b, err := os.ReadFile(gm)
			if err != nil {
				continue
			}
			deps := ParseGitmodules(string(b), gitSubmoduleCommits(root))
			if len(deps) == 0 {
				continue
			}
			if BuildSBOM(g, "git", deps, relFrom(root, gm)) == nil {
				ecos["git"] = true
			}
		}
		for _, f := range vendoredJSFiles(entries) {
			loc := relFrom(root, f)
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			deps := ParseVendoredJS(f, string(b))
			if len(deps) == 0 {
				continue
			}
			if BuildSBOM(g, "npm", deps, loc) == nil {
				ecos["npm"] = true
			}
		}
		for _, f := range bomJSONFiles(entries) {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			_ = ApplyBOMJSON(g, b, relFrom(root, f), ecos)
		}
	}
	if len(ecos) == 0 {
		return
	}
	_ = LinkReachability(g)
	for eco := range ecos {
		_, _, _, _ = Analyze(g, eco)
		_, _ = AnalyzePQC(g, eco)
	}
}

func entriesForSCAPath(p string, info os.FileInfo) []treesitter.Entry {
	if info.IsDir() {
		return treesitter.ListAllFiles(p)
	}
	return []treesitter.Entry{{
		Path: p,
		Ext:  strings.ToLower(filepath.Ext(p)),
		Base: strings.ToLower(filepath.Base(p)),
	}}
}

func filesWithBase(entries []treesitter.Entry, base string) []string {
	base = strings.ToLower(base)
	var out []string
	for _, e := range entries {
		if e.Base == base {
			out = append(out, e.Path)
		}
	}
	return out
}

// manifestFiles returns the entries a manifest pattern names: an exact basename,
// or a "*suffix" pattern for manifests whose name varies with the package.
func manifestFiles(entries []treesitter.Entry, pattern string) []string {
	if suffix, ok := strings.CutPrefix(strings.ToLower(pattern), "*"); ok {
		var out []string
		for _, e := range entries {
			if strings.HasSuffix(e.Base, suffix) {
				out = append(out, e.Path)
			}
		}
		return out
	}
	return filesWithBase(entries, pattern)
}

func scaRoots(p string, info os.FileInfo) []string {
	if info.IsDir() {
		return []string{p}
	}
	if strings.EqualFold(filepath.Base(p), ".gitmodules") {
		return []string{filepath.Dir(p)}
	}
	return nil
}

func vendoredJSFiles(entries []treesitter.Entry) []string {
	const maxVendoredJSSize = 4 << 20
	var out []string
	for _, e := range entries {
		if e.Ext != ".js" {
			continue
		}
		if info, err := os.Stat(e.Path); err == nil && info.Size() <= maxVendoredJSSize {
			out = append(out, e.Path)
		}
	}
	return out
}

func bomJSONFiles(entries []treesitter.Entry) []string {
	const maxBOMJSONSize = 16 << 20
	var out []string
	for _, e := range entries {
		if e.Ext != ".json" {
			continue
		}
		switch e.Base {
		case "package.json", "package-lock.json", "composer.lock", "tsconfig.json", "jsconfig.json":
			continue
		}
		if info, err := os.Stat(e.Path); err == nil && info.Size() <= maxBOMJSONSize {
			out = append(out, e.Path)
		}
	}
	return out
}

func scanRootFor(p string, info os.FileInfo) string {
	if info.IsDir() {
		return p
	}
	return filepath.Dir(p)
}

func gitSubmoduleCommits(root string) map[string]string {
	out := map[string]string{}
	cmd := exec.Command("git", "-C", root, "ls-tree", "-rz", "HEAD")
	b, err := cmd.Output()
	if err != nil {
		return out
	}
	for _, raw := range strings.Split(string(b), "\x00") {
		if raw == "" || !strings.HasPrefix(raw, "160000 ") {
			continue
		}
		meta, path, ok := strings.Cut(raw, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) >= 3 {
			out[path] = fields[2]
		}
	}
	return out
}

// relFrom renders a manifest path relative to the scanned root for tidy finding locations.
func relFrom(root, f string) string {
	if rel, err := filepath.Rel(root, f); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return filepath.Base(f)
}
