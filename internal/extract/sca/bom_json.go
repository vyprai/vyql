package sca

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/vyprai/vyql/internal/usg"
)

const cbomAlgorithmEvent = "analysis.cbom.algorithm"

type cdxBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Components  []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type             string               `json:"type"`
	BOMRef           string               `json:"bom-ref"`
	Group            string               `json:"group"`
	Name             string               `json:"name"`
	Version          string               `json:"version"`
	PURL             string               `json:"purl"`
	CryptoProperties *cdxCryptoProperties `json:"cryptoProperties"`
	Evidence         *cdxEvidence         `json:"evidence"`
}

type cdxCryptoProperties struct {
	AssetType           string                  `json:"assetType"`
	AlgorithmProperties *cdxAlgorithmProperties `json:"algorithmProperties"`
	OID                 string                  `json:"oid"`
}

type cdxAlgorithmProperties struct {
	Primitive                string   `json:"primitive"`
	AlgorithmFamily          string   `json:"algorithmFamily"`
	Mode                     string   `json:"mode"`
	Padding                  string   `json:"padding"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel"`
	NistQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel"`
	CryptoFunctions          []string `json:"cryptoFunctions"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line"`
}

type spdxBOM struct {
	SPDXVersion string        `json:"spdxVersion"`
	Packages    []spdxPackage `json:"packages"`
}

type spdxPackage struct {
	Name         string            `json:"name"`
	VersionInfo  string            `json:"versionInfo"`
	ExternalRefs []spdxExternalRef `json:"externalRefs"`
}

type spdxExternalRef struct {
	ReferenceType    string `json:"referenceType"`
	ReferenceLocator string `json:"referenceLocator"`
}

// looksLikeBOMJSON performs a cheap byte scan before unmarshaling so arbitrary
// JSON files in a scanned repository are skipped without allocation.
func looksLikeBOMJSON(raw []byte) bool {
	return bytes.Contains(raw, []byte(`"bomFormat"`)) || bytes.Contains(raw, []byte(`"spdxVersion"`))
}

// ApplyBOMJSON parses a CycloneDX (SBOM and/or CBOM) or SPDX JSON document into
// neutral USG nodes (sbom.PackageVersion for software components and
// cbom.CryptoAsset for CBOM algorithm components).
func ApplyBOMJSON(g usg.Store, raw []byte, relPath string, ecos map[string]bool) error {
	if !looksLikeBOMJSON(raw) {
		return nil
	}
	if bytes.Contains(raw, []byte(`"bomFormat"`)) {
		var bom cdxBOM
		if err := json.Unmarshal(raw, &bom); err == nil && strings.EqualFold(bom.BOMFormat, "CycloneDX") {
			return ingestCycloneDX(g, bom, relPath, ecos)
		}
	}
	if bytes.Contains(raw, []byte(`"spdxVersion"`)) {
		var bom spdxBOM
		if err := json.Unmarshal(raw, &bom); err == nil && bom.SPDXVersion != "" {
			return ingestSPDX(g, bom, relPath, ecos)
		}
	}
	return nil
}

func ingestCycloneDX(g usg.Store, bom cdxBOM, relPath string, ecos map[string]bool) error {
	depsByEco := map[string][]Dep{}
	for idx, c := range bom.Components {
		compType := strings.ToLower(strings.TrimSpace(c.Type))
		switch compType {
		case "library", "framework", "application":
			eco, name, ver := componentIdentity(c.PURL, c.Group, c.Name, c.Version)
			if name == "" {
				continue
			}
			depsByEco[eco] = append(depsByEco[eco], Dep{Name: name, Version: ver})
		case "cryptographic-asset":
			if c.CryptoProperties == nil || !strings.EqualFold(c.CryptoProperties.AssetType, "algorithm") {
				continue
			}
			if err := addCBOMAlgorithmNode(g, c, idx, relPath); err != nil {
				return err
			}
		}
	}
	for eco, deps := range depsByEco {
		if err := BuildSBOM(g, eco, deps, relPath); err != nil {
			return err
		}
		if ecos != nil {
			ecos[eco] = true
		}
	}
	return nil
}

func ingestSPDX(g usg.Store, bom spdxBOM, relPath string, ecos map[string]bool) error {
	depsByEco := map[string][]Dep{}
	for _, pkg := range bom.Packages {
		var purl string
		for _, ref := range pkg.ExternalRefs {
			if strings.EqualFold(ref.ReferenceType, "purl") && ref.ReferenceLocator != "" {
				purl = ref.ReferenceLocator
				break
			}
		}
		eco, name, ver := componentIdentity(purl, "", pkg.Name, pkg.VersionInfo)
		if name == "" {
			continue
		}
		depsByEco[eco] = append(depsByEco[eco], Dep{Name: name, Version: ver})
	}
	for eco, deps := range depsByEco {
		if err := BuildSBOM(g, eco, deps, relPath); err != nil {
			return err
		}
		if ecos != nil {
			ecos[eco] = true
		}
	}
	return nil
}

func addCBOMAlgorithmNode(g usg.Store, c cdxComponent, idx int, relPath string) error {
	name := strings.TrimSpace(c.Name)
	var ap cdxAlgorithmProperties
	if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
		ap = *c.CryptoProperties.AlgorithmProperties
	}
	family, isHybrid := normalizeAlgorithmFamily(ap.AlgorithmFamily, name)
	primitive := strings.ToLower(strings.TrimSpace(ap.Primitive))
	mode := strings.ToLower(strings.TrimSpace(ap.Mode))
	paramSet := strings.TrimSpace(ap.ParameterSetIdentifier)
	oid := ""
	if c.CryptoProperties != nil {
		oid = strings.TrimSpace(c.CryptoProperties.OID)
	}

	loc := cbomLocation(c, relPath, name)
	ref := strings.TrimSpace(c.BOMRef)
	if ref == "" {
		ref = fmt.Sprintf("%s#%d", name, idx)
	}
	nid := "cbom:" + relPath + ":" + ref

	tokens := []string{
		"kind=cbom_algorithm",
		"cbom_asset_type=algorithm",
		"cbom_name=" + strings.ToLower(name),
		"cbom_is_hybrid=" + strconv.FormatBool(isHybrid),
	}
	if family != "" {
		tokens = append(tokens, "cbom_family="+family)
	}
	if primitive != "" {
		tokens = append(tokens, "cbom_primitive="+primitive)
	}
	if mode != "" {
		tokens = append(tokens, "cbom_mode="+mode)
	}
	if paramSet != "" {
		tokens = append(tokens, "cbom_param_set="+strings.ToLower(paramSet))
	}
	if ap.ClassicalSecurityLevel != nil {
		tokens = append(tokens, "cbom_classical_level="+strconv.Itoa(*ap.ClassicalSecurityLevel))
	}
	if ap.NistQuantumSecurityLevel != nil {
		tokens = append(tokens, "cbom_quantum_level="+strconv.Itoa(*ap.NistQuantumSecurityLevel))
	} else {
		tokens = append(tokens, "cbom_quantum_level=unset")
	}
	if oid != "" {
		tokens = append(tokens, "cbom_oid="+oid)
	}
	if reason := cbomEvidenceSummary(name, family, primitive, ap.NistQuantumSecurityLevel); reason != "" {
		tokens = append(tokens, "cbom_reason="+reason)
	}
	sort.Strings(tokens)

	return g.AddNode(usg.Node{
		ID:   nid,
		Type: "cbom.CryptoAsset",
		Props: map[string]string{
			"loc":         loc,
			"name":        name,
			"family":      family,
			"primitive":   primitive,
			"callee_path": cbomAlgorithmEvent,
			"method":      "algorithm",
			"str_args":    strings.Join(tokens, "\x00"),
		},
	})
}

func cbomLocation(c cdxComponent, relPath, name string) string {
	if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
		occ := c.Evidence.Occurrences[0]
		if occ.Location != "" {
			if occ.Line > 0 {
				return fmt.Sprintf("%s:%d", occ.Location, occ.Line)
			}
			return occ.Location
		}
	}
	if name != "" {
		return relPath + ":" + name
	}
	return relPath
}

func cbomEvidenceSummary(name, family, primitive string, qLevel *int) string {
	label := name
	if label == "" {
		label = family
	}
	if label == "" {
		return ""
	}
	var parts []string
	parts = append(parts, "CBOM algorithm "+label)
	if primitive != "" {
		parts = append(parts, "primitive="+primitive)
	}
	if qLevel != nil {
		parts = append(parts, "nistQuantumSecurityLevel="+strconv.Itoa(*qLevel))
	}
	return strings.Join(parts, ", ")
}

// componentIdentity extracts (ecosystem, normalizedName, version) from a PURL
// when present, falling back to component (group, name, version).
func componentIdentity(purl, group, name, version string) (eco, normName, ver string) {
	if pEco, pName, pVer, ok := parsePURL(purl); ok {
		if pVer == "" {
			pVer = version
		}
		return pEco, NormalizePackageName(pName), pVer
	}
	name = strings.TrimSpace(name)
	group = strings.TrimSpace(group)
	if group != "" && !strings.Contains(name, "/") && !strings.Contains(name, ":") {
		name = group + ":" + name
	}
	return "generic", NormalizePackageName(name), version
}

// parsePURL parses pkg:<type>/[namespace/]<name>[@<version>][?qualifiers][#subpath].
func parsePURL(raw string) (eco, name, version string, ok bool) {
	raw = strings.TrimSpace(raw)
	body, found := strings.CutPrefix(raw, "pkg:")
	if !found {
		return "", "", "", false
	}
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	if i := strings.IndexByte(body, '?'); i >= 0 {
		body = body[:i]
	}
	slash := strings.IndexByte(body, '/')
	if slash <= 0 {
		return "", "", "", false
	}
	purlType := strings.ToLower(body[:slash])
	rest := body[slash+1:]
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		version = rest[at+1:]
		rest = rest[:at]
	}
	if unesc, err := url.PathUnescape(rest); err == nil {
		rest = unesc
	}
	if unesc, err := url.PathUnescape(version); err == nil {
		version = unesc
	}
	eco = normalizeEco(purlType)
	switch purlType {
	case "maven":
		if i := strings.LastIndexByte(rest, '/'); i >= 0 {
			name = rest[:i] + ":" + rest[i+1:]
		} else {
			name = rest
		}
	case "deb", "rpm", "apk", "alpm", "oci", "docker", "generic":
		// OS package PURLs look like pkg:deb/debian/openssl@3.0.11; keep the package basename.
		if i := strings.LastIndexByte(rest, '/'); i >= 0 {
			name = rest[i+1:]
		} else {
			name = rest
		}
	default:
		name = rest
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", "", false
	}
	return eco, name, version, true
}

func normalizeEco(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "golang", "go":
		return "go"
	case "pypi", "python":
		return "pypi"
	case "npm", "js", "javascript":
		return "npm"
	case "maven", "java":
		return "maven"
	case "cargo", "rust":
		return "cargo"
	case "gem", "rubygems", "ruby":
		return "rubygems"
	case "composer", "php":
		return "php"
	case "nuget", "dotnet":
		return "nuget"
	case "deb", "rpm", "apk", "alpm", "conan", "c", "cpp", "generic", "":
		return "generic"
	default:
		return strings.ToLower(strings.TrimSpace(eco))
	}
}

// normalizeAlgorithmFamily neutrally extracts a canonical lowercased family
// identifier and reports whether the algorithm is a classical+PQC hybrid.
func normalizeAlgorithmFamily(explicitFamily, name string) (family string, isHybrid bool) {
	combined := strings.ToLower(strings.TrimSpace(explicitFamily + " " + name))
	if combined == "" {
		return "", false
	}

	pqcMatch := matchPQCAlgorithmToken(combined)
	classicalSource := combined
	if pqcMatch != "" {
		classicalSource = stripPQCTokens(combined)
	}
	classicalMatch := matchClassicalAsymmetricToken(classicalSource)
	if pqcMatch != "" && classicalMatch != "" {
		return pqcMatch, true
	}
	if pqcMatch != "" {
		return pqcMatch, false
	}
	if classicalMatch != "" {
		return classicalMatch, false
	}

	// Check explicit family first, then name, for symmetric/hash/legacy tokens.
	for _, candidate := range []string{strings.ToLower(strings.TrimSpace(explicitFamily)), strings.ToLower(strings.TrimSpace(name))} {
		if candidate == "" {
			continue
		}
		if tok := matchSymmetricOrHashToken(candidate); tok != "" {
			return tok, false
		}
	}

	base := strings.ToLower(strings.TrimSpace(explicitFamily))
	if base == "" {
		base = strings.ToLower(strings.TrimSpace(name))
	}
	return base, false
}

func stripPQCTokens(s string) string {
	replacer := strings.NewReplacer(
		"ml-kem", " ", "mlkem", " ", "kyber", " ",
		"ml-dsa", " ", "mldsa", " ", "dilithium", " ",
		"slh-dsa", " ", "slhdsa", " ", "sphincs+", " ", "sphincs", " ",
		"fn-dsa", " ", "fndsa", " ", "falcon", " ",
		"xmss-mt", " ", "xmssmt", " ", "xmss", " ",
		"hss-lms", " ", "hsslms", " ",
		"classic-mceliece", " ", "mceliece", " ",
		"frodokem", " ",
	)
	return replacer.Replace(strings.ToLower(s))
}

func matchPQCAlgorithmToken(s string) string {
	compact := stripSeparators(s)
	switch {
	case strings.Contains(compact, "mlkem") || strings.Contains(compact, "kyber"):
		return "ml-kem"
	case strings.Contains(compact, "mldsa") || strings.Contains(compact, "dilithium"):
		return "ml-dsa"
	case strings.Contains(compact, "slhdsa") || strings.Contains(compact, "sphincs"):
		return "slh-dsa"
	case strings.Contains(compact, "fndsa") || strings.Contains(compact, "falcon"):
		return "fn-dsa"
	case strings.Contains(compact, "xmssmt"):
		return "xmss-mt"
	case strings.Contains(compact, "xmss"):
		return "xmss"
	case strings.Contains(compact, "hsslms"):
		return "hss-lms"
	case hasWordToken(s, "lms"):
		return "lms"
	case strings.Contains(compact, "mceliece"):
		return "classic-mceliece"
	case strings.Contains(compact, "frodokem"):
		return "frodokem"
	case hasWordToken(s, "hqc"):
		return "hqc"
	default:
		return ""
	}
}

func matchClassicalAsymmetricToken(s string) string {
	compact := stripSeparators(s)
	// Order matters: check specific curves/schemes before generic substrings like dsa/dh.
	switch {
	case strings.Contains(compact, "ecdsa"):
		return "ecdsa"
	case strings.Contains(compact, "ecdhe"):
		return "ecdhe"
	case strings.Contains(compact, "ecdh"):
		return "ecdh"
	case strings.Contains(compact, "ed25519"):
		return "ed25519"
	case strings.Contains(compact, "ed448"):
		return "ed448"
	case strings.Contains(compact, "x25519"):
		return "x25519"
	case strings.Contains(compact, "x448"):
		return "x448"
	case strings.Contains(compact, "curve25519"):
		return "curve25519"
	case strings.Contains(compact, "curve448"):
		return "curve448"
	case strings.Contains(compact, "secp256r1") || hasWordToken(s, "p-256") || hasWordToken(s, "p256"):
		return "secp256r1"
	case strings.Contains(compact, "secp384r1") || hasWordToken(s, "p-384") || hasWordToken(s, "p384"):
		return "secp384r1"
	case strings.Contains(compact, "secp521r1") || hasWordToken(s, "p-521") || hasWordToken(s, "p521"):
		return "secp521r1"
	case strings.Contains(compact, "secp256k1"):
		return "secp256k1"
	case strings.Contains(compact, "elgamal"):
		return "elgamal"
	case strings.Contains(compact, "diffiehellman"):
		return "diffie-hellman"
	case hasWordToken(s, "rsa") || strings.HasPrefix(compact, "rsa") || strings.HasSuffix(compact, "rsa") || strings.Contains(compact, "withrsa") || strings.Contains(compact, "rsassa") || strings.Contains(compact, "rsaes") || strings.Contains(compact, "rsapss"):
		return "rsa"
	case hasWordToken(s, "dsa") || strings.HasSuffix(compact, "withdsa"):
		return "dsa"
	case hasWordToken(s, "dh") || hasWordToken(s, "dhe"):
		return "dh"
	default:
		return ""
	}
}

func matchSymmetricOrHashToken(s string) string {
	compact := stripSeparators(s)
	switch {
	case strings.Contains(compact, "chacha20poly1305"):
		return "chacha20-poly1305"
	case strings.Contains(compact, "chacha20"):
		return "chacha20"
	case strings.Contains(compact, "3des") || strings.Contains(compact, "tripledes") || strings.Contains(compact, "desede"):
		return "3des"
	case hasWordToken(s, "des") || compact == "des" || strings.HasPrefix(compact, "descbc") || strings.HasPrefix(compact, "desecb") || strings.HasPrefix(compact, "descfb") || strings.HasPrefix(compact, "desofb") || strings.HasPrefix(compact, "des56"):
		return "des"
	case strings.Contains(compact, "rc4") || strings.Contains(compact, "arcfour"):
		return "rc4"
	case strings.Contains(compact, "rc2"):
		return "rc2"
	case strings.Contains(compact, "blowfish"):
		return "blowfish"
	case strings.Contains(compact, "md5"):
		return "md5"
	case strings.Contains(compact, "sha3"):
		return "sha-3"
	case strings.Contains(compact, "sha512"):
		return "sha-512"
	case strings.Contains(compact, "sha384"):
		return "sha-384"
	case strings.Contains(compact, "sha256"):
		return "sha-256"
	case strings.Contains(compact, "sha224"):
		return "sha-224"
	case strings.Contains(compact, "sha1") && !strings.Contains(compact, "sha128"):
		return "sha-1"
	case strings.Contains(compact, "shake"):
		return "shake"
	case strings.Contains(compact, "blake2") || strings.Contains(compact, "blake3"):
		return "blake2"
	case strings.Contains(compact, "aes"):
		return "aes"
	case strings.Contains(compact, "hmac"):
		return "hmac"
	default:
		return ""
	}
}

func stripSeparators(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hasWordToken(s, target string) bool {
	target = strings.ToLower(target)
	for _, tok := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-')
	}) {
		if tok == target {
			return true
		}
		if strings.Contains(tok, "-") && !strings.Contains(target, "-") {
			for _, sub := range strings.Split(tok, "-") {
				if sub == target {
					return true
				}
			}
		}
	}
	return false
}
