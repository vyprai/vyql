package sca

import (
	"strings"

	"github.com/vyprai/vyql/internal/usg"
)

// AnalyzePQC joins sbom.PackageVersion nodes for one ecosystem against the
// runtime-loaded PQC readiness catalog (vyql/sca/pqc.json) and attaches neutral
// pqc_status / pqc_min_version / pqc_reason tokens. Missing/empty catalog data
// is a silent no-op.
func AnalyzePQC(g usg.Store, eco string) (int, error) {
	d := data()
	if len(d.pqc) == 0 {
		return 0, nil
	}
	normEco := normalizeEco(eco)
	ecoTable := d.pqc[normEco]
	genericTable := d.pqc["generic"]
	if len(ecoTable) == 0 && len(genericTable) == 0 {
		return 0, nil
	}

	type tokenUpdate struct {
		id     string
		tokens []string
	}
	var updates []tokenUpdate
	flagged := 0

	err := rangeStoreNodes(g, func(nd usg.Node) bool {
		if nd.Type != "sbom.PackageVersion" {
			return true
		}
		if e := nd.Prop("eco"); e != "" && normalizeEco(e) != normEco {
			return true
		}
		name := NormalizePackageName(nd.Prop("name"))
		if name == "" {
			return true
		}
		entry, ok := lookupPQCEntry(ecoTable, genericTable, name)
		if !ok {
			return true
		}
		version := nd.Prop("version")
		specifier := nd.Prop("specifier")
		status, reason := evaluatePQCReadiness(name, version, specifier, entry)
		tokens := []string{"pqc_status=" + status}
		if entry.MinPQCVersion != "" {
			tokens = append(tokens, "pqc_min_version="+entry.MinPQCVersion)
		}
		if len(entry.PQCAlgorithms) > 0 {
			tokens = append(tokens, "pqc_algorithms="+strings.Join(entry.PQCAlgorithms, ","))
		}
		if reason != "" {
			tokens = append(tokens, "pqc_reason="+reason)
		}
		updates = append(updates, tokenUpdate{id: nd.ID, tokens: tokens})
		if status == "not_supported" {
			flagged++
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	for _, u := range updates {
		if err := addPackageTokens(g, u.id, u.tokens...); err != nil {
			return 0, err
		}
	}
	return flagged, nil
}

func lookupPQCEntry(ecoTable, genericTable map[string]PQCEntry, name string) (PQCEntry, bool) {
	if entry, ok := ecoTable[name]; ok {
		return entry, true
	}
	if entry, ok := genericTable[name]; ok {
		return entry, true
	}
	return PQCEntry{}, false
}

func evaluatePQCReadiness(name, version, specifier string, entry PQCEntry) (status, reason string) {
	support := strings.ToLower(strings.TrimSpace(entry.PQCSupport))
	switch support {
	case "none", "deprecated_no_pqc":
		msg := name
		if version != "" && version != "*" {
			msg += " " + version
		}
		msg += " does not provide NIST post-quantum algorithms"
		if entry.Replacement != "" {
			msg += " (consider " + entry.Replacement + ")"
		}
		return "not_supported", msg
	case "supported_from", "partial_from":
		minVer := normalizeVersion(entry.MinPQCVersion)
		if minVer == "" || minVer == "*" {
			if support == "partial_from" {
				return "partial", name + " has partial post-quantum support"
			}
			return "supported", ""
		}
		if version == "" || version == "*" {
			return "not_supported", name + " is not pinned, so it can resolve below " + minVer + ", the first NIST PQC-capable release"
		}
		if compareVersions(version, minVer) < 0 {
			return "not_supported", name + " " + version + " is below " + minVer + ", the first NIST PQC-capable release"
		}
		if support == "partial_from" {
			return "partial", name + " " + version + " has partial/opt-in post-quantum support (since " + minVer + ")"
		}
		return "supported", ""
	default:
		return "unknown", ""
	}
}
