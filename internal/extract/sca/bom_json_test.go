package sca

import (
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/usg"
)

func TestApplyBOMJSON_CycloneDXSBOMAndCBOM(t *testing.T) {
	raw := []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "library",
      "name": "openssl",
      "version": "3.0.12",
      "purl": "pkg:generic/openssl@3.0.12"
    },
    {
      "type": "library",
      "name": "golang.org/x/crypto",
      "version": "v0.37.0",
      "purl": "pkg:golang/golang.org/x/crypto@v0.37.0"
    },
    {
      "type": "library",
      "name": "bcprov-jdk18on",
      "version": "1.79",
      "purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79"
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/rsa-2048",
      "name": "RSA-2048",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "pke",
          "classicalSecurityLevel": 112,
          "nistQuantumSecurityLevel": 0
        }
      },
      "evidence": {
        "occurrences": [{"location": "internal/auth.go", "line": 42}]
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/hybrid",
      "name": "X25519MLKEM768",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "kem",
          "nistQuantumSecurityLevel": 3
        }
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/cert-ignored-v1",
      "name": "example.com cert",
      "cryptoProperties": {
        "assetType": "certificate"
      }
    }
  ]
}`)

	g := usg.NewInMemStore()
	ecos := map[string]bool{}
	if err := ApplyBOMJSON(g, raw, "bom.json", ecos); err != nil {
		t.Fatalf("ApplyBOMJSON failed: %v", err)
	}

	for _, wantEco := range []string{"generic", "go", "maven"} {
		if !ecos[wantEco] {
			t.Errorf("expected ecosystem %q in ecos, got %+v", wantEco, ecos)
		}
	}

	// Verify Maven PURL produced group:artifact naming matching ParsePomXML.
	if _, ok, _ := g.GetNode("pkg:maven/org.bouncycastle:bcprov-jdk18on@1.79"); !ok {
		t.Fatalf("expected maven node pkg:maven/org.bouncycastle:bcprov-jdk18on@1.79")
	}

	// Verify RSA-2048 CBOM node tokens and evidence location.
	rsaNode, ok, _ := g.GetNode("cbom:bom.json:crypto/rsa-2048")
	if !ok {
		t.Fatalf("expected cbom node for RSA-2048")
	}
	if got := rsaNode.Prop("loc"); got != "internal/auth.go:42" {
		t.Errorf("rsa loc = %q, want internal/auth.go:42", got)
	}
	if !hasPackageToken(rsaNode, "cbom_family=rsa") || !hasPackageToken(rsaNode, "cbom_is_hybrid=false") || !hasPackageToken(rsaNode, "cbom_quantum_level=0") {
		t.Errorf("unexpected rsa str_args: %q", rsaNode.Prop("str_args"))
	}

	// Verify hybrid X25519MLKEM768 is marked hybrid and normalized to ml-kem.
	hybNode, ok, _ := g.GetNode("cbom:bom.json:crypto/hybrid")
	if !ok {
		t.Fatalf("expected cbom node for X25519MLKEM768")
	}
	if !hasPackageToken(hybNode, "cbom_family=ml-kem") || !hasPackageToken(hybNode, "cbom_is_hybrid=true") {
		t.Errorf("unexpected hybrid str_args: %q", hybNode.Prop("str_args"))
	}

	// Verify certificate asset is skipped in v1 (algorithm-only).
	if _, ok, _ := g.GetNode("cbom:bom.json:crypto/cert-ignored-v1"); ok {
		t.Errorf("certificate asset should be skipped in v1 algorithm scope")
	}
}

func TestApplyBOMJSON_SPDX(t *testing.T) {
	raw := []byte(`{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "openssl",
      "versionInfo": "1.1.1w",
      "externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@1.1.1w"}
      ]
    },
    {
      "name": "noble-pqc",
      "versionInfo": "0.2.1",
      "externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:npm/%40noble/post-quantum@0.2.1"}
      ]
    }
  ]
}`)
	g := usg.NewInMemStore()
	ecos := map[string]bool{}
	if err := ApplyBOMJSON(g, raw, "spdx.json", ecos); err != nil {
		t.Fatalf("ApplyBOMJSON SPDX failed: %v", err)
	}
	if _, ok, _ := g.GetNode("pkg:generic/openssl@1.1.1w"); !ok {
		t.Errorf("expected generic openssl node from SPDX deb PURL")
	}
	if _, ok, _ := g.GetNode("pkg:npm/@noble/post-quantum@0.2.1"); !ok {
		t.Errorf("expected scoped npm node from SPDX PURL")
	}
}

func TestAnalyzePQC(t *testing.T) {
	SetPQCDataForTest(map[string]map[string]PQCEntry{
		"generic": {
			"openssl": {
				PQCSupport:    "supported_from",
				MinPQCVersion: "3.5.0",
				PQCAlgorithms: []string{"ML-KEM", "ML-DSA", "SLH-DSA"},
			},
		},
		"go": {
			"golang.org/x/crypto": {
				PQCSupport:  "none",
				Replacement: "stdlib crypto/mlkem (Go 1.24+)",
			},
		},
	})
	defer SetPQCDataForTest(nil)

	g := usg.NewInMemStore()
	_ = BuildSBOM(g, "generic", []Dep{
		{Name: "openssl", Version: "3.0.12"},
		{Name: "openssl", Version: "3.5.0"},
	}, "sbom.json")
	_ = BuildSBOM(g, "go", []Dep{
		{Name: "golang.org/x/crypto", Version: "v0.37.0"},
	}, "go.mod")

	nGen, err := AnalyzePQC(g, "generic")
	if err != nil || nGen != 1 {
		t.Fatalf("AnalyzePQC(generic) = (%d, %v), want (1, nil)", nGen, err)
	}
	nGo, err := AnalyzePQC(g, "go")
	if err != nil || nGo != 1 {
		t.Fatalf("AnalyzePQC(go) = (%d, %v), want (1, nil)", nGo, err)
	}

	oldSSL, _, _ := g.GetNode("pkg:generic/openssl@3.0.12")
	if !hasPackageToken(oldSSL, "pqc_status=not_supported") {
		t.Errorf("expected openssl 3.0.12 not_supported, got %q", oldSSL.Prop("str_args"))
	}
	if !strings.Contains(oldSSL.Prop("str_args"), "3.5.0") {
		t.Errorf("expected min version 3.5.0 in evidence, got %q", oldSSL.Prop("str_args"))
	}

	newSSL, _, _ := g.GetNode("pkg:generic/openssl@3.5.0")
	if !hasPackageToken(newSSL, "pqc_status=supported") {
		t.Errorf("expected openssl 3.5.0 supported, got %q", newSSL.Prop("str_args"))
	}

	xCrypto, _, _ := g.GetNode("pkg:go/golang.org/x/crypto@0.37.0")
	if !hasPackageToken(xCrypto, "pqc_status=not_supported") {
		t.Errorf("expected golang.org/x/crypto not_supported, got %q", xCrypto.Prop("str_args"))
	}
}

func TestNormalizeAlgorithmFamily(t *testing.T) {
	cases := []struct {
		explicit string
		name     string
		wantFam  string
		wantHyb  bool
	}{
		{"", "RSA-2048", "rsa", false},
		{"", "SHA256withRSA", "rsa", false},
		{"", "ECDSA-SHA256", "ecdsa", false},
		{"", "X25519", "x25519", false},
		{"", "X25519MLKEM768", "ml-kem", true},
		{"", "SecP256r1MLKEM768", "ml-kem", true},
		{"", "ML-KEM-768", "ml-kem", false},
		{"", "ML-DSA-65", "ml-dsa", false},
		{"", "SLH-DSA-SHA2-128s", "slh-dsa", false},
		{"AES", "AES-256-GCM", "aes", false},
		{"", "ChaCha20-Poly1305", "chacha20-poly1305", false},
		{"", "SHA-1", "sha-1", false},
		{"", "SHA-256", "sha-256", false},
		{"", "DESede", "3des", false},
		{"", "universal-custom-cipher", "universal-custom-cipher", false},
	}
	for _, tc := range cases {
		fam, hyb := normalizeAlgorithmFamily(tc.explicit, tc.name)
		if fam != tc.wantFam || hyb != tc.wantHyb {
			t.Errorf("normalizeAlgorithmFamily(%q, %q) = (%q, %v), want (%q, %v)",
				tc.explicit, tc.name, fam, hyb, tc.wantFam, tc.wantHyb)
		}
	}
}
