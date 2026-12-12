// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"bytes"
	"embed"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

//go:embed testdata/cyclonedx/producer-*.json
var exchangeSamples embed.FS

func exchangeSample(t *testing.T, version string) []byte {
	t.Helper()
	b, err := exchangeSamples.ReadFile("testdata/cyclonedx/producer-" + version + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCycloneDXProducerVersions(t *testing.T) {
	for _, version := range []string{"1.4", "1.5", "1.6", "1.7"} {
		t.Run(version, func(t *testing.T) {
			bom, err := ParseCycloneDXImport(exchangeSample(t, version), "vendor:payments", DefaultPolicy())
			if err != nil || bom.SpecVersion != version {
				t.Fatalf("version=%s err=%v", bom.SpecVersion, err)
			}
			if version == "1.4" || version == "1.5" {
				if len(bom.Findings) != 1 || bom.Findings[0].Library != "openssl 3.0.13" {
					t.Fatal("library version missing")
				}
				return
			}
			if len(bom.Findings) != 4 {
				t.Fatalf("expected four findings, got %d", len(bom.Findings))
			}
			var cert, provider, key bool
			for _, f := range bom.Findings {
				switch f.Kind {
				case AssetImportedKey:
					key = f.Algorithm == "RSA" && f.KeyBits == 2048
				case AssetImportedAlgorithm:
					provider = f.Library == "openssl 3.0.13"
				case AssetImportedCertificate:
					cert = f.Algorithm == "RSA" && f.KeyBits == 2048 && f.Certificate != nil && f.Certificate.Fingerprint == strings.Repeat("a1", 32)
					if version == "1.7" && f.Certificate.Serial != "0291" {
						t.Error("missing serial number")
					}
				}
			}
			if !cert || !provider || !key {
				t.Fatalf("certificate linked with full component hash=%v, key linked=%v, provider linked=%v", cert, key, provider)
			}
		})
	}
}

func TestCycloneDXImportedLibraryRoundTrip(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		for _, lib := range []string{"openssl 3.0.13", "openssl", "openssl 3.0.13 vendor.1"} {
			name, version, _ := strings.Cut(lib, " ")
			asset := CycloneDXAsset{ID: "library-1", Location: "supplied", Kind: string(AssetImportedLibrary), Library: lib}
			doc := CycloneDX([]CycloneDXAsset{asset}, CycloneDXMeta{SpecVersion: spec, SerialUUID: "3f2e1d0c-9b8a-4766-8554-433221100fed"})
			if len(doc.Components) != 1 {
				t.Fatalf("expected one exported library, got %d", len(doc.Components))
			}
			c := doc.Components[0]
			if c.Type != "library" || c.CryptoProperties != nil || c.Name != name || c.Version != version || c.BOMRef != asset.ID {
				t.Fatalf("%s library became %q %q version %q", spec, c.Type, c.Name, c.Version)
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			copyBOM, err := ParseCycloneDXImport(raw, "vendor:copy", DefaultPolicy())
			if err != nil || len(copyBOM.Findings) != 1 || copyBOM.Findings[0].Kind != AssetImportedLibrary || copyBOM.Findings[0].Library != lib {
				t.Fatalf("%s reimport lost library %q, err %v", spec, lib, err)
			}
		}
	}
}

func TestCycloneDXImportVersionBoundary(t *testing.T) {
	sample := exchangeSample(t, "1.7")
	for _, v := range []string{"1.3", "1.8", "1.", "1.70", "1.7 ", "1.foo", "2.0"} {
		raw := bytes.ReplaceAll(sample, []byte(`"specVersion": "1.7"`), []byte(`"specVersion": "`+v+`"`))
		if _, err := ParseCycloneDXImport(raw, "vendor:payments", DefaultPolicy()); err == nil || !strings.Contains(err.Error(), "specVersion") {
			t.Errorf("unsupported version %q gave %v", v, err)
		}
	}
}

func TestCycloneDX17ExportReimport(t *testing.T) {
	assets, extra := cycloneDXFixture(), cycloneDXSupplementFixture()
	leaf := &extra.Certificates[0]
	leaf.Fingerprint = strings.Repeat("cd", 32)
	assets[0].CertificateFingerprint = leaf.Fingerprint
	meta := CycloneDXMeta{SerialUUID: "3f2e1d0c-9b8a-4766-8554-433221100fed", GeneratedAt: leaf.NotBefore, ToolVersion: "test", SpecVersion: "1.7"}
	doc := CycloneDXWith(assets, extra, meta)
	if doc.SpecVersion != "1.7" {
		t.Fatal(doc.SpecVersion)
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	const file = "testdata/cyclonedx-export-1.7.golden.json"
	if *updateCycloneDXGolden {
		if err := os.WriteFile(file, append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(bytes.TrimSpace(expected), raw) {
		t.Fatalf("check 1.7 export against its schema fixture: %v", err)
	}
	if bytes.Contains(raw, []byte(`"subjectPublicKeyRef"`)) || !bytes.Contains(raw, []byte(`"relatedCryptographicAssets"`)) {
		t.Error("expected native 1.7 key relationship")
	}
	reopened, err := ParseCycloneDXImport(raw, "vendor:payments", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range reopened.Findings {
		if c := f.Certificate; c != nil {
			if c.Fingerprint != leaf.Fingerprint || c.Serial != leaf.Serial || c.Issuer != leaf.Issuer || f.Algorithm != "RSA" || f.KeyBits != assets[0].KeyBits {
				t.Fatalf("lost leaf fields: %+v %+v", c, f)
			}
			return
		}
	}
	t.Fatal("lost certificate")
}

func TestCycloneDXProjectionReview(t *testing.T) {
	raw := exchangeSample(t, "1.7")
	raw = bytes.Replace(raw, []byte(`"name": "Payments"`), []byte(`"name":"Payments","ext/a~b":{"note":"do not echo this value"}`), 1)
	bom, err := ParseCycloneDXImport(raw, "vendor:payments", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	observed := map[string]string{}
	for _, entry := range bom.Review.Changes {
		observed[entry.Path] = entry.Reason
	}
	for path, want := range map[string]string{
		"/components/0/properties": "not_stored",
		"/components/3/ext~1a~0b":  "not_stored",
		"/components/3/cryptoProperties/certificateProperties/relatedCryptographicAssets": "relationship",
		"/components/3/cryptoProperties/certificateProperties/fingerprint":                "supplier_fingerprint",
		"/dependencies/0/provides":  "relationship",
		"/dependencies/1/dependsOn": "relationship",
	} {
		if observed[path] != want {
			t.Errorf("at %s got %s expected %s", path, observed[path], want)
		}
	}
	data, _ := json.Marshal(bom.Review)
	if bytes.Contains(data, []byte("do not echo")) || bytes.Contains(data, []byte("vendor:support")) {
		t.Fatal("review retained a field value")
	}
	if bom.Review.Total != len(observed) || bom.Review.Next != 0 || bom.Review.SpecVersion != "1.7" {
		t.Fatal("incomplete projection review")
	}
	for _, extra := range []string{`"specVersion":"1.6",`, `"SpecVersion":"1.6",`} {
		if _, err := ParseCycloneDXImport(append([]byte("{"+extra), raw[1:]...), "vendor:test", DefaultPolicy()); err == nil {
			t.Fatalf("accepted ambiguous header %s", extra)
		}
	}
}
func TestCycloneDXProjectionPages(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + strings.Repeat(`{"type":"application","name":"store"},`, 105) + `{"type":"library","name":"openssl"}]}`)
	b, err := ParseCycloneDXImport(raw, "vendor:example", DefaultPolicy())
	if err != nil || len(b.Review.Changes) != 100 || b.Review.Next != 100 || b.Review.Total != 107 {
		t.Fatalf("first page %+v %v", b.Review, err)
	}
	next, err := InspectCycloneDXImport(raw, "vendor:example", DefaultPolicy(), b.Review.Next)
	if err != nil || next.Review.Next != 0 || len(next.Review.Changes) != 7 || next.Review.Changes[0].Path != "/components/100" || next.Review.Changes[0].Reason != "no_finding" || len(next.Findings) != 1 {
		t.Fatalf("second page %+v %v", next.Review, err)
	}
	for i, entry := range append(b.Review.Changes, next.Review.Changes...) {
		expected := ImportChange{Path: "/components/" + strconv.Itoa(i), Reason: "no_finding"}
		switch i {
		case 105:
			expected = ImportChange{Path: "/components/105/type", Reason: "classified"}
		case 106:
			expected = ImportChange{Path: "/components/105/name", Reason: "classified"}
		}
		if entry != expected {
			t.Fatalf("change %d = %+v want %+v", i, entry, expected)
		}
	}
}

func TestSupplierEvidencePreservesKindsAndRelationships(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			// Two independent reports may reuse every local reference.
			var assets []CycloneDXAsset
			for _, source := range []string{"vendor:first", "vendor:second"} {
				in, err := ParseCycloneDXImport(exchangeSample(t, spec), source, DefaultPolicy())
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range in.Findings {
					assets = append(assets, CycloneDXAsset{ID: strconv.Itoa(len(assets) + 1), Kind: string(f.Kind), Algorithm: f.Algorithm, KeyBits: f.KeyBits, Library: f.Library, Location: f.Location, Supplier: f.Supplier})
				}
			}
			doc := CycloneDX(assets, CycloneDXMeta{SpecVersion: spec, SerialUUID: "3f2e1d0c-9b8a-4766-8554-433221100fed"})
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			out, err := ParseCycloneDXImport(raw, "vendor:copy", DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Findings) != len(assets) {
				t.Fatalf("lost %d observations", len(assets)-len(out.Findings))
			}
			for i, f := range out.Findings {
				expect := assets[i]
				if string(f.Kind) != expect.Kind || f.Algorithm != expect.Algorithm || f.KeyBits != expect.KeyBits || f.Location != "vendor:copy:"+expect.Location {
					t.Errorf("%s %s became %s %s at %s", expect.Kind, expect.Algorithm, f.Kind, f.Algorithm, f.Location)
				}
				if f.Kind == AssetImportedAlgorithm && f.Library != "openssl 3.0.13" {
					t.Error("lost provider")
				}
				if f.Kind == AssetImportedCertificate && (f.Certificate == nil || f.Certificate.Fingerprint != strings.Repeat("a1", 32)) {
					t.Error("lost full certificate hash")
				}
			}
		})
	}
}
