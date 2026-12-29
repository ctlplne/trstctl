// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cbom"
)

// The guide: "data names what goes out besides algorithms, protocols and key sizes:
// certificates, host_keys, software (libraries and observed handshakes), owners and locations."
func TestAnExportSendsOnlyWhatTheAgreementNames(t *testing.T) {
	w := newWorld(t)
	m := w.join("unit", "Payments", []string{DataInventory})
	m.doc = inventory("Ivo", "active",
		cbom.CycloneDXAsset{ID: "lib", Kind: string(cbom.AssetImportedLibrary), Location: "pay-01", Library: "openssl 1.0.2k", Strength: "weak"},
		cbom.CycloneDXAsset{ID: "cfg", Kind: "host-config", Location: "pay-01", Protocol: "TLSv1.0", Strength: "weak",
			ConfigSource: "default", ProductVersion: "nginx 1.22.1-9+deb12u3"})
	b := w.export(m)
	packed, err := base64.StdEncoding.DecodeString(b.Body)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "pay-01") || strings.Contains(string(raw), "Ivo") {
		t.Fatal("control: a location or an owner left")
	}
	for what, value := range map[string]string{"an imported library and its version": "1.0.2k",
		"the installed version of a host's package": "nginx 1.22.1-9+deb12u3", "the fingerprint of a certificate": strings.Repeat("a", 64)} {
		if strings.Contains(string(raw), value) {
			t.Errorf("agreed was the inventory alone, and %s left: %s", what, value)
		}
	}
}

// Every property that the export can write has a decision about which part of the agreement
// lets it out. A new one fails here until somebody decided.
func TestEveryExportedPropertyHasADecision(t *testing.T) {
	written := regexp.MustCompile(`(?:Name: *"trstctl:|\b(?:add|stamp)\(")([a-z0-9_]+)"`)
	files, err := filepath.Glob("../../internal/cbom/*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file) // #nosec G304 -- this repository's own sources
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range written.FindAllStringSubmatch(string(source), -1) {
			seen++
			if _, decided := propertyParts[match[1]]; !decided && !comparisonProperties[match[1]] {
				t.Errorf("%s writes trstctl:%s: say in propertyParts which agreed part lets it out", file, match[1])
			}
		}
	}
	if seen < 30 {
		t.Fatalf("only %d properties found: the walk is broken", seen)
	}
}

// comparisonProperties are written on documents that compare two exports, never on the
// entries of one.
var comparisonProperties = map[string]bool{
	"assignee_changed": true, "dependencies_changed": true, "links_not_exported": true, "plan_changed": true,
	"ticket_changed": true, "ticket_report_changed": true,
}
