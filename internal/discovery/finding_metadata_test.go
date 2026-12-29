// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A certificate with more names than one finding may hold still becomes a finding: with the first
// names, their number and everything else that ranks it.
func TestEncodeFindingMetadataKeepsACertificateWithManyNames(t *testing.T) {
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("host-%03d.%s.example", i, strings.Repeat("x", 180))
	}
	for name, metadata := range map[string]map[string]any{
		"many names":       {"subject": "CN=a", "issuer": "CN=b", "serial": "01", "sans": names, "public_key_bits": 1024},
		"a long subject":   {"subject": strings.Repeat("<", 4096), "issuer": strings.Repeat("&", 4096), "serial": "01", "sans": []string{"a.example"}, "public_key_bits": 1024},
		"many addresses":   {"subject": "CN=a", "ip_addresses": strings.Split(strings.Repeat("2001:db8:85a3:8d3:1319:8a2e:370:7348 ", 600), " "), "sans": names, "public_key_bits": 1024},
		"one endless name": {"subject": "CN=a", "sans": []string{strings.Repeat("y", 20000)}, "public_key_bits": 1024},
	} {
		encoded, err := EncodeFindingMetadata(metadata)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := ValidateFindingShape("x509_certificate", "10.0.0.1:443", "network", "ab", encoded); err != nil {
			t.Fatalf("%s: %v (%d bytes)", name, err, len(encoded))
		}
		var got struct {
			SANs  []string `json:"sans"`
			Total int      `json:"sans_total"`
			Bits  int      `json:"public_key_bits"`
		}
		if err := json.Unmarshal(encoded, &got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := len(metadata["sans"].([]string)); got.Total != want || got.Bits != 1024 {
			t.Errorf("%s: %d names in all and %d bits, want %d and 1024", name, got.Total, got.Bits, want)
		}
		if name == "many names" && (len(got.SANs) < 20 || got.SANs[0] != names[0]) {
			t.Errorf("%s: kept %d names", name, len(got.SANs))
		}
	}
	small := map[string]any{"subject": "CN=a", "sans": []string{"a.example"}}
	encoded, err := EncodeFindingMetadata(small)
	if err != nil || strings.Contains(string(encoded), "sans_total") {
		t.Fatalf("an ordinary certificate became %s (%v)", encoded, err)
	}
}
