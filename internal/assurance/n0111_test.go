// SPDX-License-Identifier: BUSL-1.1

package assurance_test

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/assurance"
)

func TestN0111RenderingIsCheckedAndInventoryStringsAreNeutralized(t *testing.T) {
	key := signer(t, "audit-export")
	record := assurance.Build(renewedVerified())
	signed, err := assurance.Sign(key, record)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := json.Marshal(signed)
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["rendering"] = strings.Replace(signed.Rendering, "status", "status Not revoked,", 1)
	forged, _ := json.Marshal(doc)
	if _, err := assurance.Verify(forged, pinned(t, key)); err == nil || !strings.Contains(err.Error(), "rendering") {
		t.Fatalf("verify of a rewritten rendering = %v", err)
	}

	record.Credential.Subject = "CN=x\n\n## Forged Section\n\nfake"
	out := assurance.Render(record)
	if strings.Contains(out, "\n## Forged Section\n\nfake") {
		t.Fatalf("a newline in the subject forged a section:\n%s", out)
	}
}
