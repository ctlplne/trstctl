// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"encoding/json"
	"strings"
	"testing"
)

// C0442: ParseManifest holds a manifest to the census bounds, so a module the
// census would refuse is refused at load.
func TestC0442ParseManifestRefusesWhatTheCensusRefuses(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"name": "m", "version": "1.0.0", "module_sha256": strings.Repeat("a", 64),
			"host_api":    map[string]any{"min": 1, "max": 1},
			"idempotency": "replace-by-name", "revocation": "none",
			"actions": []string{"deploy"},
		}
	}
	cases := map[string]func(m map[string]any){
		"duplicate action": func(m map[string]any) { m["actions"] = []string{"deploy", "deploy"} },
		"duplicate input": func(m map[string]any) {
			m["inputs"] = []map[string]any{{"name": "a", "type": "string"}, {"name": "a", "type": "string"}}
		},
		"long description": func(m map[string]any) {
			m["inputs"] = []map[string]any{{"name": "a", "type": "string", "description": strings.Repeat("x", 513)}}
		},
		"newline description": func(m map[string]any) {
			m["inputs"] = []map[string]any{{"name": "a", "type": "string", "description": "a\nb"}}
		},
		"control resource": func(m map[string]any) {
			m["permissions"] = map[string]any{"capabilities": []string{"net.http"}, "resources": map[string][]string{"net.http": {"h\nx"}}}
		},
		"long resource": func(m map[string]any) {
			m["permissions"] = map[string]any{"capabilities": []string{"net.http"}, "resources": map[string][]string{"net.http": {strings.Repeat("h", 513)}}}
		},
		"odd header credential": func(m map[string]any) {
			m["permissions"] = map[string]any{"credentials": []string{"header:X~Y"}}
		},
	}
	raw, _ := json.Marshal(base())
	if _, err := ParseManifest(raw); err != nil {
		t.Fatalf("base manifest: %v", err)
	}
	for name, mutate := range cases {
		m := base()
		mutate(m)
		raw, _ := json.Marshal(m)
		if _, err := ParseManifest(raw); err == nil {
			t.Errorf("%s: manifest accepted", name)
		}
	}
}
