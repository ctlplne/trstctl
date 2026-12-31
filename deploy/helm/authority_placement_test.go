// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"reflect"
	"strings"
	"testing"
)

func TestAuthorityPlacement(t *testing.T) {
	args := []string{"--show-only", "templates/authority.yaml",
		"--set", "signer.auth.allowCoResidentAuthorizer=false",
		"--set", "signer.authority.enabled=true",
		"--set", "signer.authority.replicas=2",
		"--set", "signer.authority.serverSecret=authority-tls",
		"--set", "signer.authority.clientSecret=authority-client",
		"--set", "signer.authority.rulesConfigMap=signing-rules"}
	for _, key := range []string{"", "kubernetes.io/hostname", "topology.kubernetes.io/zone"} {
		options := append([]string{}, args...)
		if key != "" {
			options = append(options, "--set-string", "signer.authority.spreadBy="+key)
		}
		text, err := helmTemplate(t, options...)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, doc := range decodeAllYAML(t, text) {
			if doc["kind"] != "StatefulSet" {
				continue
			}
			count++
			spec := doc["spec"].(map[string]any)
			pod := spec["template"].(map[string]any)["spec"].(map[string]any)
			if key == "" {
				if _, ok := pod["affinity"]; ok {
					t.Fatal("default authority must retain its scheduling behavior")
				}
				continue
			}
			want := map[string]any{"podAntiAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": []any{map[string]any{
				"topologyKey": key,
				"labelSelector": map[string]any{"matchLabels": map[string]any{
					"app.kubernetes.io/name": "trstctl", "app.kubernetes.io/instance": "trstctl",
					"app.kubernetes.io/component": "approval-authority",
				}},
			}}}}
			if !reflect.DeepEqual(pod["affinity"], want) {
				t.Fatalf("unexpected %s authority placement: %#v", key, pod["affinity"])
			}
		}
		if count != 1 {
			t.Fatalf("expected one authority StatefulSet, got %d", count)
		}
	}
	text, err := helmTemplate(t, append(args, "--set-string", "signer.authority.spreadBy=unavailable")...)
	if err == nil || !strings.Contains(text, "spreadBy") {
		t.Fatalf("expected placement schema failure, got %v (%s)", err, text)
	}
}
