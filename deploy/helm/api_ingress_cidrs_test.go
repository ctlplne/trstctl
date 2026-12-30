// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"reflect"
	"strings"
	"testing"
)

// Direct TCP load balancers can retain the client's address. An explicit API
// range permits only the API listener, without borrowing agent/publication scope.
func TestDirectAPIIngressCIDRsDoNotOpenOtherListeners(t *testing.T) {
	for _, separate := range []bool{false, true} {
		args := []string{"--show-only", "templates/networkpolicy.yaml",
			"--set", "networkPolicy.ingress.ingressController.enabled=false",
			"--set", "networkPolicy.ingress.sameNamespace=false",
			"--set-string", "agentChannel.inClusterNamespace=",
			"--set", "agentChannel.enabled=false",
			"--set-json", `networkPolicy.ingress.allowedCIDRs=["192.0.2.0/24","2001:db8::/64"]`}
		if separate {
			args = append(args, "--set", "agentChannel.enabled=true",
				"--set-json", `agentChannel.allowedCIDRs=["198.51.100.0/24"]`,
				"--set", "publication.http.enabled=true",
				"--set", "publication.baseURL=http://pki.example.test",
				"--set-json", `publication.http.allowedCIDRs=["203.0.113.0/24"]`)
		}
		text, err := helmTemplate(t, args...)
		if err != nil {
			t.Fatal(err)
		}
		objects := decodeAllYAML(t, text)
		if len(objects) != 1 {
			t.Fatalf("expected exactly one rendered network policy, got %d", len(objects))
		}
		spec := objects[0]["spec"].(map[string]any)
		var ingress, egress bool
		for _, kind := range spec["policyTypes"].([]any) {
			ingress = ingress || kind == "Ingress"
			egress = egress || kind == "Egress"
		}
		if !ingress || !egress {
			t.Fatal("network policy lost its ingress or egress enforcement direction")
		}
		seen := map[string][]string{}
		for _, rule := range asMaps(spec["ingress"]) {
			if len(asMaps(rule["from"])) == 0 || len(asMaps(rule["ports"])) == 0 {
				t.Fatal("an ingress rule without source or port bounds would admit unintended traffic")
			}
			var peers []string
			for _, peer := range asMaps(rule["from"]) {
				block, ok := peer["ipBlock"].(map[string]any)
				if !ok || len(peer) != 1 {
					t.Fatal("API range introduced an unrequested pod or namespace source")
				}
				peers = append(peers, asString(block["cidr"]))
			}
			for _, port := range asMaps(rule["ports"]) {
				if port["protocol"] != "TCP" {
					t.Fatal("unexpected ingress transport")
				}
				seen[asString(port["port"])] = append(seen[asString(port["port"])], peers...)
			}
		}
		want := map[string][]string{"8443": {"192.0.2.0/24", "2001:db8::/64"}}
		if separate {
			want["8080"] = []string{"203.0.113.0/24"}
			want["9443"] = []string{"198.51.100.0/24"}
			want["9444"] = []string{"198.51.100.0/24"}
		}
		if !reflect.DeepEqual(seen, want) {
			t.Fatalf("listener source ranges = %v, want %v", seen, want)
		}
	}
}

func TestDirectAPIIngressWithoutSourcesStaysClosed(t *testing.T) {
	text, err := helmTemplate(t, "--show-only", "templates/networkpolicy.yaml",
		"--set", "networkPolicy.ingress.ingressController.enabled=false",
		"--set", "networkPolicy.ingress.sameNamespace=false",
		"--set", "agentChannel.enabled=false",
		"--set-json", `networkPolicy.ingress.allowedCIDRs=[]`)
	if err != nil {
		t.Fatal(err)
	}
	objects := decodeAllYAML(t, text)
	if len(objects) != 1 || len(asMaps(objects[0]["spec"].(map[string]any)["ingress"])) != 0 {
		t.Fatal("an empty API list introduced ingress without a source")
	}
}

func TestDirectAPIIngressCIDRValuesHaveTheRightShape(t *testing.T) {
	for _, wrong := range []string{`true`, `[8443]`, `[""]`, `["192.0.2.0/24","192.0.2.0/24"]`} {
		text, err := helmTemplate(t, "--set-json", "networkPolicy.ingress.allowedCIDRs="+wrong)
		if err == nil || !strings.Contains(text, "allowedCIDRs") {
			t.Fatalf("malformed API source values were not refused: %s", wrong)
		}
	}
}
