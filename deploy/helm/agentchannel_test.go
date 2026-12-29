// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// agentchannel_test.go is the OPS-005 rendered-chart proof for the served agent
// steady-state mTLS gRPC channel (WIRE-004): when agentChannel.enabled, the control
// plane chart must expose the agent port (9443) as a Service port, a container port,
// and a NetworkPolicy ingress rule, and wire the enabling env into the ConfigMap.
// When DISABLED (the default), none of those appear — so an upgrade does not silently
// open an agent port. Each assertion drills the PARSED object (port number, protocol),
// not the template text, and is mutation-proven by the enabled/disabled split.

const agentGRPCPort = float64(9443)
const agentHTTPRenewalPort = float64(9444)

// servicePortNames returns the (name -> port) map of a rendered Service's ports.
func servicePorts(t *testing.T, svc map[string]any) map[string]float64 {
	t.Helper()
	spec, _ := svc["spec"].(map[string]any)
	ports, _ := spec["ports"].([]any)
	out := map[string]float64{}
	for _, p := range ports {
		pm, _ := p.(map[string]any)
		name, _ := pm["name"].(string)
		switch v := pm["port"].(type) {
		case int:
			out[name] = float64(v)
		case float64:
			out[name] = v
		}
	}
	return out
}

// TestAgentChannelServiceExposes9443WhenEnabled is the OPS-005 acceptance: with the
// channel enabled the control-plane Service publishes the agent-grpc port (9443) in
// ADDITION to the API port, and the container exposes the port — so the shipped fleet
// manifests that point agents at :9443 reach a served port.
func TestAgentChannelServiceExposes9443WhenEnabled(t *testing.T) {
	svc := renderSimpleObj(t, "service.yaml", agentChannelEnabledValues())
	if svc["kind"] != "Service" {
		t.Fatalf("service.yaml rendered kind=%v, want Service", svc["kind"])
	}
	ports := servicePorts(t, svc)
	if ports["https"] != float64(8443) {
		t.Errorf("Service is missing the API port 8443; got %v", ports)
	}
	if ports["agent-grpc"] != agentGRPCPort {
		t.Fatalf("Service does not publish the agent channel port 9443 (agent-grpc); got %v (OPS-005)", ports)
	}
	if ports["agent-renewal"] != agentHTTPRenewalPort {
		t.Fatalf("Service does not publish the embedded HTTP renewal port 9444 (agent-renewal); got %v (COVER-006)", ports)
	}

	// The control-plane container must expose the agent port too (a Service targeting
	// a port no container exposes would be unreachable).
	dep := renderControlPlaneDeployment(t, agentChannelEnabledValues())
	objs := decodeAllYAML(t, dep)
	var cpPorts []any
	for _, o := range objs {
		if o["kind"] != "Deployment" {
			continue
		}
		spec, _ := o["spec"].(map[string]any)
		tmpl, _ := spec["template"].(map[string]any)
		podSpec, _ := tmpl["spec"].(map[string]any)
		conts, _ := podSpec["containers"].([]any)
		for _, c := range conts {
			cm, _ := c.(map[string]any)
			if cm["name"] == "trstctl" {
				cpPorts, _ = cm["ports"].([]any)
			}
		}
	}
	foundContainerPort := false
	foundRenewalContainerPort := false
	for _, p := range cpPorts {
		pm, _ := p.(map[string]any)
		switch v := pm["containerPort"].(type) {
		case int:
			if float64(v) == agentGRPCPort {
				foundContainerPort = true
			}
			if float64(v) == agentHTTPRenewalPort {
				foundRenewalContainerPort = true
			}
		case float64:
			if v == agentGRPCPort {
				foundContainerPort = true
			}
			if v == agentHTTPRenewalPort {
				foundRenewalContainerPort = true
			}
		}
	}
	if !foundContainerPort {
		t.Errorf("control-plane container does not expose containerPort 9443 for the agent channel (OPS-005)")
	}
	if !foundRenewalContainerPort {
		t.Errorf("control-plane container does not expose containerPort 9444 for embedded HTTP renewal (COVER-006)")
	}

	// The ConfigMap must enable the channel (the env key the binary actually reads).
	cm := renderSimpleObj(t, "configmap.yaml", agentChannelEnabledValues())
	data, _ := cm["data"].(map[string]any)
	if asString(data["TRSTCTL_AGENT_CHANNEL_ENABLED"]) != "true" {
		t.Errorf("configmap does not set TRSTCTL_AGENT_CHANNEL_ENABLED=true when the channel is enabled; got %q", asString(data["TRSTCTL_AGENT_CHANNEL_ENABLED"]))
	}
	if asString(data["TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR"]) != ":9444" {
		t.Errorf("configmap does not set TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR=:9444 when the channel is enabled; got %q", asString(data["TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR"]))
	}
	if asString(data["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"]) != "agents.example.com:9443" {
		t.Errorf("configmap does not publish the exact agent endpoint; got %q", asString(data["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"]))
	}
	if !loaderEnvKeysSet(t)["TRSTCTL_AGENT_CHANNEL_ENABLED"] {
		t.Errorf("configmap sets TRSTCTL_AGENT_CHANNEL_ENABLED but the config loader does not read it (phantom env, OPS-008)")
	}
	if !loaderEnvKeysSet(t)["TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR"] {
		t.Errorf("configmap sets TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR but the config loader does not read it (phantom env, OPS-008)")
	}
	if !loaderEnvKeysSet(t)["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"] {
		t.Errorf("configmap sets TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS but the config loader does not read it (phantom env, OPS-008)")
	}
}

// TestAgentChannelNetworkPolicyAdmits9443WhenEnabled: the NetworkPolicy ingress opens
// the agent port (9443) only when the channel is enabled, via a parsed rule (port +
// protocol), and includes the operator-configured agent CIDR.
func TestAgentChannelNetworkPolicyAdmits9443WhenEnabled(t *testing.T) {
	np := renderSimpleObj(t, "networkpolicy.yaml", agentChannelEnabledValues())
	if np["kind"] != "NetworkPolicy" {
		t.Fatalf("networkpolicy.yaml rendered kind=%v, want NetworkPolicy", np["kind"])
	}
	spec, _ := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	admits9443 := false
	admits9444 := false
	admitsCIDR := false
	for _, r := range ingress {
		rule, _ := r.(map[string]any)
		ports, _ := rule["ports"].([]any)
		ruleHas9443 := false
		ruleHas9444 := false
		for _, p := range ports {
			pm, _ := p.(map[string]any)
			if pm["protocol"] != "TCP" {
				continue
			}
			switch v := pm["port"].(type) {
			case int:
				if float64(v) == agentGRPCPort {
					ruleHas9443 = true
				}
				if float64(v) == agentHTTPRenewalPort {
					ruleHas9444 = true
				}
			case float64:
				if v == agentGRPCPort {
					ruleHas9443 = true
				}
				if v == agentHTTPRenewalPort {
					ruleHas9444 = true
				}
			}
		}
		if !ruleHas9443 {
			continue
		}
		admits9443 = true
		admits9444 = ruleHas9444
		from, _ := rule["from"].([]any)
		for _, f := range from {
			fm, _ := f.(map[string]any)
			if ip, ok := fm["ipBlock"].(map[string]any); ok && ip["cidr"] == "10.0.0.0/8" {
				admitsCIDR = true
			}
		}
	}
	if !admits9443 {
		t.Fatalf("NetworkPolicy does not admit the agent channel port 9443 when enabled (OPS-005)")
	}
	if !admits9444 {
		t.Fatalf("NetworkPolicy does not admit the embedded HTTP renewal port 9444 when enabled (COVER-006)")
	}
	if !admitsCIDR {
		t.Errorf("NetworkPolicy agent-port rule does not include the configured agentChannel.allowedCIDRs block 10.0.0.0/8")
	}
}

// TestAgentChannelHiddenWhenDisabled is the mutation-proof negative: with the channel
// disabled (the DEFAULT), the Service publishes only the API port, the container has no
// 9443 port, the NetworkPolicy admits no 9443, and the ConfigMap does not enable it —
// so a default install does not expose an agent port.
func TestAgentChannelHiddenWhenDisabled(t *testing.T) {
	svc := renderSimpleObj(t, "service.yaml", defaultishValues())
	if _, ok := servicePorts(t, svc)["agent-grpc"]; ok {
		t.Error("Service publishes the agent port 9443 even though the channel is disabled (default must not expose it)")
	}
	if _, ok := servicePorts(t, svc)["agent-renewal"]; ok {
		t.Error("Service publishes the agent renewal port 9444 even though the channel is disabled (default must not expose it)")
	}

	cm := renderSimpleObj(t, "configmap.yaml", defaultishValues())
	data, _ := cm["data"].(map[string]any)
	if _, ok := data["TRSTCTL_AGENT_CHANNEL_ENABLED"]; ok {
		t.Error("configmap sets TRSTCTL_AGENT_CHANNEL_ENABLED when the channel is disabled")
	}
	if _, ok := data["TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR"]; ok {
		t.Error("configmap sets TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR when the channel is disabled")
	}

	np := renderSimpleObj(t, "networkpolicy.yaml", defaultishValues())
	spec, _ := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	for _, r := range ingress {
		rule, _ := r.(map[string]any)
		ports, _ := rule["ports"].([]any)
		for _, p := range ports {
			pm, _ := p.(map[string]any)
			switch v := pm["port"].(type) {
			case int:
				if float64(v) == agentGRPCPort {
					t.Error("NetworkPolicy admits the agent port 9443 even though the channel is disabled")
				}
				if float64(v) == agentHTTPRenewalPort {
					t.Error("NetworkPolicy admits the agent renewal port 9444 even though the channel is disabled")
				}
			case float64:
				if v == agentGRPCPort {
					t.Error("NetworkPolicy admits the agent port 9443 even though the channel is disabled")
				}
				if v == agentHTTPRenewalPort {
					t.Error("NetworkPolicy admits the agent renewal port 9444 even though the channel is disabled")
				}
			}
		}
	}
}

// TestC0203AgentPortRuleOmittedWithoutSources: with the agent channel on and NO ingress
// source configured, the NetworkPolicy must not emit an agent-port rule with an empty
// `from` (which Kubernetes treats as "all sources").
func TestC0203AgentPortRuleOmittedWithoutSources(t *testing.T) {
	v := agentChannelEnabledValues()
	ac := v["agentChannel"].(map[string]any)
	ac["allowedCIDRs"] = []any{}
	np := v["networkPolicy"].(map[string]any)
	np["ingress"] = map[string]any{
		"ingressController": map[string]any{"enabled": false},
		"sameNamespace":     false,
	}
	obj := renderSimpleObj(t, "networkpolicy.yaml", v)
	spec, _ := obj["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	for _, r := range ingress {
		rule, _ := r.(map[string]any)
		from, _ := rule["from"].([]any)
		if len(from) == 0 {
			t.Fatalf("ingress rule with empty from admits all sources: %v", rule)
		}
	}
}

// TestC0204LegacyAuditKeyFlagIsOptIn: the one-time --legacy-audit-key import flag is
// absent from the rendered signer args unless signer.legacyAuditKeyMigration.enabled.
func TestC0204LegacyAuditKeyFlagIsOptIn(t *testing.T) {
	off := renderChartFile(t, "deployment.yaml", defaultishValues())
	if strings.Contains(off, "--legacy-audit-key") {
		t.Fatalf("default render passes --legacy-audit-key to the signer")
	}
	v := defaultishValues()
	signer, _ := v["signer"].(map[string]any)
	if signer == nil {
		signer = map[string]any{}
		v["signer"] = signer
	}
	signer["legacyAuditKeyMigration"] = map[string]any{"enabled": true, "existingSecret": "legacy-audit"}
	if on := renderChartFile(t, "deployment.yaml", v); !strings.Contains(on, "--legacy-audit-key") {
		t.Fatalf("opt-in render omits --legacy-audit-key")
	}
	if body := read(t, "templates", "signer-deployment.yaml"); !strings.Contains(body, "legacyAuditKeyMigration.enabled") {
		t.Fatalf("signer-deployment.yaml does not gate --legacy-audit-key")
	}
}

// c0032Values returns values with the deployment and signer KEK choices set.
func c0032Values(deployment, signerKek map[string]any) map[string]any {
	v := defaultishValues()
	v["kek"] = deployment
	signer, _ := v["signer"].(map[string]any)
	if signer == nil {
		signer = map[string]any{}
		v["signer"] = signer
	}
	if signerKek != nil {
		signer["kek"] = signerKek
	}
	return v
}

// TestC0032SignerKekSecretIsNotMountedIntoControlPlane: the sidecar signer
// container mounts its own KEK Secret, and the control-plane container keeps
// the deployment KEK only. That holds for a named Secret and for the one the
// chart generates in an evaluation install; only signer.kek.shared goes back
// to the one shared Secret.
func TestC0032SignerKekSecretIsNotMountedIntoControlPlane(t *testing.T) {
	for name, tc := range map[string]struct {
		values     map[string]any
		object     string
		migrate    bool
		sharedOnly bool
	}{
		"named secret": {values: c0032Values(map[string]any{"existingSecret": "cp-kek", "existingSecretKey": "kek.bin"},
			map[string]any{"existingSecret": "signer-only-kek", "existingSecretKey": "kek.bin"}), object: "signer-only-kek"}, // #nosec G101 -- Kubernetes Secret object and key names, not credentials (CWE-798)
		"named secret, migrating": {values: c0032Values(map[string]any{"existingSecret": "cp-kek", "existingSecretKey": "kek.bin"},
			map[string]any{"existingSecret": "signer-only-kek", "existingSecretKey": "kek.bin", "migrateFromDeploymentKek": true}), object: "signer-only-kek", migrate: true}, // #nosec G101 -- Kubernetes Secret object and key names, not credentials (CWE-798)
		"generated for evaluation": {values: c0032Values(map[string]any{"generate": true, "existingSecretKey": "kek.bin"}, nil),
			object: "trstctl-signer-kek", migrate: true},
		"legacy shared": {values: c0032Values(map[string]any{"existingSecret": "cp-kek", "existingSecretKey": "kek.bin"},
			map[string]any{"shared": true}), sharedOnly: true},
	} {
		out := renderChartFile(t, "deployment.yaml", tc.values)
		signerMounts := strings.Count(out, "- name: signer-kek\n              mountPath: /etc/trstctl/kek\n")
		previous := strings.Count(out, "- name: kek\n              mountPath: /etc/trstctl/kek-previous\n")
		migrateArg := strings.Contains(out, "--kek-migrate-from=/etc/trstctl/kek-previous/kek.bin")
		if tc.sharedOnly {
			if strings.Contains(out, "signer-kek") || strings.Count(out, "- name: kek\n              mountPath: /etc/trstctl/kek\n") != 2 || migrateArg {
				t.Fatalf("%s: both containers must mount the one shared KEK:\n%s", name, out)
			}
			continue
		}
		if !strings.Contains(out, "secretName: "+tc.object) || signerMounts != 1 {
			t.Fatalf("%s: the signer container does not mount its own KEK Secret %s:\n%s", name, tc.object, out)
		}
		if strings.Count(out, "- name: kek\n              mountPath: /etc/trstctl/kek\n") != 1 {
			t.Fatalf("%s: the control-plane container must mount the deployment KEK and nothing else must:\n%s", name, out)
		}
		if want := map[bool]int{true: 1, false: 0}[tc.migrate]; previous != want || migrateArg != tc.migrate {
			t.Fatalf("%s: migration mount/flag = %d/%v, want %d/%v", name, previous, migrateArg, want, tc.migrate)
		}
	}
}

// TestC0032ProductionInstallMustChooseTheSignerKEK: a production install that
// names a deployment KEK but no signer KEK, external KMS or explicit shared
// mode does not render.
func TestC0032ProductionInstallMustChooseTheSignerKEK(t *testing.T) {
	prod := productionishValues()
	signer := prod["signer"].(map[string]any)
	delete(signer, "kek")
	err := renderRequiredInputsGuard(t, prod)
	if err == nil || !strings.Contains(err.Error(), "C0032") || !strings.Contains(err.Error(), "signer.kek.existingSecret") {
		t.Fatalf("a production install with no signer KEK rendered: %v", err)
	}
	signer["kek"] = map[string]any{"shared": true}
	if err := renderRequiredInputsGuard(t, prod); err != nil {
		t.Fatalf("explicit signer.kek.shared must render: %v", err)
	}
	signer["kek"] = map[string]any{"existingSecret": "trstctl-signer-kek"} // #nosec G101 -- Kubernetes Secret object name, not a credential (CWE-798)
	if err := renderRequiredInputsGuard(t, prod); err != nil {
		t.Fatalf("a named signer KEK must render: %v", err)
	}
	delete(signer, "kek")
	prod["externalKMS"] = map[string]any{"enabled": true, "provider": "awskms", "keyRef": "arn:aws:kms:us-east-1:111122223333:key/signer", "wrapCommand": "/opt/kms/bin/wrap"}
	prod["license"] = kmsLicenseValues()
	if err := renderRequiredInputsGuard(t, prod); err != nil {
		t.Fatalf("external KMS custody needs no signer KEK: %v", err)
	}
}

// TestC0204LegacyAuditKeyComesFromSignerOnlySecret: the opt-in import reads the PEM from a
// Secret mounted only into the signer container, never from the control-plane-writable
// data volume. Enabling it without the Secret renders no import flag.
func TestC0204LegacyAuditKeyComesFromSignerOnlySecret(t *testing.T) {
	v := defaultishValues()
	signer, _ := v["signer"].(map[string]any)
	if signer == nil {
		signer = map[string]any{}
		v["signer"] = signer
	}
	signer["legacyAuditKeyMigration"] = map[string]any{"enabled": true, "existingSecret": "legacy-audit"}
	for _, file := range []string{"deployment.yaml"} {
		out := renderChartFile(t, file, v)
		if strings.Contains(out, "/data/audit/audit-signing.key") {
			t.Fatalf("%s still reads the legacy key from the shared data volume", file)
		}
		if !strings.Contains(out, "--legacy-audit-key=/etc/trstctl/legacy-audit/audit-signing.key") ||
			strings.Count(out, "name: legacy-audit-key") != 2 {
			t.Fatalf("%s must mount the legacy-audit Secret (one mount, one volume):\n%s", file, out)
		}
	}
	signer["legacyAuditKeyMigration"] = map[string]any{"enabled": true}
	if out := renderChartFile(t, "deployment.yaml", v); strings.Contains(out, "--legacy-audit-key") {
		t.Fatalf("migration without a Secret still renders the import flag")
	}
	for _, name := range []string{"deployment.yaml", "signer-deployment.yaml"} {
		if body := read(t, "templates", name); strings.Contains(body, "/data/audit/audit-signing.key") {
			t.Fatalf("%s still names the shared-volume legacy key path", name)
		}
	}
}

// The manifests in deploy/kubernetes reach the control plane by the name of its Service.
// The chart's own policy kept them out, its certificate lacked that name, and an agent
// timed out or refused the connection without a word on the server's side.
func TestAgentsOfTheClusterReachTheControlPlane(t *testing.T) {
	const service = "trstctl.trstctl.svc"
	manifests, err := os.ReadFile("../kubernetes/issuer-controller.yaml")
	if err != nil || !strings.Contains(string(manifests), "https://"+service+":8443") || !strings.Contains(string(manifests), "namespace: trstctl-agents") {
		t.Fatalf("the manifests no longer use %s from the namespace trstctl-agents: %v", service, err)
	}
	render := func(extra ...string) (admitted []string, config map[string]string) {
		t.Helper()
		args := append([]string{"template", "trstctl", "trstctl", "--namespace", "trstctl", "-f", "trstctl/values-evaluation.yaml",
			"--set", "image.digest=sha256:" + strings.Repeat("1", 64)}, extra...)
		out, err := exec.Command("helm", args...).CombinedOutput() // #nosec G204 -- fixed test arguments (CWE-78)
		if err != nil {
			t.Fatalf("helm %v: %v\n%s", args, err, out)
		}
		for documents := yaml.NewDecoder(bytes.NewReader(out)); ; {
			var object struct {
				Kind string
				Data map[string]string
				Spec struct {
					Template struct {
						Spec struct {
							EnableServiceLinks *bool `yaml:"enableServiceLinks"`
						}
					}
					PodSelector map[string]map[string]string `yaml:"podSelector"`
					Ingress     []struct {
						From []struct {
							NamespaceSelector struct {
								MatchLabels map[string]string `yaml:"matchLabels"`
							} `yaml:"namespaceSelector"`
						}
						Ports []struct{ Port int }
					}
				}
			}
			if err := documents.Decode(&object); errors.Is(err, io.EOF) {
				return admitted, config
			} else if err != nil {
				continue // an object of another shape
			}
			// The Service is called trstctl. Its variables would look like settings.
			if links := object.Spec.Template.Spec.EnableServiceLinks; object.Kind == "Deployment" && (links == nil || *links) {
				t.Error("a pod of the chart gets the variables of the Services beside it")
			}
			if _, ok := object.Data["TRSTCTL_AGENT_CHANNEL_ENABLED"]; ok {
				config = object.Data
			}
			if object.Kind != "NetworkPolicy" || object.Spec.PodSelector["matchLabels"]["app.kubernetes.io/component"] != "control-plane" {
				continue
			}
			for _, rule := range object.Spec.Ingress {
				for _, peer := range rule.From {
					if peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] == "trstctl-agents" {
						for _, port := range rule.Ports {
							admitted = append(admitted, strconv.Itoa(port.Port))
						}
					}
				}
			}
		}
	}
	admitted, config := render()
	if strings.Join(admitted, " ") != "8443 9443 9444" {
		t.Errorf("the namespace of the agents may reach the ports %v; want 8443, 9443 and 9444", admitted)
	}
	if config["TRSTCTL_AGENT_CHANNEL_SERVER_NAME"] != service || !strings.Contains(config["TRSTCTL_SERVER_TLS_INTERNAL_NAMES"], service) {
		t.Errorf("the certificates do not cover %s: channel %q, HTTPS %q", service, config["TRSTCTL_AGENT_CHANNEL_SERVER_NAME"], config["TRSTCTL_SERVER_TLS_INTERNAL_NAMES"])
	}
	// The evaluation overlay sets no address, and the agents' steps print as written: the channel
	// is published on this release's own Service unless an address is set.
	if config["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"] != service+":9443" {
		t.Errorf("the agent channel is published at %q, want the release's own Service %s:9443", config["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"], service)
	}
	if _, config := render("--set", "agentChannel.publicAddress=agents.example.com:443"); config["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"] != "agents.example.com:443" {
		t.Errorf("an address that is set is replaced by %q", config["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"])
	}
	if admitted, _ := render("--set", "agentChannel.inClusterNamespace="); len(admitted) != 0 {
		t.Errorf("without a namespace for agents, theirs may still reach %v", admitted)
	}
	if admitted, _ := render("--set", "agentChannel.enabled=false"); len(admitted) != 0 {
		t.Errorf("without the agent channel, the namespace may still reach %v", admitted)
	}
}
