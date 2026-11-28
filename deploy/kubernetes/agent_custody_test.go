// SPDX-License-Identifier: BUSL-1.1

package kubernetes_test

import (
	"strings"
	"testing"
)

func TestNodeAgentUsesLocalIdentityWithoutIssuerAuthority(t *testing.T) {
	if agentBinaryFlags(t)["k8s-secret"] {
		t.Fatal("agent identity publication must not be available as a command flag")
	}
	ds := daemonSet(t)
	pod := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if pod["automountServiceAccountToken"] != false {
		t.Fatal("node agent must not mount a Kubernetes API token")
	}
	container := pod["containers"].([]any)[0].(map[string]any)
	for _, arg := range asStringSlice(container["args"]) {
		for _, prefix := range []string{"--k8s", "--cert-manager-", "--bridge-signer-"} {
			if strings.HasPrefix(arg, prefix) {
				t.Errorf("node agent carries issuer mode flag %q", arg)
			}
		}
	}
	if hasSecretVolume(pod, "cert-manager-issuer", "trstctl-cert-manager-issuer", "token") {
		t.Error("node agent mounts issuer credentials")
	}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		binding := namedDoc(t, kind, "trstctl-agent")
		for _, raw := range binding["subjects"].([]any) {
			subject := raw.(map[string]any)
			if subject["name"] == "trstctl-agent" {
				t.Errorf("%s grants issuer permissions to node agents", kind)
			}
		}
	}
}

func TestIssuerControllerRunsWithDedicatedIdentityAndPermissions(t *testing.T) {
	deployment := namedDoc(t, "Deployment", "trstctl-issuer-controller")
	claim := namedDoc(t, "PersistentVolumeClaim", "trstctl-issuer-controller-identity")
	if claim["spec"].(map[string]any)["resources"] == nil {
		t.Fatal("issuer controller identity needs persistent storage")
	}
	spec := deployment["spec"].(map[string]any)
	if spec["replicas"] != 1 {
		t.Errorf("issuer controller replicas = %v, want 1", spec["replicas"])
	}
	if spec["strategy"].(map[string]any)["type"] != "Recreate" {
		t.Error("issuer controller must reuse its one persistent identity volume")
	}
	pod := spec["template"].(map[string]any)["spec"].(map[string]any)
	if pod["serviceAccountName"] != "trstctl-issuer-controller" {
		t.Errorf("issuer controller service account = %v", pod["serviceAccountName"])
	}
	container := pod["containers"].([]any)[0].(map[string]any)
	args := asStringSlice(container["args"])
	for _, want := range []string{"--k8s", "--cert-manager-controller", "--bridge-signer-token-file=/var/run/trstctl/cert-manager/token"} {
		if !contains(args, want) {
			t.Errorf("issuer controller missing %q", want)
		}
	}
	if !hasSecretVolume(pod, "cert-manager-issuer", "trstctl-cert-manager-issuer", "token") {
		t.Error("issuer controller has no signer token")
	}
	if !hasVolumeMount(container, "cert-manager-issuer", "/var/run/trstctl/cert-manager") {
		t.Error("issuer controller does not mount its signer token file")
	}
	if !hasEnvFromSecret(container, "TRSTCTL_BRIDGE_SIGNER_URL", "trstctl-cert-manager-issuer", "signer-url") {
		t.Error("issuer controller does not read its signer endpoint")
	}
	if !hasSecretVolume(pod, "bootstrap-token", "trstctl-issuer-controller-bootstrap", "token") {
		t.Error("issuer controller has no dedicated bootstrap token")
	}
	if !contains(args, "--name=trstctl-issuer-controller") {
		t.Error("issuer controller needs a stable registered identity")
	}
	if !contains(args, "--key=/var/lib/trstctl-agent/agent.key") || !contains(args, "--cert=/var/lib/trstctl-agent/agent.crt") {
		t.Error("issuer controller must retain its identity on the persistent volume")
	}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		binding := namedDoc(t, kind, "trstctl-agent")
		subject := binding["subjects"].([]any)[0].(map[string]any)
		if subject["name"] != "trstctl-issuer-controller" {
			t.Errorf("%s issuer subject = %v", kind, subject["name"])
		}
	}
}
