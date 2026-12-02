// SPDX-License-Identifier: BUSL-1.1

package kubernetes_test

import "testing"

func TestDefaultControllerCannotWriteTrustConfiguration(t *testing.T) {
	local := namedDoc(t, "Role", "trstctl-agent")
	cluster := clusterRole(t)
	for _, verb := range []string{"create", "update", "patch"} {
		if grantsResourceVerb(local, "", "configmaps", verb) {
			t.Errorf("default controller Role grants ConfigMap %s", verb)
		}
		if grantsResourceVerb(cluster, "trstctl.com", "trustbundles", verb) {
			t.Errorf("default controller ClusterRole grants TrustBundle %s", verb)
		}
		if grantsResourceVerb(cluster, "certificates.k8s.io", "clustertrustbundles", verb) {
			t.Errorf("default controller ClusterRole grants ClusterTrustBundle %s", verb)
		}
	}
}

func TestNodeAgentHasNoControllerRoleBinding(t *testing.T) {
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		binding := namedDoc(t, kind, "trstctl-agent")
		for _, raw := range binding["subjects"].([]any) {
			subject := raw.(map[string]any)
			if subject["name"] == "trstctl-agent" {
				t.Errorf("%s grants controller permissions to the node agent", kind)
			}
		}
	}
}

func TestTrustPublishingGrantsAreSeparateAndBoundToIssuerController(t *testing.T) {
	for _, tc := range []struct{ name, group, resource string }{
		{"trstctl-issuer-trust-rollouts", "trstctl.com", "trustbundles"},
		{"trstctl-issuer-clustertrustbundles", "certificates.k8s.io", "clustertrustbundles"},
	} {
		grant := namedClusterRole(t, tc.name)
		if !hasClusterRoleRule(grant, tc.group, tc.resource, "create", "update", "patch") {
			t.Errorf("opt-in grant lacks %s writes", tc.resource)
		}
		for _, other := range []struct{ group, resource string }{
			{"trstctl.com", "trustbundles"},
			{"certificates.k8s.io", "clustertrustbundles"},
		} {
			if other.resource != tc.resource && hasClusterRoleRule(grant, other.group, other.resource, "create") {
				t.Errorf("%s also grants %s writes", tc.name, other.resource)
			}
		}
		binding := namedDoc(t, "ClusterRoleBinding", tc.name)
		roleRef := binding["roleRef"].(map[string]any)
		if roleRef["kind"] != "ClusterRole" || roleRef["name"] != tc.name {
			t.Errorf("%s binding references %v", tc.name, roleRef)
		}
		subjects := binding["subjects"].([]any)
		if len(subjects) != 1 {
			t.Fatalf("%s grant has %d subjects, want 1", tc.name, len(subjects))
		}
		subject := subjects[0].(map[string]any)
		if subject["name"] != "trstctl-issuer-controller" || subject["namespace"] != "trstctl-agents" {
			t.Errorf("%s grant subject = %v", tc.name, subject)
		}
	}
}

func grantsResourceVerb(role map[string]any, group, resource, verb string) bool {
	for _, rule := range asMaps(role["rules"]) {
		groups, resources, verbs := asStringSlice(rule["apiGroups"]), asStringSlice(rule["resources"]), asStringSlice(rule["verbs"])
		if (contains(groups, group) || contains(groups, "*")) &&
			(contains(resources, resource) || contains(resources, "*")) &&
			(contains(verbs, verb) || contains(verbs, "*")) {
			return true
		}
	}
	return false
}
