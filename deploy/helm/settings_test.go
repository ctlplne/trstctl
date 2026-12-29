// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"reflect"
	"strings"
	"testing"
)

// The chart has a value for the settings an install cannot run without. Every
// other one, single sign-on and the enrollment protocols among them, could not be
// set at all short of editing the templates, and the default-deny network policy
// kept an identity provider or a mail server out of reach with no way to open it.

func controlPlaneContainer(t *testing.T, values map[string]any) (container, podSpec map[string]any) {
	t.Helper()
	for _, object := range decodeAllYAML(t, renderControlPlaneDeployment(t, values)) {
		if object["kind"] != "Deployment" {
			continue
		}
		spec, _ := object["spec"].(map[string]any)
		pod, _ := spec["template"].(map[string]any)
		podSpec, _ = pod["spec"].(map[string]any)
		for _, c := range asMaps(podSpec["containers"]) {
			if c["name"] == "trstctl" {
				return c, podSpec
			}
		}
	}
	t.Fatal("no control-plane container rendered")
	return nil, nil
}

func named(items []map[string]any, name string) map[string]any {
	for _, item := range items {
		if item["name"] == name {
			return item
		}
	}
	return nil
}

func operatorSettings() map[string]any {
	values := defaultishValues()
	values["extraEnv"] = []any{
		map[string]any{"name": "TRSTCTL_AUTH_OIDC_ISSUER", "value": "https://login.example.com"},
		map[string]any{"name": "TRSTCTL_AUTH_OIDC_CLIENT_ID", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "sso", "key": "client-id"}}},
	}
	values["settingsFiles"] = map[string]any{"existingSecret": "trstctl-settings", "keys": []any{"oidc-client-secret", "smtp-password"}} // #nosec G101 -- the name of a Kubernetes Secret object; no credential value present (CWE-798)
	values["publication"] = map[string]any{"baseURL": "http://pki.example.com",
		"http": map[string]any{"enabled": true, "servicePort": 80, "allowedCIDRs": []any{"192.0.2.0/24"}}}
	policy := values["networkPolicy"].(map[string]any)
	policy["egress"] = map[string]any{"allowedCIDRs": []any{}, "extra": []any{map[string]any{
		"to":    []any{map[string]any{"ipBlock": map[string]any{"cidr": "203.0.113.0/24"}}},
		"ports": []any{map[string]any{"protocol": "TCP", "port": 443}},
	}}}
	return values
}

func TestOperatorSettingsReachTheControlPlane(t *testing.T) {
	container, pod := controlPlaneContainer(t, operatorSettings())
	env := asMaps(container["env"])
	if got := named(env, "TRSTCTL_AUTH_OIDC_ISSUER"); got["value"] != "https://login.example.com" {
		t.Errorf("issuer entry = %v", got)
	}
	from, _ := named(env, "TRSTCTL_AUTH_OIDC_CLIENT_ID")["valueFrom"].(map[string]any)
	if !reflect.DeepEqual(from, map[string]any{"secretKeyRef": map[string]any{"name": "sso", "key": "client-id"}}) {
		t.Errorf("client ID entry = %v, want its Secret reference kept", from)
	}
	if named(env, "TRSTCTL_POSTGRES_DSN") == nil {
		t.Error("the chart's own entries are gone")
	}

	mount := named(asMaps(container["volumeMounts"]), "settings-files")
	if mount["mountPath"] != "/etc/trstctl/settings" || mount["subPath"] != "material" || mount["readOnly"] != true {
		t.Errorf("settings mount = %v", mount)
	}
	secret, _ := named(asMaps(pod["volumes"]), "settings-files")["secret"].(map[string]any)
	var files []string
	for _, item := range asMaps(secret["items"]) {
		files = append(files, asString(item["key"])+"="+asString(item["path"]))
	}
	if secret["secretName"] != "trstctl-settings" || strings.Join(files, " ") != "oidc-client-secret=material/oidc-client-secret smtp-password=material/smtp-password" {
		t.Errorf("settings volume = %v", secret)
	}
	// The files are the control plane's: no other container sees them.
	for _, other := range asMaps(pod["containers"]) {
		if other["name"] != "trstctl" && named(asMaps(other["volumeMounts"]), "settings-files") != nil {
			t.Errorf("container %v mounts the operator's settings files", other["name"])
		}
	}
}

func TestCertificateStatusPublicationIsWiredEndToEnd(t *testing.T) {
	values := operatorSettings()
	data := renderConfigMapDataWithValues(t, values)
	requireLoaderKey(t, data, "TRSTCTL_CA_PUBLICATION_BASE_URL", "http://pki.example.com")
	requireLoaderKey(t, data, "TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL", "http://pki.example.com")
	requireLoaderKey(t, data, "TRSTCTL_CA_PUBLICATION_HTTP_ADDR", ":8080")

	container, _ := controlPlaneContainer(t, values)
	if port := named(asMaps(container["ports"]), "publication"); asString(port["containerPort"]) != "8080" {
		t.Errorf("container port = %v, want the 8080 the control plane listens on", port)
	}
	service := renderSimpleObj(t, "service.yaml", values)
	if servicePorts(t, service)["publication"] != 80 {
		t.Errorf("service ports = %v, want publication on 80", servicePorts(t, service))
	}
	spec, _ := service["spec"].(map[string]any)
	if target := named(asMaps(spec["ports"]), "publication")["targetPort"]; target != "publication" {
		t.Errorf("service target = %v", target)
	}

	rules := 0
	for _, rule := range policyRules(t, values, "ingress") {
		for _, port := range asMaps(rule["ports"]) {
			if asString(port["port"]) != "8080" {
				continue
			}
			rules++
			var cidrs []string
			for _, from := range asMaps(rule["from"]) {
				if block, ok := from["ipBlock"].(map[string]any); ok {
					cidrs = append(cidrs, asString(block["cidr"]))
				}
			}
			if strings.Join(cidrs, " ") != "192.0.2.0/24" || len(asMaps(rule["from"])) < 2 {
				t.Errorf("publication is admitted from %v, want the ingress controller and the configured clients", rule["from"])
			}
		}
	}
	if rules != 1 {
		t.Errorf("%d ingress rules admit the publication port, want one", rules)
	}
}

func policyRules(t *testing.T, values map[string]any, direction string) []map[string]any {
	t.Helper()
	spec, _ := renderSimpleObj(t, "networkpolicy.yaml", values)["spec"].(map[string]any)
	return asMaps(spec[direction])
}

func TestExtraEgressOpensOnlyWhatItNames(t *testing.T) {
	before, after := policyRules(t, defaultishValues(), "egress"), policyRules(t, operatorSettings(), "egress")
	if len(after) != len(before)+1 {
		t.Fatalf("%d egress rules, want the chart's %d and one more", len(after), len(before))
	}
	extra := after[len(after)-1]
	to, ports := asMaps(extra["to"]), asMaps(extra["ports"])
	if len(to) != 1 || len(ports) != 1 || asString(ports[0]["port"]) != "443" ||
		!reflect.DeepEqual(to[0], map[string]any{"ipBlock": map[string]any{"cidr": "203.0.113.0/24"}}) {
		t.Errorf("extra egress rule = %v", extra)
	}
}

// With no source to admit, the publication rule is left out. An empty "from"
// would admit everyone.
func TestPublicationWithoutAnySourceStaysClosed(t *testing.T) {
	values := operatorSettings()
	values["publication"].(map[string]any)["http"].(map[string]any)["allowedCIDRs"] = []any{}
	policy := values["networkPolicy"].(map[string]any)
	policy["ingress"] = map[string]any{"ingressController": map[string]any{"enabled": false}, "sameNamespace": false}
	policy["allowedIngressNamespaces"] = []any{}
	for _, rule := range policyRules(t, values, "ingress") {
		for _, port := range asMaps(rule["ports"]) {
			if asString(port["port"]) == "8080" {
				t.Errorf("rule %v admits the publication port", rule)
			}
		}
	}
}

func TestOperatorSettingsAreAbsentByDefault(t *testing.T) {
	container, pod := controlPlaneContainer(t, defaultishValues())
	if named(asMaps(container["ports"]), "publication") != nil || named(asMaps(container["volumeMounts"]), "settings-files") != nil ||
		named(asMaps(pod["volumes"]), "settings-files") != nil {
		t.Error("a default install opens the publication port or mounts settings files")
	}
	if _, ok := servicePorts(t, renderSimpleObj(t, "service.yaml", defaultishValues()))["publication"]; ok {
		t.Error("a default Service exposes the publication port")
	}
	for key := range renderConfigMapData(t) {
		if strings.HasPrefix(key, "TRSTCTL_CA_PUBLICATION") || key == "TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL" {
			t.Errorf("a default install sets %s", key)
		}
	}
}

// Naming a Secret without its keys would mount nothing, and the settings that
// point into it would fail only once the pods run.
func TestSettingsFilesNeedTheirKeys(t *testing.T) {
	values := productionishValues()
	values["settingsFiles"] = map[string]any{"existingSecret": "trstctl-settings", "keys": []any{}} // #nosec G101 -- the name of a Kubernetes Secret object; no credential value present (CWE-798)
	if err := renderRequiredInputsGuard(t, values); err == nil || !strings.Contains(err.Error(), "settingsFiles.keys") {
		t.Fatalf("chart guard = %v, want it to ask for settingsFiles.keys", err)
	}
	values["settingsFiles"] = map[string]any{"existingSecret": "trstctl-settings", "keys": []any{"oidc-client-secret"}} // #nosec G101 -- the name of a Kubernetes Secret object; no credential value present (CWE-798)
	if err := renderRequiredInputsGuard(t, values); err != nil {
		t.Fatalf("a complete settingsFiles was refused: %v", err)
	}
}
