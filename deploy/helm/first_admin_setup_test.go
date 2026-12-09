// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"strings"
	"testing"
)

func TestFirstAdminSetupOffKeepsTheProvidedCodeOutOfThePod(t *testing.T) {
	resourceName := "first-admin-bootstrap"
	v := defaultishValues()
	v["setup"] = map[string]any{"firstRun": "off", "existingSecret": resourceName}
	data := renderConfigMapDataWithValues(t, v)
	requireLoaderKey(t, data, "TRSTCTL_SETUP_FIRST_RUN", "off")
	if _, set := data["TRSTCTL_SETUP_SECRET_FILE"]; set {
		t.Fatal("disabled setup still configures a claim code")
	}
	deploy := renderControlPlaneDeployment(t, v)
	notes := renderChartFile(t, "NOTES.txt", v)
	if strings.Contains(deploy, "first-admin-code") || strings.Contains(deploy, resourceName) || strings.Contains(notes, resourceName) || strings.Contains(notes, "trstctl setup-link") {
		t.Fatal("disabled setup still mounts a code or offers a claim")
	}
}

func TestFirstAdministratorSetupDelivery(t *testing.T) {
	const mount = "/etc/trstctl/setup"
	for _, tc := range []struct{ name, secret, key string }{
		{name: "generated link"},
		{name: "projected code", secret: "operator-bootstrap", key: "team-code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := defaultishValues()
			if tc.secret != "" {
				v["setup"] = map[string]any{"existingSecret": tc.secret, "existingSecretKey": tc.key}
			}
			data := renderConfigMapDataWithValues(t, v)
			requireLoaderKey(t, data, "TRSTCTL_SETUP_LINK_FILE", "/data/setup/first-admin-link.txt")
			objects := decodeAllYAML(t, renderControlPlaneDeployment(t, v))
			var pod map[string]any
			for _, item := range objects {
				if item["kind"] == "Deployment" {
					spec := item["spec"].(map[string]any)
					pod = spec["template"].(map[string]any)["spec"].(map[string]any)
				}
			}
			if pod == nil {
				t.Fatal("missing control-plane Deployment")
			}
			volume := volumeNamed(pod, "first-admin-code")
			notes := renderChartFile(t, "NOTES.txt", v)
			if tc.secret == "" {
				if volume != nil || data["TRSTCTL_SETUP_SECRET_FILE"] != "" || !strings.Contains(notes, "trstctl setup-link") {
					t.Fatal("generated setup link must be retrievable from the control plane")
				}
				return
			}
			requireLoaderKey(t, data, "TRSTCTL_SETUP_SECRET_FILE", mount+"/claim-code")
			requireSecretDefaultMode(t, pod, "first-admin-code", 0o440)
			secret := volume["secret"].(map[string]any)
			items := asMaps(secret["items"])
			if secret["secretName"] != tc.secret || len(items) != 1 || items[0]["key"] != tc.key || items[0]["path"] != "material/claim-code" {
				t.Fatalf("incorrect setup Secret projection: %+v", volume)
			}
			var mounted bool
			for _, container := range asMaps(pod["containers"]) {
				for _, m := range asMaps(container["volumeMounts"]) {
					if m["name"] == "first-admin-code" {
						if container["name"] != "trstctl" || m["mountPath"] != mount || m["subPath"] != "material" || m["readOnly"] != true {
							t.Fatal("only the control plane may read the setup code")
						}
						mounted = true
					}
				}
			}
			if !mounted || !strings.Contains(notes, tc.secret) || !strings.Contains(notes, tc.key) || strings.Contains(notes, "trstctl setup-link") {
				t.Fatal("missing mounted setup Secret or incorrect operator instructions")
			}
		})
	}
}
