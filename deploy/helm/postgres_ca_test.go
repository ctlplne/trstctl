// SPDX-License-Identifier: BUSL-1.1

package helm

import "testing"

func TestPostgresPrivateCAMountContainsOnlyThePublicCertificate(t *testing.T) {
	values := defaultishValues()
	values["postgres"] = map[string]any{"mode": "external", "existingSecret": "db-connection", "existingSecretKey": "dsn", "caKey": "cluster-root"}
	for _, obj := range decodeAllYAML(t, renderControlPlaneDeployment(t, values)) {
		if obj["kind"] != "Deployment" {
			continue
		}
		spec := obj["spec"].(map[string]any)
		pod := spec["template"].(map[string]any)["spec"].(map[string]any)
		requireSecretDefaultMode(t, pod, "postgres-ca", 0o440)
		volume := volumeNamed(pod, "postgres-ca")["secret"].(map[string]any)
		items := asMaps(volume["items"])
		if volume["secretName"] != "db-connection" || len(items) != 1 || items[0]["key"] != "cluster-root" || items[0]["path"] != "ca.crt" {
			t.Fatal("the database trust mount must project only the selected public CA")
		}
		containers := asMaps(pod["containers"])
		if hasMountPath(containerNamed(containers, "signer"), "/etc/trstctl/postgres") {
			t.Fatal("the signer mounted database configuration")
		}
		for _, mount := range asMaps(containerNamed(containers, "trstctl")["volumeMounts"]) {
			if mount["name"] == "postgres-ca" && mount["mountPath"] == "/etc/trstctl/postgres" && mount["readOnly"] == true {
				return
			}
		}
		t.Fatal("the control plane must mount the database CA read-only")
	}
	t.Fatal("missing control-plane Deployment")
}
