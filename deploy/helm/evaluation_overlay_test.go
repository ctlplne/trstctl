// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func evaluationValues(t *testing.T) map[string]any {
	t.Helper()
	var values, overlay map[string]any
	if err := yaml.Unmarshal([]byte(read(t, "values.yaml")), &values); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(read(t, "values-evaluation.yaml")), &overlay); err != nil {
		t.Fatal(err)
	}
	return mergeValues(values, overlay)
}

// The overlay runs on a cluster with one node and needs no step by hand: the signer
// trusts the control plane before either serves. Only an evaluation, where the
// control plane authorizes its own signing, gets that.
func TestEvaluationOverlayRunsOnOneNodeWithoutAnOperatorStep(t *testing.T) {
	values := evaluationValues(t)
	var deployment struct {
		Spec struct {
			Replicas int `yaml:"replicas"`
			Strategy struct {
				Type string `yaml:"type"`
			} `yaml:"strategy"`
			Template struct {
				Spec struct {
					InitContainers []struct {
						Name    string           `yaml:"name"`
						Command []string         `yaml:"command"`
						Args    []string         `yaml:"args"`
						Env     []map[string]any `yaml:"env"`
					} `yaml:"initContainers"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	rendered := renderControlPlaneDeployment(t, values)
	documents := yaml.NewDecoder(strings.NewReader(rendered))
	if err := documents.Decode(&deployment); err != nil {
		t.Fatalf("%v\n%s", err, rendered)
	}
	if deployment.Spec.Replicas != 1 || deployment.Spec.Strategy.Type != "Recreate" {
		t.Fatalf("replicas %d, strategy %q", deployment.Spec.Replicas, deployment.Spec.Strategy.Type)
	}
	for {
		var claim struct {
			Kind string `yaml:"kind"`
			Spec struct {
				AccessModes []string `yaml:"accessModes"`
			} `yaml:"spec"`
		}
		if err := documents.Decode(&claim); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if claim.Kind == "PersistentVolumeClaim" && strings.Join(claim.Spec.AccessModes, ",") != "ReadWriteOnce" {
			t.Fatalf("a claim asks for %v, which one-node storage does not offer", claim.Spec.AccessModes)
		}
	}
	init := deployment.Spec.Template.Spec.InitContainers
	if len(init) != 2 || init[0].Name != "verdict-key" || init[1].Name != "signer-trust" {
		t.Fatalf("init containers = %+v", init)
	}
	data := renderConfigMapDataWithValues(t, values)
	requireLoaderKey(t, data, "TRSTCTL_POSTGRES_ALLOW_PLAINTEXT", "true")
	// The key the first container writes is the one the second reads and the control
	// plane later signs with.
	store := data["TRSTCTL_SIGNER_KEY_STORE_DIR"]
	exported := false
	for _, entry := range init[0].Env {
		exported = exported || entry["name"] == "TRSTCTL_SIGNER_KEY_STORE_DIR" && entry["value"] == store
	}
	pem := "--agid-provision-verdict-pem=/control-plane" + strings.TrimPrefix(store, "/data") + "/agid-control-plane/reachability-verdict-v1.pub"
	if !exported || !contains(init[1].Args, pem) || !contains(init[1].Args, "--agid-verdict-key-id=agentid-reach-verdict") {
		t.Fatalf("the signer does not read the key the control plane exports: %+v, want %s", init, pem)
	}
	notes := renderChartFile(t, "NOTES.txt", values)
	if strings.Contains(notes, "reviewed-verdict-key.pem") || !strings.Contains(notes, "setup-link") {
		t.Fatalf("the notes ask for a step that is done, or omit the first administrator:\n%s", notes)
	}
	if production := renderControlPlaneDeployment(t, defaultishValues()); strings.Contains(production, "initContainers") {
		t.Fatal("a production install must leave signer trust to its operator")
	}
}

// The overlay names the Secret and Services of the datastore manifest, whose network
// policy admits exactly the chart's pods.
func TestEvaluationDatastoresMatchTheOverlay(t *testing.T) {
	values := evaluationValues(t)
	raw, err := os.ReadFile("evaluation-datastores.yaml")
	if err != nil {
		t.Fatal(err)
	}
	postgres := values["postgres"].(map[string]any)
	broker := strings.TrimPrefix(values["nats"].(map[string]any)["url"].(string), "nats://")
	services := map[string]bool{}
	admitted := ""
	for documents := yaml.NewDecoder(bytes.NewReader(raw)); ; {
		var object map[string]any
		if err := documents.Decode(&object); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if object["kind"] == "Service" {
			port := asMaps(object["spec"].(map[string]any)["ports"])[0]["port"]
			services[object["metadata"].(map[string]any)["name"].(string)+":"+asString(port)] = true
		}
		if object["kind"] == "NetworkPolicy" {
			rule := asMaps(object["spec"].(map[string]any)["ingress"])[0]
			selector := asMaps(rule["from"])[0]["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
			admitted = asString(selector["app.kubernetes.io/name"])
		}
	}
	if !services[broker] || !services["trstctl-eval-postgres:5432"] {
		t.Fatalf("services = %v, want the overlay's broker %s and the documented database host", services, broker)
	}
	if !strings.Contains(string(raw), "secretKeyRef: {name: "+postgres["existingSecret"].(string)+", key: password}") {
		t.Fatal("the database reads its password from another Secret than the overlay's")
	}
	if admitted != "trstctl" || !strings.Contains(read(t, "templates", "_helpers.tpl"), "app.kubernetes.io/name: {{ include \"trstctl.name\" . }}") {
		t.Fatalf("the datastores admit pods named %q, not the chart's", admitted)
	}
	images := regexp.MustCompile(`(?m)image: (\S+)`).FindAllStringSubmatch(string(raw), -1)
	for _, image := range images {
		if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(image[1]) {
			t.Errorf("%s is not pinned by digest", image[1])
		}
	}
	if len(images) != 2 {
		t.Fatalf("images = %v", images)
	}
}

// Every setting the chart's own examples name is one the control plane reads.
func TestChartExamplesNameRealSettings(t *testing.T) {
	known := loaderEnvKeysSet(t)
	for _, file := range []string{"README.md", "values.yaml"} {
		for _, match := range regexp.MustCompile(`name: (TRSTCTL_[A-Z0-9_]+)`).FindAllStringSubmatch(read(t, file), -1) {
			if !known[match[1]] {
				t.Errorf("%s: %s is not a setting", file, match[1])
			}
		}
	}
}
