// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

type labelSelector struct {
	MatchLabels      map[string]string `yaml:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `yaml:"key"`
		Operator string   `yaml:"operator"`
		Values   []string `yaml:"values"`
	} `yaml:"matchExpressions"`
}

func (s labelSelector) selects(labels map[string]string) bool {
	for k, v := range s.MatchLabels {
		if labels[k] != v {
			return false
		}
	}
	for _, e := range s.MatchExpressions {
		if e.Operator != "In" || !slices.Contains(e.Values, labels[e.Key]) {
			return false
		}
	}
	return true
}

type networkPolicyObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		PodSelector labelSelector `yaml:"podSelector"`
		Ingress     []struct {
			From []struct {
				PodSelector *labelSelector `yaml:"podSelector"`
			} `yaml:"from"`
		} `yaml:"ingress"`
		Egress []struct {
			To []struct {
				PodSelector *labelSelector `yaml:"podSelector"`
			} `yaml:"to"`
			Ports []struct {
				Port int `yaml:"port"`
			} `yaml:"ports"`
		} `yaml:"egress"`
		Template    podTemplateLabels `yaml:"template"`
		JobTemplate struct {
			Spec struct {
				Template podTemplateLabels `yaml:"template"`
			} `yaml:"spec"`
		} `yaml:"jobTemplate"`
	} `yaml:"spec"`
}

type podTemplateLabels struct {
	Metadata struct {
		Labels map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
}

// everyPartOn switches on every optional pod of the chart: the isolated signer, the backup job
// with an upload, and the restore job with a download.
var everyPartOn = []string{
	"--set", "networkPolicy.enabled=true",
	"--set", "backup.enabled=true", "--set", "backup.upload=true",
	"--set", "backup.encryptionKey.existingSecret=trstctl-backup-key",
	"--set", "restore.enabled=true", "--set", "restore.download=true", "--set", "restore.set=trstctl-20261224-021705Z", "--set", "restore.stage=finish",
	"--set", "signer.mode=isolated", "--set", "signer.auth.allowCoResidentAuthorizer=false",
	"--set", "signer.auth.tokenCommand[0]=/authz", "--set", "signer.auth.existingSecret=sa",
	"--set", "signer.mtls.serverName=trstctl-signer", "--set", "signer.mtls.controlPlaneSecret=cp", "--set", "signer.mtls.signerSecret=sg",
}

func renderPolicyObjects(t *testing.T, extra ...string) []networkPolicyObject {
	t.Helper()
	args := append([]string{"template", "trstctl", "trstctl", "--namespace", "trstctl", "-f", "trstctl/values-evaluation.yaml"}, extra...)
	out, err := exec.Command("helm", args...).CombinedOutput() // #nosec G204 -- fixed test arguments (CWE-78)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	var objects []networkPolicyObject
	for documents := yaml.NewDecoder(bytes.NewReader(out)); ; {
		var object networkPolicyObject
		if err := documents.Decode(&object); errors.Is(err, io.EOF) {
			return objects
		} else if err != nil {
			continue
		}
		objects = append(objects, object)
	}
}

func podLabelsOf(o networkPolicyObject) map[string]string {
	switch o.Kind {
	case "Deployment", "Job":
		return o.Spec.Template.Metadata.Labels
	case "CronJob":
		return o.Spec.JobTemplate.Spec.Template.Metadata.Labels
	}
	return nil
}

// A pod that no policy selects is open to every connection, and the backup and restore pods
// mount more key material than any other pod of the release. An upgrade has one pod more, the
// check of the new settings, which holds the control plane's own secrets.
func TestEveryPodOfTheChartIsSelectedByANetworkPolicy(t *testing.T) {
	t.Run("first install", func(t *testing.T) { requireAPolicyForEveryPod(t, 4) })
	t.Run("upgrade", func(t *testing.T) { requireAPolicyForEveryPod(t, 5, "--is-upgrade") })
}

func requireAPolicyForEveryPod(t *testing.T, atLeast int, extra ...string) {
	t.Helper()
	objects := renderPolicyObjects(t, append(slices.Clone(everyPartOn), extra...)...)
	var policies []networkPolicyObject
	for _, o := range objects {
		if o.Kind == "NetworkPolicy" {
			policies = append(policies, o)
		}
	}
	pods := 0
	for _, o := range objects {
		labels := podLabelsOf(o)
		if labels == nil {
			continue
		}
		pods++
		if !slices.ContainsFunc(policies, func(p networkPolicyObject) bool { return p.Spec.PodSelector.selects(labels) }) {
			t.Errorf("%s/%s (labels %v) is selected by no NetworkPolicy", o.Kind, o.Metadata.Name, labels)
		}
	}
	if pods < atLeast {
		t.Fatalf("rendered %d pods, want at least %d: the control plane, the signer, the backup job, the restore job, and in an upgrade the check of the settings", pods, atLeast)
	}
}

// The jobs take no connection, and reach the signer only where it is isolated; the signer admits them.
func TestMaintenancePodsReachTheIsolatedSignerAndNothingReachesThem(t *testing.T) {
	objects := renderPolicyObjects(t, everyPartOn...)
	var maintenance, signer *networkPolicyObject
	var jobs []networkPolicyObject
	for i, o := range objects {
		switch {
		case o.Kind == "NetworkPolicy" && o.Metadata.Name == "trstctl-maintenance":
			maintenance = &objects[i]
		case o.Kind == "NetworkPolicy" && o.Metadata.Name == "trstctl-signer":
			signer = &objects[i]
		case o.Kind == "Job" || o.Kind == "CronJob":
			jobs = append(jobs, o)
		}
	}
	if maintenance == nil || signer == nil || len(jobs) != 2 {
		t.Fatalf("maintenance policy %v, signer policy %v, %d jobs", maintenance != nil, signer != nil, len(jobs))
	}
	if len(maintenance.Spec.Ingress) != 0 {
		t.Errorf("the maintenance policy admits ingress: %+v", maintenance.Spec.Ingress)
	}
	for _, job := range jobs {
		labels := podLabelsOf(job)
		if !slices.ContainsFunc(signer.Spec.Ingress, func(rule struct {
			From []struct {
				PodSelector *labelSelector `yaml:"podSelector"`
			} `yaml:"from"`
		}) bool {
			return slices.ContainsFunc(rule.From, func(f struct {
				PodSelector *labelSelector `yaml:"podSelector"`
			}) bool {
				return f.PodSelector != nil && f.PodSelector.selects(labels)
			})
		}) {
			t.Errorf("the signer's policy does not admit %s", job.Metadata.Name)
		}
	}
	reachesSigner, reachesStore := false, false
	for _, rule := range maintenance.Spec.Egress {
		for _, to := range rule.To {
			if to.PodSelector != nil && to.PodSelector.selects(map[string]string{"app.kubernetes.io/name": "trstctl", "app.kubernetes.io/instance": "trstctl", "app.kubernetes.io/component": "signer"}) {
				reachesSigner = true
			}
		}
		if len(rule.To) == 0 && slices.ContainsFunc(rule.Ports, func(p struct {
			Port int `yaml:"port"`
		}) bool {
			return p.Port == 443
		}) {
			reachesStore = true
		}
	}
	if !reachesSigner || !reachesStore {
		t.Errorf("maintenance egress reaches the signer = %v, the object store = %v", reachesSigner, reachesStore)
	}
}

// Without an upload or a download the jobs have no business with an object store.
func TestMaintenancePolicyOpensTheObjectStoreOnlyForUploadOrDownload(t *testing.T) {
	objects := renderPolicyObjects(t, "--set", "networkPolicy.enabled=true", "--set", "backup.enabled=true", "--set", "backup.encryptionKey.existingSecret=k")
	for _, o := range objects {
		if o.Metadata.Name != "trstctl-maintenance" {
			continue
		}
		for _, rule := range o.Spec.Egress {
			if len(rule.To) == 0 && slices.ContainsFunc(rule.Ports, func(p struct {
				Port int `yaml:"port"`
			}) bool {
				return p.Port == 443
			}) {
				t.Fatalf("the maintenance policy opens port 443 without an upload or a download")
			}
		}
		return
	}
	t.Fatal("no maintenance policy")
}
