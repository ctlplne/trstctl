// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type podVolumeMount struct {
	Name      string `yaml:"name"`
	MountPath string `yaml:"mountPath"`
	ReadOnly  bool   `yaml:"readOnly"`
}

type podContainer struct {
	Name          string           `yaml:"name"`
	Args          []string         `yaml:"args"`
	RestartPolicy string           `yaml:"restartPolicy"`
	Env           []map[string]any `yaml:"env"`
	VolumeMounts  []podVolumeMount `yaml:"volumeMounts"`
}

type podSpec struct {
	RestartPolicy  string         `yaml:"restartPolicy"`
	InitContainers []podContainer `yaml:"initContainers"`
	Containers     []podContainer `yaml:"containers"`
	Volumes        []struct {
		Name string `yaml:"name"`
	} `yaml:"volumes"`
	Affinity map[string]any `yaml:"affinity"`
}

type renderedObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template    struct{ Spec podSpec } `yaml:"template"`
		JobTemplate struct {
			Spec struct {
				Template struct{ Spec podSpec } `yaml:"template"`
			} `yaml:"spec"`
		} `yaml:"jobTemplate"`
	} `yaml:"spec"`
}

func renderObjects(t *testing.T, extra ...string) (map[string]renderedObject, string, error) {
	t.Helper()
	args := append([]string{"template", "trstctl", "trstctl", "--namespace", "trstctl", "-f", "trstctl/values-evaluation.yaml"}, extra...)
	out, err := exec.Command("helm", args...).CombinedOutput() // #nosec G204 -- fixed test arguments (CWE-78)
	if err != nil {
		return nil, string(out), err
	}
	objects := map[string]renderedObject{}
	for documents := yaml.NewDecoder(bytes.NewReader(out)); ; {
		var object renderedObject
		if err := documents.Decode(&object); errors.Is(err, io.EOF) {
			return objects, string(out), nil
		} else if err != nil {
			continue
		}
		objects[object.Kind+"/"+object.Metadata.Name] = object
	}
}

func podContainerNamed(containers []podContainer, name string) (podContainer, bool) {
	for _, c := range containers {
		if c.Name == name {
			return c, true
		}
	}
	return podContainer{}, false
}

func mountOf(c podContainer, name string) (podVolumeMount, bool) {
	for _, m := range c.VolumeMounts {
		if m.Name == name {
			return m, true
		}
	}
	return podVolumeMount{}, false
}

var backupValues = []string{"--set", "backup.enabled=true", "--set", "backup.encryptionKey.existingSecret=trstctl-backup-key"}

// A backup runs in a pod of its own that has the control plane's Secrets and settings and the
// signer's key store, so the running control plane never mounts the key store.
func TestBackupJobHasTheControlPlanesPodAndTheSignersKeyStore(t *testing.T) {
	objects, _, err := renderObjects(t, backupValues...)
	if err != nil {
		t.Fatal(err)
	}
	deployment := objects["Deployment/trstctl"].Spec.Template.Spec
	control, _ := podContainerNamed(deployment.Containers, "trstctl")
	if _, mounted := mountOf(control, "signer-keys"); mounted {
		t.Fatal("the running control plane mounts the signer's key store")
	}

	cron, ok := objects["CronJob/trstctl-backup"]
	if !ok {
		t.Fatalf("no backup CronJob among %v", slices.Collect(func(yield func(string) bool) {
			for name := range objects {
				if !yield(name) {
					return
				}
			}
		}))
	}
	pod := cron.Spec.JobTemplate.Spec.Template.Spec
	if pod.RestartPolicy != "Never" || len(pod.Containers) != 1 || pod.Containers[0].Name != "backup" {
		t.Fatalf("backup pod = %+v", pod)
	}
	backup := pod.Containers[0]
	if !slices.Contains(backup.Args, "--full-backup-dir=/backups/") || !slices.Contains(backup.Args, "--backup-encryption-key-file=/etc/trstctl/backup/backup.key") {
		t.Fatalf("backup arguments = %v", backup.Args)
	}
	keys, mounted := mountOf(backup, "signer-keys")
	if !mounted || !keys.ReadOnly || keys.MountPath != "/data/signer" {
		t.Fatalf("the backup must read the key store and not change it: %+v", keys)
	}
	signer, ok := podContainerNamed(pod.InitContainers, "signer")
	if !ok || signer.RestartPolicy != "Always" {
		t.Fatalf("the backup needs a signer that ends with it: %+v", pod.InitContainers)
	}

	// Whatever the control plane has, the backup has too: volumes, and every setting it reads.
	have := map[string]bool{}
	for _, v := range pod.Volumes {
		have[v.Name] = true
	}
	for _, v := range deployment.Volumes {
		if !have[v.Name] {
			t.Errorf("the control plane's volume %s is not in the backup pod", v.Name)
		}
	}
	names := map[string]bool{}
	for _, e := range backup.Env {
		names[e["name"].(string)] = true
	}
	for _, e := range control.Env {
		if !names[e["name"].(string)] {
			t.Errorf("the control plane's setting %v is not in the backup pod", e["name"])
		}
	}

	// One claim can be used by one node only: the pod goes where the control plane runs.
	if pod.Affinity == nil {
		t.Error("a backup of volumes that one node can use must run beside the control plane")
	}
	scaled, _, err := renderObjects(t, append(backupValues, "--set", "persistence.controlPlaneAccessMode=ReadWriteMany", "--set", "persistence.signerKeysAccessMode=ReadWriteMany")...)
	if err != nil {
		t.Fatal(err)
	}
	if scaled["CronJob/trstctl-backup"].Spec.JobTemplate.Spec.Template.Spec.Affinity != nil {
		t.Error("shared volumes need no affinity")
	}
}

func TestBackupIsOffByDefaultAndNeedsAKeyThatTheAdministratorSupplies(t *testing.T) {
	objects, _, err := renderObjects(t)
	if err != nil {
		t.Fatal(err)
	}
	for name := range objects {
		if strings.Contains(name, "backup") || strings.Contains(name, "restore") {
			t.Errorf("%s is rendered although backup and restore are off", name)
		}
	}
	if _, out, err := renderObjects(t, "--set", "backup.enabled=true"); err == nil || !strings.Contains(out, "backup.encryptionKey.existingSecret is required") {
		t.Fatalf("a backup without a key rendered: %v\n%s", err, out)
	}
	objects, _, err = renderObjects(t, append(backupValues, "--set", "backup.upload=true")...)
	if err != nil {
		t.Fatal(err)
	}
	pod := objects["CronJob/trstctl-backup"].Spec.JobTemplate.Spec.Template.Spec
	if main := pod.Containers[0]; main.Name != "upload" || !slices.Contains(main.Args, "--full-backup-upload=/backups/") {
		t.Fatalf("the upload is not the last step: %+v", pod.Containers)
	}
	if _, ok := podContainerNamed(pod.InitContainers, "backup"); !ok {
		t.Fatalf("the backup does not come before the upload: %+v", pod.InitContainers)
	}
}

// The files of a restore are put back before the signer starts, and the signer runs on them.
func TestRestoreJobWritesTheKeyStoreBeforeTheSignerStarts(t *testing.T) {
	objects, _, err := renderObjects(t, "--set", "replicaCount=0", "--set", "restore.enabled=true", "--set", "backup.encryptionKey.existingSecret=trstctl-backup-key")
	if err != nil {
		t.Fatal(err)
	}
	pod := objects["Job/trstctl-restore"].Spec.Template.Spec
	var order []string
	for _, c := range pod.InitContainers {
		order = append(order, c.Name)
	}
	if strings.Join(order, ",") != "restore-files,signer" || len(pod.Containers) != 1 || pod.Containers[0].Name != "restore" {
		t.Fatalf("restore steps = %v then %+v", order, pod.Containers)
	}
	if !slices.Contains(pod.InitContainers[0].Args, "--full-restore-files-only") || slices.Contains(pod.Containers[0].Args, "--full-restore-files-only") {
		t.Fatalf("only the first step stops after the files: %v / %v", pod.InitContainers[0].Args, pod.Containers[0].Args)
	}
	if pod.Affinity != nil {
		t.Error("nothing runs during a restore, so there is nothing to run beside")
	}
	if keys, _ := mountOf(pod.Containers[0], "signer-keys"); keys.ReadOnly {
		t.Error("a restore writes the key store")
	}
	if _, out, err := renderObjects(t, "--set", "restore.enabled=true", "--set", "restore.download=true", "--set", "backup.encryptionKey.existingSecret=k"); err == nil || !strings.Contains(out, "restore.set names the set") {
		t.Fatalf("a download without a name rendered: %v", err)
	}
}

// With an isolated signer the job reaches the running signer over mTLS and mounts only the key store.
func TestBackupWithAnIsolatedSignerHasNoSignerOfItsOwn(t *testing.T) {
	objects, out, err := renderObjects(t, append(backupValues,
		"--set", "signer.mode=isolated", "--set", "signer.mtls.serverName=trstctl-signer.trstctl.svc",
		"--set", "signer.auth.allowCoResidentAuthorizer=false", "--set", "signer.auth.tokenCommand=/bin/true",
		"--set", "nats.allowSingleReplica=false", "--set", "nats.allowPlaintextDev=true")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	pod := objects["CronJob/trstctl-backup"].Spec.JobTemplate.Spec.Template.Spec
	if len(pod.InitContainers) != 0 {
		t.Fatalf("an isolated signer is not started again: %+v", pod.InitContainers)
	}
	backup := pod.Containers[0]
	if keys, ok := mountOf(backup, "signer-keys"); !ok || !keys.ReadOnly {
		t.Fatalf("the key store is not mounted read-only: %+v", keys)
	}
	if _, ok := mountOf(backup, "signer-mtls"); !ok {
		t.Fatal("the job cannot reach the signer: no mTLS identity")
	}
}
