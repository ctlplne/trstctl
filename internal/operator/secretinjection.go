// SPDX-License-Identifier: BUSL-1.1

package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const (
	tsiPlural = "trstctlsecretinjections"

	secretInjectionHashAnnotation   = "trstctl.com/secret-injection-hash"   // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionNameAnnotation   = "trstctl.com/secret-injection-name"   // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionSourceAnnotation = "trstctl.com/secret-injection-source" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionManagedLabel     = "trstctl.com/secret-injected"         // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)

	secretInjectionSourceVolume = "trstctl-secret-injection-source" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionTargetVolume = "trstctl-secret-injection"        // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionSidecarName  = "trstctl-secret-injector"         // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionSourceMount  = "/var/run/trstctl/source"         // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	secretInjectionTargetMount  = "/trstctl/secrets"                // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
)

// SecretInjectionSpec declares no-code workload secret injection. The operator
// patches the selected workloads; it reads Kubernetes Secret metadata and key
// names, but never retains Secret.data values.
type SecretInjectionSpec struct {
	SourceSecretName       string                       `json:"sourceSecretName"`
	Workloads              []SecretInjectionWorkloadRef `json:"workloads"`
	Items                  []SecretInjectionItem        `json:"items"`
	MountPath              string                       `json:"mountPath"`
	RefreshIntervalSeconds int                          `json:"refreshIntervalSeconds"`
}

type SecretInjectionWorkloadRef struct {
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	Containers []string `json:"containers"`
}

type SecretInjectionItem struct {
	Key  string `json:"key"`
	Path string `json:"path"`
	Env  string `json:"env"`
}

type secretInjectionObject struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec SecretInjectionSpec `json:"spec"`
}

type sourceSecretState struct {
	contentHash string
	keys        map[string]ignoredSecretValue
}

// UnmarshalJSON discards each Secret.data value while preserving the map key.
// The Kubernetes response body itself is wiped after parsing.
type ignoredSecretValue struct{}

func (ignoredSecretValue) UnmarshalJSON([]byte) error { return nil }

type workloadTemplateState struct {
	Metadata struct {
		ResourceVersion string            `json:"resourceVersion"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Template struct {
			Metadata struct {
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Containers []map[string]any `json:"containers"`
				Volumes    []map[string]any `json:"volumes"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

func tsiCollectionPath(ns string) string {
	return fmt.Sprintf("/apis/trstctl.com/v1alpha1/namespaces/%s/%s", url.PathEscape(ns), tsiPlural)
}

func tsiItemPath(ns, name string) string {
	return fmt.Sprintf("/apis/trstctl.com/v1alpha1/namespaces/%s/%s/%s", url.PathEscape(ns), tsiPlural, url.PathEscape(name))
}

// ReconcileSecretInjectionNamespace reconciles every TrstctlSecretInjection in namespace.
func (r *Reconciler) ReconcileSecretInjectionNamespace(ctx context.Context, namespace string) (map[string]Action, error) {
	st, body, err := r.client.do(ctx, http.MethodGet, tsiCollectionPath(namespace), "", nil)
	if err != nil {
		return nil, err
	}
	if st == http.StatusNotFound {
		return map[string]Action{}, nil
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("operator: list trstctlsecretinjections in %s: status %d: %s", namespace, st, string(body))
	}
	var list struct {
		Items []secretInjectionObject `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("operator: decode trstctlsecretinjection list: %w", err)
	}
	actions := make(map[string]Action, len(list.Items))
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Metadata.Name < list.Items[j].Metadata.Name })
	for _, cr := range list.Items {
		action, err := r.ReconcileSecretInjection(ctx, namespace, cr)
		if err != nil {
			return actions, fmt.Errorf("operator: reconcile secret injection %s/%s: %w", namespace, cr.Metadata.Name, err)
		}
		actions[cr.Metadata.Name] = action
	}
	return actions, nil
}

// ReconcileSecretInjection patches opted-in workload pod templates with the
// trstctl-agent secret-injection sidecar and app-container mounts/env references.
func (r *Reconciler) ReconcileSecretInjection(ctx context.Context, namespace string, cr secretInjectionObject) (Action, error) {
	for _, name := range []string{namespace, cr.Metadata.Name} {
		if err := validateKubernetesName(name); err != nil {
			return ActionNone, err
		}
	}
	if r.secretInjectionImage == "" {
		err := fmt.Errorf("operator: secret injection agent image is not configured")
		_ = r.updateSecretInjectionStatus(ctx, namespace, cr.Metadata.Name, "Error", cr.Spec.SourceSecretName, "", nil, err.Error())
		return ActionNone, err
	}
	if err := validateSecretInjectionSpec(cr.Spec); err != nil {
		_ = r.updateSecretInjectionStatus(ctx, namespace, cr.Metadata.Name, "Error", cr.Spec.SourceSecretName, "", nil, err.Error())
		return ActionNone, err
	}
	source, err := r.observeInjectionSourceSecret(ctx, namespace, cr.Spec.SourceSecretName, cr.Metadata.Name)
	if err != nil {
		_ = r.updateSecretInjectionStatus(ctx, namespace, cr.Metadata.Name, "Error", cr.Spec.SourceSecretName, "", nil, err.Error())
		return ActionNone, err
	}
	for _, item := range cr.Spec.Items {
		key := strings.TrimSpace(item.Key)
		if _, ok := source.keys[key]; !ok {
			err := fmt.Errorf("operator: source Secret %s/%s missing key %q", namespace, cr.Spec.SourceSecretName, key)
			_ = r.updateSecretInjectionStatus(ctx, namespace, cr.Metadata.Name, "Error", cr.Spec.SourceSecretName, "", nil, err.Error())
			return ActionNone, err
		}
	}
	contentHash := secretInjectionContentHash(cr.Spec, source.contentHash, r.secretInjectionImage)
	injected, err := r.patchInjectionWorkloads(ctx, namespace, cr, contentHash)
	if err != nil {
		_ = r.updateSecretInjectionStatus(ctx, namespace, cr.Metadata.Name, "Error", cr.Spec.SourceSecretName, contentHash, injected, err.Error())
		return ActionNone, err
	}
	if err := r.updateSecretInjectionStatus(ctx, namespace, cr.Metadata.Name, "Ready", cr.Spec.SourceSecretName, contentHash, injected, ""); err != nil {
		return ActionNone, err
	}
	if len(injected) == 0 {
		return ActionNone, nil
	}
	return ActionUpdate, nil
}

func validateSecretInjectionSpec(spec SecretInjectionSpec) error {
	if err := validateKubernetesName(spec.SourceSecretName); err != nil {
		return fmt.Errorf("operator: TrstctlSecretInjection sourceSecretName: %w", err)
	}
	if len(spec.Workloads) == 0 {
		return fmt.Errorf("operator: TrstctlSecretInjection workloads must name at least one workload")
	}
	if len(spec.Items) == 0 {
		return fmt.Errorf("operator: TrstctlSecretInjection items must name at least one secret key")
	}
	if mount := strings.TrimSpace(spec.MountPath); mount != "" {
		withinSecretMount := mount == secretInjectionTargetMount || strings.HasPrefix(mount, secretInjectionTargetMount+"/")
		if path.Clean(mount) != mount || !withinSecretMount || strings.ContainsRune(mount, 0) {
			return fmt.Errorf("operator: injection mountPath must be within %s", secretInjectionTargetMount)
		}
	}
	for _, item := range spec.Items {
		if strings.TrimSpace(item.Key) == "" {
			return fmt.Errorf("operator: TrstctlSecretInjection items require key")
		}
		if strings.ContainsAny(item.Key, ",=") {
			return fmt.Errorf("operator: TrstctlSecretInjection key %q cannot contain ',' or '='", item.Key)
		}
		if _, err := injectionItemPath(item); err != nil {
			return err
		}
		if env := strings.TrimSpace(item.Env); env != "" && !validInjectionEnvName(env) {
			return fmt.Errorf("operator: invalid injection environment name")
		}
	}
	for _, ref := range spec.Workloads {
		if strings.TrimSpace(ref.Name) == "" {
			return fmt.Errorf("operator: injection workload name is required")
		}
		if _, err := injectionWorkloadItemPath(namespacePlaceholder, ref); err != nil {
			return err
		}
	}
	return nil
}

func validInjectionEnvName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if !letter && c != '_' && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

const namespacePlaceholder = "namespace"

func injectionWorkloadItemPath(ns string, ref SecretInjectionWorkloadRef) (string, error) {
	return workloadItemPath(ns, WorkloadRef{Kind: ref.Kind, Name: ref.Name})
}

func (r *Reconciler) observeInjectionSourceSecret(ctx context.Context, namespace, name, injectionName string) (sourceSecretState, error) {
	st, body, err := r.client.do(ctx, http.MethodGet, secretItemPath(namespace, name), "", nil)
	if err != nil {
		return sourceSecretState{}, err
	}
	defer secret.Wipe(body)
	if st == http.StatusNotFound {
		return sourceSecretState{}, fmt.Errorf("operator: source Secret %s/%s not found", namespace, name)
	}
	if st/100 != 2 {
		return sourceSecretState{}, fmt.Errorf("operator: get injection source Secret %s/%s: status %d", namespace, name, st)
	}
	var obj struct {
		Metadata struct {
			ResourceVersion string            `json:"resourceVersion"`
			Annotations     map[string]string `json:"annotations"`
		} `json:"metadata"`
		Data map[string]ignoredSecretValue `json:"data"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return sourceSecretState{}, fmt.Errorf("operator: decode injection source Secret %s/%s: %w", namespace, name, err)
	}
	if obj.Metadata.Annotations[secretInjectionNameAnnotation] != injectionName {
		return sourceSecretState{}, fmt.Errorf("operator: source Secret has not approved this injection")
	}
	hash := strings.TrimSpace(obj.Metadata.Annotations[kubernetesSecretHashAnnotation])
	if hash == "" {
		hash = "rv:" + strings.TrimSpace(obj.Metadata.ResourceVersion)
	}
	if hash == "rv:" {
		hash = "present"
	}
	return sourceSecretState{contentHash: hash, keys: obj.Data}, nil
}

func secretInjectionContentHash(spec SecretInjectionSpec, sourceHash, image string) string {
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(struct {
		SourceHash string
		Image      string
		Spec       SecretInjectionSpec
	}{SourceHash: sourceHash, Image: image, Spec: spec})
	return crypto.SHA256Hex(b.Bytes())
}

func (r *Reconciler) patchInjectionWorkloads(ctx context.Context, namespace string, cr secretInjectionObject, hash string) ([]string, error) {
	injected := []string{}
	for _, ref := range cr.Spec.Workloads {
		path, err := injectionWorkloadItemPath(namespace, ref)
		if err != nil {
			return injected, err
		}
		patch, needsPatch, err := r.injectionWorkloadPatch(ctx, path, cr, ref, hash)
		if err != nil {
			return injected, err
		}
		if !needsPatch {
			continue
		}
		st, _, err := r.client.do(ctx, http.MethodPatch, path, "application/json-patch+json", patch)
		if err != nil {
			return injected, err
		}
		if st/100 != 2 {
			return injected, fmt.Errorf("operator: patch injected workload %s/%s: status %d", namespace, ref.Name, st)
		}
		injected = append(injected, strings.TrimSpace(ref.Kind)+"/"+ref.Name)
	}
	return injected, nil
}

func (r *Reconciler) injectionWorkloadPatch(ctx context.Context, path string, cr secretInjectionObject, ref SecretInjectionWorkloadRef, hash string) ([]map[string]any, bool, error) {
	st, body, err := r.client.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, false, err
	}
	defer secret.Wipe(body)
	if st/100 != 2 {
		return nil, false, fmt.Errorf("operator: get injected workload %s: status %d", path, st)
	}
	var live workloadTemplateState
	if err := json.Unmarshal(body, &live); err != nil {
		return nil, false, fmt.Errorf("operator: decode injected workload %s: %w", path, err)
	}
	if live.Metadata.Annotations[secretInjectionNameAnnotation] != cr.Metadata.Name {
		return nil, false, fmt.Errorf("operator: workload has not approved this injection")
	}
	if ref.Name == "trstctl-operator" || strings.HasSuffix(ref.Name, "-control-plane") || strings.HasSuffix(ref.Name, "-signer") ||
		live.Metadata.Labels[managedByLabel] == managedByOperator {
		return nil, false, fmt.Errorf("operator: managed control-plane workload is not an injection target")
	}
	if live.Spec.Template.Metadata.Annotations[secretInjectionHashAnnotation] == hash {
		return nil, false, nil
	}
	if len(live.Spec.Template.Spec.Containers) == 0 {
		return nil, false, fmt.Errorf("operator: injected workload %s has no containers", path)
	}
	volumes := upsertNamedObject(cloneNamedObjects(live.Spec.Template.Spec.Volumes), map[string]any{
		"name": secretInjectionSourceVolume,
		"secret": map[string]any{
			"secretName": cr.Spec.SourceSecretName,
		},
	})
	volumes = upsertNamedObject(volumes, map[string]any{
		"name":     secretInjectionTargetVolume,
		"emptyDir": map[string]any{"medium": "Memory"},
	})

	containers, err := injectedContainers(live.Spec.Template.Spec.Containers, cr.Spec, ref, r.secretInjectionImage)
	if err != nil {
		return nil, false, err
	}
	labels := make(map[string]string, len(live.Spec.Template.Metadata.Labels)+1)
	for key, value := range live.Spec.Template.Metadata.Labels {
		labels[key] = value
	}
	labels[secretInjectionManagedLabel] = "true"
	annotations := make(map[string]string, len(live.Spec.Template.Metadata.Annotations)+3)
	for key, value := range live.Spec.Template.Metadata.Annotations {
		annotations[key] = value
	}
	annotations[secretInjectionHashAnnotation] = hash
	annotations[secretInjectionNameAnnotation] = cr.Metadata.Name
	annotations[secretInjectionSourceAnnotation] = cr.Spec.SourceSecretName
	patch := []map[string]any{
		{"op": "test", "path": "/metadata/annotations/trstctl.com~1secret-injection-name", "value": cr.Metadata.Name},
		{"op": "test", "path": "/metadata/resourceVersion", "value": live.Metadata.ResourceVersion},
		{"op": "add", "path": "/spec/template/metadata/labels", "value": labels},
		{"op": "add", "path": "/spec/template/metadata/annotations", "value": annotations},
		{"op": "add", "path": "/spec/template/spec/volumes", "value": volumes},
		{"op": "add", "path": "/spec/template/spec/containers", "value": containers},
	}
	return patch, true, nil
}

func injectedContainers(existing []map[string]any, spec SecretInjectionSpec, ref SecretInjectionWorkloadRef, image string) ([]map[string]any, error) {
	containers := cloneNamedObjects(existing)
	selected := map[string]bool{}
	for _, name := range ref.Containers {
		name = strings.TrimSpace(name)
		if name != "" {
			selected[name] = true
		}
	}
	mountPath := strings.TrimSpace(spec.MountPath)
	if mountPath == "" {
		mountPath = secretInjectionTargetMount
	}
	for i := range containers {
		name, _ := containers[i]["name"].(string)
		if name == secretInjectionSidecarName {
			continue
		}
		if len(selected) > 0 && !selected[name] {
			continue
		}
		containers[i] = addVolumeMount(containers[i], map[string]any{
			"name":      secretInjectionTargetVolume,
			"mountPath": mountPath,
			"readOnly":  true,
		})
		for _, item := range spec.Items {
			if strings.TrimSpace(item.Env) == "" {
				continue
			}
			updated, err := addSecretEnv(containers[i], strings.TrimSpace(item.Env), spec.SourceSecretName, strings.TrimSpace(item.Key))
			if err != nil {
				return nil, err
			}
			containers[i] = updated
		}
	}
	sidecar, err := secretInjectionSidecar(spec, image)
	if err != nil {
		return nil, err
	}
	return upsertNamedObject(containers, sidecar), nil
}

func secretInjectionSidecar(spec SecretInjectionSpec, image string) (map[string]any, error) {
	interval := spec.RefreshIntervalSeconds
	if interval <= 0 {
		interval = 30
	}
	mapArg, err := secretInjectionMapArg(spec.Items)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"name":            secretInjectionSidecarName,
		"image":           image,
		"imagePullPolicy": "IfNotPresent",
		"command":         []any{"/usr/local/bin/trstctl-agent"},
		"args": []any{
			"--secret-inject",
			"--secret-inject-source-dir=" + secretInjectionSourceMount,
			"--secret-inject-target-dir=" + secretInjectionTargetMount,
			"--secret-inject-map=" + mapArg,
			"--secret-inject-interval=" + strconv.Itoa(interval) + "s",
		},
		"volumeMounts": []any{
			map[string]any{"name": secretInjectionSourceVolume, "mountPath": secretInjectionSourceMount, "readOnly": true},
			map[string]any{"name": secretInjectionTargetVolume, "mountPath": secretInjectionTargetMount},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"runAsNonRoot":             true,
			"capabilities":             map[string]any{"drop": []any{"ALL"}},
		},
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "5m", "memory": "16Mi"},
			"limits":   map[string]any{"cpu": "50m", "memory": "64Mi"},
		},
	}, nil
}

func secretInjectionMapArg(items []SecretInjectionItem) (string, error) {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		target, err := injectionItemPath(item)
		if err != nil {
			return "", err
		}
		parts = append(parts, strings.TrimSpace(item.Key)+"="+target)
	}
	sort.Strings(parts)
	return strings.Join(parts, ","), nil
}

func injectionItemPath(item SecretInjectionItem) (string, error) {
	target := strings.TrimSpace(item.Path)
	if target == "" {
		target = strings.TrimSpace(item.Key)
	}
	if strings.ContainsAny(target, ",=") {
		return "", fmt.Errorf("operator: TrstctlSecretInjection path %q cannot contain ',' or '='", item.Path)
	}
	if path.IsAbs(target) {
		return "", fmt.Errorf("operator: TrstctlSecretInjection path %q must be relative", item.Path)
	}
	clean := path.Clean(target)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("operator: TrstctlSecretInjection path %q escapes mount", item.Path)
	}
	return clean, nil
}

func cloneNamedObjects(in []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, obj := range in {
		clone := make(map[string]any, len(obj))
		for k, v := range obj {
			clone[k] = v
		}
		out = append(out, clone)
	}
	return out
}

func upsertNamedObject(objects []map[string]any, desired map[string]any) []map[string]any {
	name, _ := desired["name"].(string)
	for i, obj := range objects {
		if got, _ := obj["name"].(string); got == name {
			objects[i] = desired
			return objects
		}
	}
	return append(objects, desired)
}

func addVolumeMount(container map[string]any, mount map[string]any) map[string]any {
	mounts, _ := container["volumeMounts"].([]any)
	name, _ := mount["name"].(string)
	out := make([]any, 0, len(mounts)+1)
	for _, existing := range mounts {
		obj, ok := existing.(map[string]any)
		if !ok {
			out = append(out, existing)
			continue
		}
		if got, _ := obj["name"].(string); got == name {
			continue
		}
		out = append(out, existing)
	}
	out = append(out, mount)
	container["volumeMounts"] = out
	return container
}

func addSecretEnv(container map[string]any, envName, secretName, key string) (map[string]any, error) {
	env, _ := container["env"].([]any)
	out := make([]any, 0, len(env)+1)
	for _, existing := range env {
		obj, ok := existing.(map[string]any)
		if !ok {
			out = append(out, existing)
			continue
		}
		if got, _ := obj["name"].(string); got == envName {
			valueFrom, _ := obj["valueFrom"].(map[string]any)
			secretRef, _ := valueFrom["secretKeyRef"].(map[string]any)
			if secretRef["name"] == secretName && secretRef["key"] == key {
				return container, nil
			}
			return nil, fmt.Errorf("operator: existing application environment is not managed by this injection")
		}
		out = append(out, existing)
	}
	out = append(out, map[string]any{
		"name": envName,
		"valueFrom": map[string]any{
			"secretKeyRef": map[string]any{
				"name": secretName,
				"key":  key,
			},
		},
	})
	container["env"] = out
	return container, nil
}

func (r *Reconciler) updateSecretInjectionStatus(ctx context.Context, namespace, name, phase, source, hash string, injected []string, message string) error {
	status := map[string]any{
		"phase":        phase,
		"sourceSecret": source,
	}
	if hash != "" {
		status["contentHash"] = hash
	}
	if len(injected) > 0 {
		status["injectedWorkloads"] = injected
	}
	if message != "" {
		status["message"] = boundedSecretSyncStatusMessage(message)
	} else {
		// A merge patch must send null to remove an earlier failure reason.
		status["message"] = nil
	}
	st, body, err := r.client.do(ctx, http.MethodPatch, tsiItemPath(namespace, name)+"/status", "application/merge-patch+json", map[string]any{"status": status})
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		return nil
	}
	if st/100 != 2 {
		return fmt.Errorf("operator: patch secret injection status %s/%s: status %d: %s", namespace, name, st, string(body))
	}
	return nil
}
