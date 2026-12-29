{{/*
The pod of a backup or a restore is the control plane's own pod, rendered from deployment.yaml and
changed in three ways, so that it always has the same Secrets, settings and datastore access as the
control plane without the chart saying them twice:
  - a signer of its own runs beside it, on the same key store, as a native sidecar that ends with the job
    (sidecar mode), or the job reaches the running signer over mTLS (isolated mode);
  - the job, not the running control plane, mounts the signer's key store, and a backup mounts it read-only;
  - the claim for the sets, and the backup encryption key, are mounted.
The running control plane never gets the key store: only this separate, short-lived pod does.
*/}}

{{/* The first document of deployment.yaml: the control plane's Deployment. */}}
{{- define "trstctl.maintenance.source" -}}
{{- $text := include (print $.Template.BasePath "/deployment.yaml") . -}}
{{- index (regexSplit "\n---\n" $text -1) 0 -}}
{{- end -}}

{{/* The claim that holds the backup sets. */}}
{{- define "trstctl.backup.claim" -}}
{{- .Values.backup.storage.existingClaim | default (printf "%s-backups" (include "trstctl.fullname" .)) -}}
{{- end -}}

{{/* Whether a claim of the control plane or the signer can be used by one node only. */}}
{{- define "trstctl.maintenance.nodeBound" -}}
{{- if or (eq .Values.persistence.controlPlaneAccessMode "ReadWriteOnce") (eq .Values.persistence.signerKeysAccessMode "ReadWriteOnce") -}}true{{- end -}}
{{- end -}}

{{/*
trstctl.maintenance.podSpec takes a dict: root (the chart's root context), steps (a list of dicts
with name, args, keyStore "read" or "write", and beforeSigner for a step that must finish before the signer starts) and sidecar (true when the pod runs a signer). The
last step is the pod's main container; the others run before it, one after the other.
*/}}
{{- define "trstctl.maintenance.podSpec" -}}
{{- $root := .root -}}
{{- $dep := fromYaml (include "trstctl.maintenance.source" $root) -}}
{{- $pod := $dep.spec.template.spec -}}
{{- $cp := dict -}}
{{- $signer := dict -}}
{{- range $pod.containers -}}
{{- if eq .name "trstctl" -}}{{- $cp = . -}}{{- end -}}
{{- if eq .name "signer" -}}{{- $signer = . -}}{{- end -}}
{{- end -}}
{{- $isolated := eq $root.Values.signer.mode "isolated" -}}
{{- $volumes := $pod.volumes | default list -}}
{{- $hasKeys := false -}}
{{- range $volumes -}}{{- if eq .name "signer-keys" -}}{{- $hasKeys = true -}}{{- end -}}{{- end -}}
{{- if not $hasKeys -}}
{{- if $root.Values.persistence.enabled -}}
{{- $volumes = append $volumes (dict "name" "signer-keys" "persistentVolumeClaim" (dict "claimName" (printf "%s-signer-keys" (include "trstctl.fullname" $root)))) -}}
{{- else -}}
{{- $volumes = append $volumes (dict "name" "signer-keys" "emptyDir" dict) -}}
{{- end -}}
{{- end -}}
{{- $authKey := $root.Values.signer.auth.existingSecretKey | default "sign-auth.bin" -}}
{{- $hasAuth := false -}}
{{- range $volumes -}}{{- if eq .name "signer-auth" -}}{{- $hasAuth = true -}}{{- end -}}{{- end -}}
{{- if not $hasAuth -}}
{{- $volumes = append $volumes (dict "name" "signer-auth" "secret" (dict "secretName" (include "trstctl.signerAuthSecretName" $root) "defaultMode" 288 "items" (list (dict "key" $authKey "path" (printf "material/%s" $authKey))))) -}}
{{- end -}}
{{- $volumes = append $volumes (dict "name" "backups" "persistentVolumeClaim" (dict "claimName" (include "trstctl.backup.claim" $root))) -}}
{{- $volumes = append $volumes (dict "name" "backup-key" "secret" (dict "secretName" $root.Values.backup.encryptionKey.existingSecret "defaultMode" 288 "items" (list (dict "key" $root.Values.backup.encryptionKey.existingSecretKey "path" "backup.key")))) -}}
{{- $steps := .steps -}}
{{- $before := list -}}
{{- $after := list -}}
{{- $containers := list -}}
{{- range $index, $step := $steps -}}
{{- $mounts := list -}}
{{- $authMounted := false -}}
{{- range $cp.volumeMounts -}}{{- $mounts = append $mounts . -}}{{- if eq .name "signer-auth" -}}{{- $authMounted = true -}}{{- end -}}{{- end -}}
{{- if not $authMounted -}}
{{- $mounts = append $mounts (dict "name" "signer-auth" "mountPath" "/etc/trstctl/signer-auth" "subPath" "material" "readOnly" true) -}}
{{- end -}}
{{- $mounts = append $mounts (dict "name" "signer-keys" "mountPath" "/data/signer" "readOnly" (eq $step.keyStore "read")) -}}
{{- $mounts = append $mounts (dict "name" "backups" "mountPath" "/backups") -}}
{{- $mounts = append $mounts (dict "name" "backup-key" "mountPath" "/etc/trstctl/backup" "readOnly" true) -}}
{{- $env := list -}}
{{- $authFile := false -}}
{{- range $cp.env -}}{{- $env = append $env . -}}{{- if eq .name "TRSTCTL_SIGNER_AUTH_SECRET_FILE" -}}{{- $authFile = true -}}{{- end -}}{{- end -}}
{{- if not $authFile -}}
{{- $env = append $env (dict "name" "TRSTCTL_SIGNER_AUTH_SECRET_FILE" "value" (printf "/etc/trstctl/signer-auth/%s" $authKey)) -}}
{{- end -}}
{{- $env = append $env (dict "name" "TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR" "value" "/data/signer/keys") -}}
{{- $container := dict "name" $step.name "image" $cp.image "imagePullPolicy" $cp.imagePullPolicy "args" $step.args "envFrom" $cp.envFrom "env" $env "volumeMounts" $mounts "securityContext" $cp.securityContext "resources" $root.Values.backup.resources -}}
{{- if eq $index (sub (len $steps) 1) -}}
{{- $containers = append $containers $container -}}
{{- else if $step.beforeSigner -}}
{{- $before = append $before $container -}}
{{- else -}}
{{- $after = append $after $container -}}
{{- end -}}
{{- end -}}
{{- $initContainers := $before -}}
{{- if and .sidecar (not $isolated) -}}
{{- $initContainers = append $initContainers (merge (dict "restartPolicy" "Always") $signer) -}}
{{- end -}}
{{- $initContainers = concat $initContainers $after -}}
restartPolicy: Never
serviceAccountName: {{ $pod.serviceAccountName | default "default" | quote }}
automountServiceAccountToken: false
enableServiceLinks: false
securityContext:
  {{- toYaml $pod.securityContext | nindent 2 }}
{{- with $pod.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $pod.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $pod.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- if and (include "trstctl.maintenance.nodeBound" $root) (gt (int $root.Values.replicaCount) 0) }}
affinity:
  podAffinity:
    requiredDuringSchedulingIgnoredDuringExecution:
      - topologyKey: kubernetes.io/hostname
        labelSelector:
          matchLabels:
            {{- include "trstctl.selectorLabels" $root | nindent 12 }}
{{- end }}
{{- with $initContainers }}
initContainers:
  {{- toYaml . | nindent 2 }}
{{- end }}
containers:
  {{- toYaml $containers | nindent 2 }}
volumes:
  {{- toYaml $volumes | nindent 2 }}
{{- end -}}
