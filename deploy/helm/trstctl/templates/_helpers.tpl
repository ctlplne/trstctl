{{/* Common naming + labels for the trstctl control-plane chart. */}}

{{- define "trstctl.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "trstctl.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
The license reaches the signer the same way it reaches the control plane: a
Secret holding the signed file (license.existingSecret), mounted read-only at
/etc/trstctl/license. The signer has no database, so it is also told the
installation ID (and, optionally, the environment). Key-store custody under a
cloud KMS or HSM (externalKMS) is Enterprise (BYOK), so the signer is always
given the license in that case; without one it refuses to start.
*/}}
{{- define "trstctl.licenseEnabled" -}}
{{- if and .Values.license .Values.license.existingSecret -}}true{{- end -}}
{{- end -}}

{{- define "trstctl.signerLicenseArgs" -}}
{{- if eq (include "trstctl.licenseEnabled" .) "true" }}
- "--license=/etc/trstctl/license/license.json"
{{- if .Values.license.installID }}
- {{ printf "--license-install-id=%s" .Values.license.installID | quote }}
{{- end }}
{{- if .Values.license.environment }}
- {{ printf "--license-environment=%s" .Values.license.environment | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "trstctl.signerCustodyArgs" -}}
{{- if and .Values.externalKMS .Values.externalKMS.enabled }}
- {{ printf "--kms-provider=%s" .Values.externalKMS.provider | quote }}
- {{ printf "--kms-key-ref=%s" .Values.externalKMS.keyRef | quote }}
- {{ printf "--kms-wrap-command=%s" .Values.externalKMS.wrapCommand | quote }}
- {{ printf "--kms-timeout=%s" (.Values.externalKMS.timeout | default "10s") | quote }}
{{- else }}
- "--kek=/etc/trstctl/kek/kek.bin"
{{- if eq (include "trstctl.signerKekMigrate" .) "true" }}
- "--kek-migrate-from=/etc/trstctl/kek-previous/kek.bin"
{{- end }}
{{- end }}
{{- end -}}

{{/*
Which key seals the signer's key store (C0032):
  kms        externalKMS.enabled: no KEK file at all
  own        signer.kek.existingSecret: a Secret only the signer mounts
  generated  evaluation (kek.generate): the chart creates a signer-only Secret
  shared     signer.kek.shared=true: the legacy deployment KEK, which the
             control-plane container also mounts
  unset      a production install that chose none of these; the chart refuses
*/}}
{{- define "trstctl.signerKekMode" -}}
{{- $own := "" -}}
{{- $shared := false -}}
{{- with .Values.signer }}{{- with .kek }}
{{- with .existingSecret }}{{- $own = . }}{{- end }}
{{- if .shared }}{{- $shared = true }}{{- end }}
{{- end }}{{- end -}}
{{- if and .Values.externalKMS .Values.externalKMS.enabled -}}kms
{{- else if $own -}}own
{{- else if $shared -}}shared
{{- else if and (not .Values.kek.existingSecret) .Values.kek.generate -}}generated
{{- else -}}unset
{{- end -}}
{{- end -}}

{{- define "trstctl.signerKekSecretName" -}}
{{- $mode := include "trstctl.signerKekMode" . -}}
{{- if eq $mode "own" -}}
{{- .Values.signer.kek.existingSecret -}}
{{- else if eq $mode "generated" -}}
{{- printf "%s-signer-kek" (include "trstctl.fullname" .) -}}
{{- else -}}
{{- include "trstctl.kekSecretName" . -}}
{{- end -}}
{{- end -}}

{{- define "trstctl.signerKekSecretKey" -}}
{{- $mode := include "trstctl.signerKekMode" . -}}
{{- if eq $mode "own" -}}
{{- .Values.signer.kek.existingSecretKey | default "kek.bin" -}}
{{- else if eq $mode "generated" -}}
kek.bin
{{- else -}}
{{- .Values.kek.existingSecretKey | default "kek.bin" -}}
{{- end -}}
{{- end -}}

{{/*
"true" when the signer also mounts the deployment KEK, read-only, to move an
older install's key store onto its own KEK once (--kek-migrate-from). A
generated evaluation KEK always does, so an upgrade needs no manual step; a
production install asks for it with signer.kek.migrateFromDeploymentKek for
the one rollout that migrates.
*/}}
{{- define "trstctl.signerKekMigrate" -}}
{{- $mode := include "trstctl.signerKekMode" . -}}
{{- $asked := false -}}
{{- with .Values.signer }}{{- with .kek }}{{- if .migrateFromDeploymentKek }}{{- $asked = true }}{{- end }}{{- end }}{{- end -}}
{{- if eq $mode "generated" -}}true
{{- else if and (eq $mode "own") $asked -}}true
{{- else -}}false
{{- end -}}
{{- end -}}

{{- define "trstctl.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "trstctl.labels" -}}
helm.sh/chart: {{ include "trstctl.chart" . }}
{{ include "trstctl.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: trstctl
{{- end -}}

{{- define "trstctl.baseSelectorLabels" -}}
app.kubernetes.io/name: {{ include "trstctl.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "trstctl.selectorLabels" -}}
{{ include "trstctl.baseSelectorLabels" . }}
app.kubernetes.io/component: control-plane
{{- end -}}

{{- define "trstctl.signerSelectorLabels" -}}
{{ include "trstctl.baseSelectorLabels" . }}
app.kubernetes.io/component: signer
{{- end -}}

{{- define "trstctl.signerLabels" -}}
helm.sh/chart: {{ include "trstctl.chart" . }}
{{ include "trstctl.signerSelectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: trstctl
{{- end -}}

{{- define "trstctl.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "trstctl.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
The isolated signer pod's service account (A200-L1): the name given, else
<fullname>-signer when the chart creates it.
*/}}
{{- define "trstctl.signerServiceAccountName" -}}
{{- with .Values.signer.serviceAccount -}}
{{- default (printf "%s-signer" (include "trstctl.fullname" $)) .name -}}
{{- end -}}
{{- end -}}

{{/*
Resolve the control-plane image reference (OPS-003).

The release pipeline (.github/workflows/release.yml) tags every release image
with the verified triggering tag. Chart.AppVersion follows Helm's leading-`v`-
stripped convention, so when the operator does not override image.tag we form the
tag as `v<appVersion>` — which is exactly a tag the pipeline publishes — rather
than a bare `<appVersion>` that was never pushed and would ImagePullBackOff. For
production, set image.digest so the rendered pod specs use
`repository@sha256:...`; when a digest is set, image.tag is ignored. An explicit
image.tag is otherwise honored verbatim for controlled non-production installs.
*/}}
{{- define "trstctl.imageTag" -}}
{{- if .Values.image.tag -}}
{{- .Values.image.tag -}}
{{- else -}}
{{- printf "v%s" .Chart.AppVersion -}}
{{- end -}}
{{- end -}}

{{- define "trstctl.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository (.Values.image.digest | trimPrefix "@") -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (include "trstctl.imageTag" .) -}}
{{- end -}}
{{- end -}}

{{/*
The HSM signer image (A200-L3): signer.hsm.image by digest, else by its tag,
else by the chart's own image tag, which the release publishes for every image.
*/}}
{{- define "trstctl.signerHSMImage" -}}
{{- with .Values.signer.hsm.image -}}
{{- if .digest -}}
{{- printf "%s@%s" .repository (.digest | trimPrefix "@") -}}
{{- else -}}
{{- printf "%s:%s" .repository (default (include "trstctl.imageTag" $) .tag) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validate signer.mode (SIGNER-005 / S15.1).

Two topologies are supported:
  - "sidecar" (default): the signer is co-located with the control plane and
    reached over an in-memory peer-authenticated UDS.
  - "isolated": the signer runs as its OWN pod, reached over a cross-node
    mTLS gRPC channel (TLS 1.3, AEAD-only, the control plane and the signer each
    pinning the other's certificate). This is now implemented — the
    trstctl-signer binary defines --mtls-listen plus the mTLS cert/peer flags,
    and the control plane dials it with signer.mtls_address. When isolated, the
    operator must supply the signer's TLS material (signer.mtls.* values), so the
    guard fails fast on a half-configured isolated install rather than rendering a
    pod that cannot authenticate.

Every signer-topology template includes this first, so any render validates the
mode and an unrecognized value fails with guidance instead of a silent
mis-render.
*/}}
{{- define "trstctl.signer.guardMode" -}}
{{- if eq .Values.signer.mode "isolated" -}}
{{- if not .Values.signer.mtls.serverName -}}
{{- fail "signer.mode=isolated runs the signer as a separate pod over a mutually-pinned mTLS channel (SIGNER-005); you must also set signer.mtls.serverName (the signer certificate SAN) and mount the signer/control-plane certificates (see signer.mtls.* and the chart README). For an evaluation single-pod deployment, use the default signer.mode=sidecar." -}}
{{- end -}}
{{- else if ne .Values.signer.mode "sidecar" -}}
{{- fail (printf "signer.mode=%q is not recognized; supported values are \"sidecar\" (default; co-located signer over an in-memory UDS) and \"isolated\" (separate pod over a mutually-pinned mTLS channel, SIGNER-005)." .Values.signer.mode) -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding the shared browser-session secret. */}}
{{- define "trstctl.sessionSecretName" -}}
{{- $name := printf "%s-session" (include "trstctl.fullname" .) -}}
{{- with .Values.session }}{{- with .existingSecret }}{{- $name = . }}{{- end }}{{- end -}}
{{- $name -}}
{{- end -}}

{{/* Name of the Secret holding the deployment KEK. */}}
{{- define "trstctl.kekSecretName" -}}
{{- if .Values.kek.existingSecret -}}
{{- .Values.kek.existingSecret -}}
{{- else -}}
{{- printf "%s-kek" (include "trstctl.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding the signer content-authorization secret. */}}
{{- define "trstctl.signerAuthSecretName" -}}
{{- $existing := "" -}}
{{- with .Values.signer -}}
{{- with .auth -}}
{{- with .existingSecret -}}{{- $existing = . -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if $existing -}}
{{- $existing -}}
{{- else -}}
{{- printf "%s-signer-auth" (include "trstctl.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding the PostgreSQL DSN. */}}
{{- define "trstctl.dbSecretName" -}}
{{- if .Values.postgres.existingSecret -}}
{{- .Values.postgres.existingSecret -}}
{{- else -}}
{{- printf "%s-db" (include "trstctl.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
Fail before rendering a broken Deployment that references missing production
Secrets or empty datastore config (OPS-003).

The chart supports two explicit install shapes:
  - production: supply existing Secrets for the DB DSN and KEK, plus a NATS URL;
  - evaluation: provide inline postgres.dsn and set kek.generate=true, plus NATS.

Default values deliberately do not pick one silently. A plain `helm install` must
stop at template time with actionable text instead of creating pods that fail at
startup because their Secret references were never rendered.
*/}}
{{- define "trstctl.requiredInputs.guard" -}}
{{- if not (or .Values.postgres.dsn .Values.postgres.existingSecret) -}}
{{- fail "OPS-003: postgres.dsn or postgres.existingSecret is required. Set postgres.dsn for an evaluation install, or set postgres.existingSecret to an existing Secret key containing the DSN before installing." -}}
{{- end -}}
{{- if and .Values.postgres.caKey (or (not .Values.postgres.existingSecret) (eq .Values.postgres.caKey .Values.postgres.existingSecretKey)) -}}
{{- fail "postgres.caKey needs a public CA certificate in postgres.existingSecret, under a different key from the DSN." -}}
{{- end -}}
{{- with .Values.settingsFiles -}}
{{- if and .existingSecret (not .keys) -}}
{{- fail "settingsFiles.keys must name the keys of settingsFiles.existingSecret to mount in /etc/trstctl/settings." -}}
{{- end -}}
{{- end -}}
{{- with .Values.publication -}}
{{- if and .baseURL (not (regexMatch "^https?://[^/?#@\\s]+$" .baseURL)) -}}
{{- fail (printf "publication.baseURL %q must be an http or https origin without a path, such as http://pki.example.com or https://pki.example.com:8443. It is written into new certificates: use a name that clients and pods can both reach." .baseURL) -}}
{{- end -}}
{{- end -}}
{{- if not .Values.nats.url -}}
{{- fail "OPS-003: nats.url is required. Set it to the external NATS JetStream URL before installing." -}}
{{- end -}}
{{- if contains "@" .Values.nats.url -}}
{{- fail "C0012: nats.url cannot contain credentials; put the client identity in nats.existingSecret." -}}
{{- end -}}
{{- if and (not .Values.nats.allowPlaintextDev) (not (hasPrefix "tls://" .Values.nats.url)) -}}
{{- fail "C0012: production nats.url must use tls://; nats.allowPlaintextDev is evaluation only." -}}
{{- end -}}
{{- if and (not .Values.nats.allowPlaintextDev) (not .Values.nats.existingSecret) -}}
{{- fail "C0012: nats.existingSecret with an NKey, credentials file, or mTLS certificate is required for production." -}}
{{- end -}}
{{- if and .Values.nats.existingSecret (ne .Values.nats.identity "nkey") (ne .Values.nats.identity "credentials") (ne .Values.nats.identity "mtls") -}}
{{- fail "C0012: nats.identity must be nkey, credentials, or mtls." -}}
{{- end -}}
{{- if not (or .Values.kek.existingSecret .Values.kek.generate) -}}
{{- fail "OPS-003: kek.existingSecret or kek.generate=true is required. Use kek.existingSecret for production; set kek.generate=true only for evaluation so Helm creates and preserves a random KEK Secret." -}}
{{- end -}}
{{- $signerMode := "sidecar" -}}
{{- $signerTokenCommand := "" -}}
{{- $signerAllowCoResident := false -}}
{{- $authority := eq (include "trstctl.authorityUsed" .) "true" -}}
{{- with .Values.signer -}}
{{- with .mode -}}{{- $signerMode = . -}}{{- end -}}
{{- with .auth -}}
{{- with .tokenCommand -}}{{- $signerTokenCommand = . -}}{{- end -}}
{{- if .allowCoResidentAuthorizer -}}{{- $signerAllowCoResident = true -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $signerTokenCommand $signerAllowCoResident -}}
{{- fail "CRYPTO-001: signer.auth.tokenCommand and signer.auth.allowCoResidentAuthorizer are mutually exclusive. Production must use the independent token command; evaluation may explicitly choose the co-resident authorizer." -}}
{{- end -}}
{{- if and $authority (or $signerTokenCommand $signerAllowCoResident) -}}
{{- fail "signer.authority replaces signer.auth.tokenCommand and signer.auth.allowCoResidentAuthorizer. Set one of the three." -}}
{{- end -}}
{{- if $authority -}}
{{- if not .Values.signer.authority.clientSecret -}}
{{- fail "signer.authority.clientSecret is required: the Secret made from the control-plane folder that \"trstctl-authority init\" writes." -}}
{{- end -}}
{{- if and .Values.signer.authority.enabled (or (not .Values.signer.authority.serverSecret) (not .Values.signer.authority.rulesConfigMap)) -}}
{{- fail "signer.authority.enabled runs the approval authority, which needs signer.authority.serverSecret (the tls folder of \"trstctl-authority init\") and signer.authority.rulesConfigMap (your rules.yaml)." -}}
{{- end -}}
{{- end -}}
{{- if and $signerAllowCoResident (ne $signerMode "sidecar") -}}
{{- fail "CRYPTO-001: signer.auth.allowCoResidentAuthorizer is only supported for single-pod sidecar evaluation. Isolated signer deployments must use signer.auth.tokenCommand." -}}
{{- end -}}
{{- if and (not .Values.nats.allowSingleReplica) $signerAllowCoResident -}}
{{- fail "CRYPTO-001: signer.auth.allowCoResidentAuthorizer is evaluation-only. Production-style external NATS values (nats.allowSingleReplica=false) must use signer.authority or signer.auth.tokenCommand." -}}
{{- end -}}
{{- if and (not .Values.nats.allowSingleReplica) (not $signerTokenCommand) (not $authority) -}}
{{- fail "CRYPTO-001: signer.authority (or signer.auth.tokenCommand) is required for production-style external NATS values so privileged CA handles use an independent signer authorization token provider. For a single-node evaluation, set nats.allowSingleReplica=true and signer.auth.allowCoResidentAuthorizer=true." -}}
{{- end -}}
{{- if eq (include "trstctl.signerKekMode" .) "unset" -}}
{{- fail "C0032: signer.kek.existingSecret is required. The signer seals CA keys under its own key-encryption key, in a Secret only the signer mounts, so a compromised control plane holding a copy of the key store cannot unseal it. Create that Secret (32 random bytes under key kek.bin) and set signer.kek.existingSecret; an install whose key store is sealed under the deployment KEK also sets signer.kek.migrateFromDeploymentKek=true for one rollout. Or set externalKMS.enabled=true. signer.kek.shared=true keeps the legacy shared KEK." -}}
{{- end -}}
{{- include "trstctl.externalKMS.guard" . -}}
{{- end -}}

{{/*
Validate external KMS / HSM signer-keystore custody (CRYPTO-002).

When externalKMS.enabled=true, the signer no longer receives --kek for its
keystore. It receives --kms-provider/--kms-key-ref/--kms-wrap-command instead, and
trstctl-signer wraps signer-keystore DEKs through that adapter. The chart must
therefore fail fast on incomplete values; otherwise it would render a pod that
cannot open the signer keystore or, worse, appears to use KMS while falling back
to a local KEK.
*/}}
{{- define "trstctl.externalKMS.guard" -}}
{{- $signerHSM := false -}}
{{- with .Values.signer }}{{- with .hsm }}{{- if .enabled }}{{- $signerHSM = true }}{{- end }}{{- end }}{{- end }}
{{- with .Values.externalKMS -}}
{{- if .enabled -}}
{{- /* The shipped adapter is the signer's own `kms-wrap` mode; the retired /usr/local/bin/trstctl-kms-wrap path still means the same thing (the signer falls back to its own mode when that file is gone). */ -}}
{{- $shipped := or (eq .wrapCommand "/usr/local/bin/trstctl-signer kms-wrap") (eq .wrapCommand "/usr/local/bin/trstctl-signer-hsm kms-wrap") (eq .wrapCommand "/usr/local/bin/trstctl-kms-wrap") -}}
{{- if and (eq .provider "pkcs11") $shipped (not $signerHSM) -}}
{{- fail "CRYPTO-002: externalKMS.provider=pkcs11 with the shipped adapter needs the HSM signer image: set signer.hsm.enabled=true (the standard image's static adapter cannot load a PKCS#11 module) and mount the module with signer.hsm.volumes/volumeMounts." -}}
{{- end -}}
{{- if not .provider -}}
{{- fail "CRYPTO-002: externalKMS.provider is required when externalKMS.enabled=true (supported: awskms, gcpkms, azurekv, pkcs11)." -}}
{{- else if not (or (eq .provider "awskms") (eq .provider "gcpkms") (eq .provider "azurekv") (eq .provider "pkcs11")) -}}
{{- fail (printf "CRYPTO-002: externalKMS.provider=%q is not supported; use awskms, gcpkms, azurekv, or pkcs11." .provider) -}}
{{- end -}}
{{- if not .keyRef -}}
{{- fail "CRYPTO-002: externalKMS.keyRef is required when externalKMS.enabled=true." -}}
{{- end -}}
{{- if not .wrapCommand -}}
{{- fail "CRYPTO-002: externalKMS.wrapCommand is required when externalKMS.enabled=true; it must be an absolute signer-container path to the KMS/HSM wrapper adapter." -}}
{{- else if not (hasPrefix "/" .wrapCommand) -}}
{{- fail "CRYPTO-002: externalKMS.wrapCommand must be an absolute signer-container path; the signer does not run it through a shell or PATH lookup." -}}
{{- else if and $shipped (not .adapterConfigSecret) -}}
{{- fail "CRYPTO-002: externalKMS.adapterConfigSecret is required with the shipped adapter (/usr/local/bin/trstctl-signer kms-wrap): a Secret holding its config.json and the credential files it names." -}}
{{- end -}}
{{- if not (and $.Values.license $.Values.license.existingSecret $.Values.license.installID) -}}
{{- fail "CRYPTO-002: externalKMS.enabled=true keeps the signer's key store under a cloud KMS or HSM key, which is an Enterprise (BYOK) capability: set license.existingSecret (a Secret holding the signed license file) and license.installID (as `trstctl license install-id` prints it) so the signer can verify the license, or keep the key store under a local KEK (signer.kek.existingSecret) and leave externalKMS.enabled=false." -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}


{{/* A Secret's data field is already base64. Older evaluation charts encoded
Sprig's already encoded randBytes a second time. Only a canonical 32-byte
value may be recovered. Never mint a replacement during an upgrade. */}}
{{- define "trstctl.preservedKEK" -}}
{{- $encoded := . | default "" -}}
{{- $raw := b64dec $encoded -}}
{{- if and (eq (len $raw) 32) (eq (b64enc $raw) $encoded) -}}
{{- $encoded -}}
{{- else if and (eq (len $raw) 44) (eq (len (b64dec $raw)) 32) (eq (b64enc (b64dec $raw)) $raw) -}}
{{- $raw -}}
{{- else -}}
{{- fail "The retained chart-managed KEK must contain the original 32-byte key. Restore that Secret before upgrading." -}}
{{- end -}}
{{- end -}}

{{/*
Digest of the rendered ConfigMap. The pod template carries it, so changing any
setting there rolls the pods; envFrom alone never does.
*/}}
{{- define "trstctl.configChecksum" -}}
{{- include (print .Template.BasePath "/configmap.yaml") . | sha256sum -}}
{{- end -}}

{{- define "trstctl.authorityUsed" -}}
{{- with .Values.signer -}}{{- with .authority -}}{{- if or .enabled .addresses -}}true{{- end -}}{{- end -}}{{- end -}}
{{- end -}}

{{- define "trstctl.authoritySelectorLabels" -}}
{{ include "trstctl.baseSelectorLabels" . }}
app.kubernetes.io/component: approval-authority
{{- end -}}
