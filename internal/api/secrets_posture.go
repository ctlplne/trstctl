// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretscan"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
)

type unvaultedSecretSummaryResponse struct {
	RepositorySources       int `json:"repository_sources"`
	ThirdPartySources       int `json:"third_party_sources"`
	CloudSecretSources      int `json:"cloud_secret_sources"`
	VaultProvidersSupported int `json:"vault_providers_supported"`
	VaultProvidersVisible   int `json:"vault_providers_visible"`
	SyncTargetsConfigured   int `json:"sync_targets_configured"`
	LeakedSecretFindings    int `json:"leaked_secret_findings"`
}

type unvaultedSecretDetectionSourceResponse struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	SourceKind      string   `json:"source_kind"`
	ConfiguredCount int      `json:"configured_count"`
	DetectionMode   string   `json:"detection_mode"`
	SecretHandling  string   `json:"secret_handling"`
	FindingsKind    string   `json:"findings_kind"`
	Capabilities    []string `json:"capabilities"`
	EvidenceRefs    []string `json:"evidence_refs"`
}

type unvaultedSecretVaultProviderResponse struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	DiscoveryConfigured  bool     `json:"discovery_configured"`
	DiscoverySourceCount int      `json:"discovery_source_count"`
	SyncSupported        bool     `json:"sync_supported"`
	SyncConfigured       bool     `json:"sync_configured"`
	AugmentationMode     string   `json:"augmentation_mode"`
	Capabilities         []string `json:"capabilities"`
	EvidenceRefs         []string `json:"evidence_refs"`
}

type unvaultedSecretPostureResponse struct {
	Capability             string                                   `json:"capability"`
	Served                 bool                                     `json:"served"`
	GeneratedAt            string                                   `json:"generated_at"`
	Summary                unvaultedSecretSummaryResponse           `json:"summary"`
	DetectionSources       []unvaultedSecretDetectionSourceResponse `json:"detection_sources"`
	VaultProviders         []unvaultedSecretVaultProviderResponse   `json:"vault_providers"`
	ConfiguredVaults       []string                                 `json:"configured_vaults"`
	ConfiguredSyncTargets  []string                                 `json:"configured_sync_targets"`
	Workflow               []string                                 `json:"workflow"`
	SecretHandling         string                                   `json:"secret_handling"`
	ArchitectureControls   []string                                 `json:"architecture_controls"`
	EvidenceRefs           []string                                 `json:"evidence_refs"`
	Residuals              []string                                 `json:"residuals"`
	RecommendedNextActions []string                                 `json:"recommended_next_actions"`
}

type secretSyncRequest struct {
	Name               string `json:"name"`
	Target             string `json:"target"`
	RemoteKey          string `json:"remote_key"`
	PreviewFingerprint string `json:"preview_fingerprint,omitempty"`
	// Overwrite replaces a value at the target that trstctl did not deliver. Without it the
	// job stops where the target can be read and holds such a value.
	Overwrite bool `json:"overwrite,omitempty"`
}

type secretSyncResponse struct {
	JobID     string `json:"job_id"`
	Name      string `json:"name"`
	Target    string `json:"target"`
	RemoteKey string `json:"remote_key"`
	Enqueued  bool   `json:"enqueued"`
	Delivered bool   `json:"delivered"`
}

// A delivery receipt is a projection of the event-backed sync job. Keep the
// sealed payload, value digest, retry key, and target error outside this API.
type secretSyncJobResponse struct {
	JobID         string `json:"job_id"`
	Name          string `json:"name"`
	SecretVersion int64  `json:"secret_version"`
	Target        string `json:"target"`
	RemoteKey     string `json:"remote_key"`
	Status        string `json:"status"`
	Attempts      int    `json:"attempts"`
	RequestedAt   string `json:"requested_at"`
	UpdatedAt     string `json:"updated_at"`
	DeliveredAt   string `json:"delivered_at,omitempty"`
	// ReceiverEffectState is the durable receiver authority behind the status:
	// none, effect_possible, effect_settled, failure_authorized or
	// failure_reconciled. ReceiverIOStarts counts receiver starts.
	ReceiverEffectState string `json:"receiver_effect_state,omitempty"`
	ReceiverIOStarts    int64  `json:"receiver_io_starts"`
	// BlockedByJobID names the older command on the same target lane that still
	// holds the FIFO barrier in front of a pending job.
	BlockedByJobID string `json:"blocked_by_job_id,omitempty"`
	// Reconcilable says whether this job's target can read its receiver back.
	Reconcilable bool   `json:"reconcilable"`
	LastError    string `json:"last_error,omitempty"`
	targetRefusal
}

type secretSyncPreviewResponse struct {
	Capability         string   `json:"capability"`
	Operation          string   `json:"operation"`
	Ready              bool     `json:"ready"`
	EffectFree         bool     `json:"effect_free"`
	Name               string   `json:"name"`
	SecretVersion      int      `json:"secret_version"`
	Target             string   `json:"target"`
	RemoteKey          string   `json:"remote_key"`
	RequiredPermission string   `json:"required_permission"`
	RequestFingerprint string   `json:"request_fingerprint,omitempty"`
	Blockers           []string `json:"blockers"`
	PreviewReads       []string `json:"preview_reads"`
	// ValueKind and AtTarget say what will be written: a text or bytes, and
	// whether the key is new at the target, unchanged or holds another value.
	ValueKind              string   `json:"value_kind,omitempty"`
	AtTarget               string   `json:"at_target,omitempty"`
	PreviewWrites          []string `json:"preview_writes"`
	PreviewExternalEffects []string `json:"preview_external_effects"`
	ExecuteWrites          []string `json:"execute_writes"`
	ExecuteExternalEffects []string `json:"execute_external_effects"`
	RecoverySteps          []string `json:"recovery_steps"`
	VerificationSteps      []string `json:"verification_steps"`
	CLIArgv                []string `json:"cli_argv"`
	DataHandling           string   `json:"secret_data_handling"`
}

type secretSyncTargetResponse struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Platform       string   `json:"platform"`
	Configured     bool     `json:"configured"`
	DeliveryMode   string   `json:"delivery_mode"`
	AuthMode       string   `json:"auth_mode"`
	WireFormat     string   `json:"wire_format"`
	SecretHandling string   `json:"secret_handling"`
	Capabilities   []string `json:"capabilities"`
	ScopedSync     bool     `json:"scoped_sync"`
	ReadBack       string   `json:"readback,omitempty"`
	Proof          string   `json:"proof,omitempty"`
	Qualification  string   `json:"qualification"`
	Generic        bool     `json:"generic"`
	Note           string   `json:"note,omitempty"`
}

type secretSyncTargetCatalogResponse struct {
	Capability        string                     `json:"capability"`
	Served            bool                       `json:"served"`
	GeneratedAt       string                     `json:"generated_at"`
	Targets           []secretSyncTargetResponse `json:"targets"`
	ConfiguredTargets []string                   `json:"configured_targets"`
	OutboxMode        string                     `json:"outbox_mode"`
	EvidenceRefs      []string                   `json:"evidence_refs"`
	Residuals         []string                   `json:"residuals"`
}

const (
	secretSyncTargetSecretHandling = "sealed outbox value is unsealed only for the delivery attempt; response and audit contain metadata only"
	previewEvidenceDomainF68       = "trstctl.api.secret-sync-preview.f68.v1"
)

type cloudSecretManagerProviderResponse struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	Platform             string   `json:"platform"`
	DiscoverySupported   bool     `json:"discovery_supported"`
	DiscoveryConfigured  bool     `json:"discovery_configured"`
	DiscoverySourceKind  string   `json:"discovery_source_kind,omitempty"`
	DiscoverySourceCount int      `json:"discovery_source_count"`
	DiscoveryReadOps     []string `json:"discovery_read_ops"`
	SyncSupported        bool     `json:"sync_supported"`
	SyncConfigured       bool     `json:"sync_configured"`
	SyncTargetID         string   `json:"sync_target_id,omitempty"`
	SyncWriteOperation   string   `json:"sync_write_operation,omitempty"`
	SecretHandling       string   `json:"secret_handling"`
	Capabilities         []string `json:"capabilities"`
	EvidenceRefs         []string `json:"evidence_refs"`
}

type cloudSecretManagerSummaryResponse struct {
	TotalProviders        int `json:"total_providers"`
	DiscoverySupported    int `json:"discovery_supported"`
	DiscoveryConfigured   int `json:"discovery_configured"`
	SyncSupported         int `json:"sync_supported"`
	SyncConfigured        int `json:"sync_configured"`
	FullyConfigured       int `json:"fully_configured"`
	ConfiguredConnections int `json:"configured_connections"`
}

type cloudSecretManagerIntegrationResponse struct {
	Capability             string                               `json:"capability"`
	Served                 bool                                 `json:"served"`
	GeneratedAt            string                               `json:"generated_at"`
	Summary                cloudSecretManagerSummaryResponse    `json:"summary"`
	Providers              []cloudSecretManagerProviderResponse `json:"providers"`
	ConfiguredProviders    []string                             `json:"configured_providers"`
	ConfiguredSyncTargets  []string                             `json:"configured_sync_targets"`
	DiscoveryMode          string                               `json:"discovery_mode"`
	OutboxMode             string                               `json:"outbox_mode"`
	SecretHandling         string                               `json:"secret_handling"`
	ArchitectureControls   []string                             `json:"architecture_controls"`
	EvidenceRefs           []string                             `json:"evidence_refs"`
	Residuals              []string                             `json:"residuals"`
	RecommendedNextActions []string                             `json:"recommended_next_actions"`
}

type kubernetesSecretOperatorCRDResponse struct {
	Kind        string   `json:"kind"`
	APIGroup    string   `json:"api_group"`
	APIVersion  string   `json:"api_version"`
	Plural      string   `json:"plural"`
	Status      string   `json:"status"`
	Owns        []string `json:"owns"`
	EvidenceRef string   `json:"evidence_ref"`
}

type kubernetesSecretOperatorResponse struct {
	Capability             string                                `json:"capability"`
	Served                 bool                                  `json:"served"`
	GeneratedAt            string                                `json:"generated_at"`
	CRDs                   []kubernetesSecretOperatorCRDResponse `json:"crds"`
	SyncFlow               []string                              `json:"sync_flow"`
	ReloadWorkloads        []string                              `json:"reload_workloads"`
	SecretHandling         string                                `json:"secret_handling"`
	ArchitectureControls   []string                              `json:"architecture_controls"`
	EvidenceRefs           []string                              `json:"evidence_refs"`
	Residuals              []string                              `json:"residuals"`
	RecommendedNextActions []string                              `json:"recommended_next_actions"`
}

type secretWorkloadInjectionCRDResponse struct {
	Kind        string   `json:"kind"`
	APIGroup    string   `json:"api_group"`
	APIVersion  string   `json:"api_version"`
	Plural      string   `json:"plural"`
	Status      string   `json:"status"`
	Owns        []string `json:"owns"`
	EvidenceRef string   `json:"evidence_ref"`
}

type secretWorkloadInjectionModeResponse struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	DeliveredBy    string   `json:"delivered_by"`
	WorkloadChange string   `json:"workload_change"`
	SecretHandling string   `json:"secret_handling"`
	Capabilities   []string `json:"capabilities"`
}

type secretWorkloadInjectionResponse struct {
	Capability             string                                `json:"capability"`
	Served                 bool                                  `json:"served"`
	GeneratedAt            string                                `json:"generated_at"`
	CRD                    secretWorkloadInjectionCRDResponse    `json:"crd"`
	Modes                  []secretWorkloadInjectionModeResponse `json:"modes"`
	WorkloadKinds          []string                              `json:"workload_kinds"`
	SidecarCommand         []string                              `json:"sidecar_command"`
	Annotations            []string                              `json:"annotations"`
	SyncDependency         string                                `json:"sync_dependency"`
	SecretHandling         string                                `json:"secret_handling"`
	ArchitectureControls   []string                              `json:"architecture_controls"`
	EvidenceRefs           []string                              `json:"evidence_refs"`
	Residuals              []string                              `json:"residuals"`
	RecommendedNextActions []string                              `json:"recommended_next_actions"`
}

func normalizeSecretSyncRequest(req *secretSyncRequest) error {
	req.Name = strings.TrimSpace(req.Name)
	req.Target = strings.TrimSpace(req.Target)
	req.RemoteKey = strings.TrimSpace(req.RemoteKey)
	req.PreviewFingerprint = strings.TrimSpace(req.PreviewFingerprint)
	if req.Name == "" || req.Target == "" {
		return errStatus(http.StatusBadRequest, "name and target are required")
	}
	if req.RemoteKey == "" {
		req.RemoteKey = req.Name
	}
	return nil
}

// requireSyncRemoteKeyScope (N0107): the destination key is a write into that
// name's environment. A caller outside a restricted environment may not
// overwrite what it delivers by naming a key that lives there.
func (a *API) requireSyncRemoteKeyScope(ctx context.Context, tenantID string, req secretSyncRequest) error {
	if req.RemoteKey == req.Name {
		return nil
	}
	allowed, err := a.secretScopeAllows(ctx, tenantID, req.RemoteKey, true)
	if err != nil {
		return err
	}
	if !allowed {
		return errStatus(http.StatusForbidden, "remote_key names a secret in a restricted environment you are not a member of with write access")
	}
	return nil
}

func (a *API) secretSyncPreviewFingerprint(tenantID, principal string, req secretSyncRequest, secretVersion int) (string, error) {
	if a.secrets == nil || a.secrets.be.CommandMAC == nil {
		return "", errors.New("api: server-keyed secret-sync preview evidence is unavailable")
	}
	material, err := json.Marshal(struct {
		Domain        string `json:"domain"`
		TenantID      string `json:"tenant_id"`
		Principal     string `json:"principal"`
		Operation     string `json:"operation"`
		Name          string `json:"name"`
		SecretVersion int    `json:"secret_version"`
		Target        string `json:"target"`
		RemoteKey     string `json:"remote_key"`
	}{
		Domain: previewEvidenceDomainF68, TenantID: tenantID, Principal: principal,
		Operation: "sync_secret", Name: req.Name, SecretVersion: secretVersion,
		Target: req.Target, RemoteKey: req.RemoteKey,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	mac, err := a.secrets.be.CommandMAC([]byte(previewEvidenceDomainF68), material)
	if err != nil {
		return "", err
	}
	if len(mac) != 32 {
		secret.Wipe(mac)
		return "", errors.New("api: secret-sync preview MAC has invalid length")
	}
	defer secret.Wipe(mac)
	return "sha256:" + hex.EncodeToString(mac), nil
}

// previewSecretSync builds the exact, effect-free F68 delivery plan. It reads only
// tenant-scoped secret metadata and configured target metadata: it does not open
// the sealed value, append an event, record idempotency, enqueue outbox work, audit,
// or contact the target. The keyed fingerprint binds later reviewed execution to
// the tenant, caller, current secret version, target, and remote key.
func (a *API) previewSecretSync(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	var req secretSyncRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if err := normalizeSecretSyncRequest(&req); err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := a.requireSecretRead(r.Context(), tenantID, req.Name); err != nil {
		a.writeError(w, scopedSecretMissing(err, "secret not found"))
		return
	}
	plan := secretSyncPreviewResponse{
		Capability: "F68", Operation: "sync_secret", EffectFree: true,
		Name: req.Name, Target: req.Target, RemoteKey: req.RemoteKey,
		RequiredPermission: "secrets:write", Blockers: []string{},
		PreviewReads: []string{
			"read one tenant-scoped application-secret row and open its value only to compare it",
			"read the key at the target where the target can be read, and compare digests only where trstctl wrote its value",
			"read this tenant's in-memory configured target registry",
		},
		PreviewWrites:          []string{},
		PreviewExternalEffects: []string{},
		ExecuteWrites: []string{
			"append one immutable secret.sync.queued event",
			"project one tenant-scoped durable delivery job",
			"commit one sealed outbox intent in the same transaction",
		},
		ExecuteExternalEffects: []string{
			"the bounded outbox worker delivers the reviewed secret version to target " + req.Target + " at remote key " + req.RemoteKey,
		},
		RecoverySteps: []string{
			"Before execution, change or leave this page and no state changes.",
			"After an ambiguous response, retry the identical command with the same Idempotency-Key.",
			"If the source version changes, request a new preview instead of forcing the stale plan.",
			"Inspect the durable job and delivery receipt before changing the destination again.",
		},
		VerificationSteps: []string{
			"Confirm the response says enqueued and does not claim request-path delivery.",
			"Confirm the durable job reaches delivered for this target and remote key.",
			"Read the external platform independently and verify its version or value digest without putting the value in evidence.",
			"Confirm audit and event evidence contain metadata only.",
		},
		CLIArgv:      []string{"trstctl-cli", "secrets", "syncs", "preview", "-f", "secret-sync.json"},
		DataHandling: "Preview opens the value in memory only to say whether it is a text and, where trstctl wrote what the target holds, whether that is this value, then wipes it; it never returns, logs, sends, or enqueues it. Execution opens it only long enough to seal the outbox payload, then wipes the plaintext buffer.",
	}
	if a.secrets.be.QueueSecretSync == nil {
		plan.Blockers = append(plan.Blockers, "event-backed secret sync queue is not configured")
	}
	if target := a.secrets.syncTargets(tenantID)[req.Target]; target == nil {
		plan.Blockers = append(plan.Blockers, "secret sync target is not configured")
	} else if err := target.ValidateKey(req.RemoteKey); err != nil {
		plan.Blockers = append(plan.Blockers, "remote_key is outside the configured target's key grammar: "+err.Error())
	}
	record, err := a.secrets.be.Store.GetSecret(r.Context(), tenantID, req.Name)
	if err != nil {
		if errors.Is(err, store.ErrSecretNotFound) {
			plan.Blockers = append(plan.Blockers, "application secret was not found")
		} else {
			a.writeError(w, err)
			return
		}
	} else {
		plan.SecretVersion = record.Version
		plan.RequestFingerprint, err = a.secretSyncPreviewFingerprint(tenantID, principal, req, record.Version)
		if err != nil {
			a.writeError(w, err)
			return
		}
		plan.ValueKind, plan.AtTarget, err = a.describeSecretWrite(r.Context(), tenantID, req.Target, req.RemoteKey, record)
		if err != nil {
			a.writeError(w, err)
			return
		}
	}
	plan.Ready = len(plan.Blockers) == 0
	a.writeJSON(w, http.StatusOK, plan)
}

// syncSecret pushes a stored secret to a configured external target. The secret value
// is read internally, enqueued through the sync outbox first (AN-6), delivered by the
// pusher, and wiped before the metadata-only response is returned.
//
//trstctl:mutation
func (a *API) syncSecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req secretSyncRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if err := normalizeSecretSyncRequest(&req); err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	if tenantID, ok := a.tenant(r); ok {
		// A235: pushing a secret out reads it; a restricted environment the
		// caller is not granted cannot be synced (it reads as missing).
		if a.writeSecretScopeError(w, a.requireSecretRead(r.Context(), tenantID, req.Name)) {
			return
		}
		if err := a.requireSyncRemoteKeyScope(r.Context(), tenantID, req); err != nil {
			a.writeError(w, err)
			return
		}
		if err := a.requireApprovedSyncDestinationAuthority(r.Context(), tenantID, req); err != nil {
			a.writeError(w, err)
			return
		}
	}
	binding, err := secretSyncRequestBinding(principal, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.secrets.be.QueueSecretSync == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable,
				"event-backed secret sync queue is not configured")
		}
		tenantEpoch, epochErr := a.secrets.be.Store.ApplicationSecretTenantEpoch(ctx, tenantID)
		if epochErr != nil {
			return 0, nil, epochErr
		}
		existing, lookupErr := a.secrets.be.Store.GetSecretSyncJob(ctx, tenantID,
			store.DurableSecretSyncJobIDForEpoch(tenantID, tenantEpoch, idempotencyKey))
		if store.IsNotFound(lookupErr) {
			// Upgrade compatibility: a pre-v2 command used the tenant UUID without
			// its lifecycle epoch. Migration 0153 binds that retained job to the
			// current epoch; an offboard deletes it before a new epoch is minted.
			legacy, legacyErr := a.secrets.be.Store.GetSecretSyncJob(ctx, tenantID,
				store.DurableSecretSyncJobID(tenantID, idempotencyKey))
			if legacyErr == nil && legacy.TenantEpoch == tenantEpoch {
				existing, lookupErr = legacy, nil
			} else if legacyErr != nil && !store.IsNotFound(legacyErr) {
				return 0, nil, legacyErr
			}
		}
		switch {
		case lookupErr == nil:
			if existing.SecretName != req.Name || existing.Target != req.Target || existing.RemoteKey != req.RemoteKey || !crypto.ConstantTimeEqual([]byte(existing.RequestBinding), []byte(binding)) {
				return 0, nil, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different secret sync command")
			}
			// The production command returns after durable enqueue. Preserve that
			// exact public result even if the source has since rotated or the
			// background worker has since delivered the original version.
			return http.StatusOK, secretSyncResponse{
				JobID: existing.ID, Name: existing.SecretName, Target: existing.Target, RemoteKey: existing.RemoteKey,
				Enqueued: true, Delivered: false,
			}, nil
		case !store.IsNotFound(lookupErr):
			return 0, nil, lookupErr
		}
		target := a.secrets.syncTargets(tenantID)[req.Target]
		if target == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "secret sync target is not configured")
		}
		if err := target.ValidateKey(req.RemoteKey); err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		rec, err := a.secrets.be.Store.GetSecret(ctx, tenantID, req.Name)
		if err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				return 0, nil, errStatus(http.StatusNotFound, "no such secret")
			}
			return 0, nil, err
		}
		if req.PreviewFingerprint != "" {
			expected, fingerprintErr := a.secretSyncPreviewFingerprint(tenantID, principal, req, rec.Version)
			if fingerprintErr != nil {
				return 0, nil, fingerprintErr
			}
			if !crypto.ConstantTimeEqual([]byte(req.PreviewFingerprint), []byte(expected)) {
				return 0, nil, errStatus(http.StatusConflict, "reviewed secret-sync plan is stale or does not match this caller, secret version, target, or remote key")
			}
		}
		value, err := a.secrets.open(ctx, tenantID, rec.Sealed, sealAAD(tenantID, req.Name))
		if err != nil {
			return 0, nil, err
		}
		defer secret.Wipe(value)
		if !req.Overwrite {
			ctx = secretsync.WithReadBeforeWrite(ctx)
		}
		if err := a.secrets.be.QueueSecretSync(ctx, tenantID, req.Name, rec.Version, req.Target, req.RemoteKey, idempotencyKey, binding, value); err != nil {
			if errors.Is(err, store.ErrIdempotencyConflict) {
				return 0, nil, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different secret sync command")
			}
			return 0, nil, err
		}
		a.auditSecret(ctx, "secret.sync.requested", tenantID, req.Name, rec.Version)
		return http.StatusOK, secretSyncResponse{
			JobID: store.DurableSecretSyncJobIDForEpoch(tenantID, tenantEpoch, idempotencyKey),
			Name:  req.Name, Target: req.Target, RemoteKey: req.RemoteKey,
			Enqueued: true, Delivered: false,
		}, nil
	})
}

func (a *API) getSecretSyncJob(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	job, err := a.secrets.be.Store.GetSecretSyncJob(r.Context(), tenantID, r.PathValue("id"))
	if store.IsNotFound(err) {
		a.writeError(w, errStatus(http.StatusNotFound, "secret sync job not found"))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.requireSecretSyncJobScope(r.Context(), tenantID, job.SecretName, false); err != nil {
		a.writeError(w, scopedSecretMissing(err, "secret sync job not found"))
		return
	}
	a.writeJSON(w, http.StatusOK, a.secretSyncJobResponseFor(r.Context(), tenantID, job))
}

// requireSecretSyncJobScope holds a sync job to the restricted-environment rule
// of the secret it delivers: a non-member sees the job as missing, and
// reconciling needs write access too (C0384).
func (a *API) requireSecretSyncJobScope(ctx context.Context, tenantID, secretName string, write bool) error {
	if err := a.requireSecretRead(ctx, tenantID, secretName); err != nil {
		return err
	}
	if write {
		return a.requireSecretWrite(ctx, tenantID, secretName)
	}
	return nil
}

func secretSyncRequestBinding(principal string, req secretSyncRequest) (string, error) {
	canonical := struct {
		Operation          string `json:"operation"`
		Principal          string `json:"principal"`
		Name               string `json:"name"`
		Target             string `json:"target"`
		RemoteKey          string `json:"remote_key"`
		PreviewFingerprint string `json:"preview_fingerprint,omitempty"`
		Overwrite          bool   `json:"overwrite,omitempty"`
	}{
		Operation: "secret.sync", Principal: principal, Name: req.Name, Target: req.Target,
		RemoteKey: req.RemoteKey, PreviewFingerprint: req.PreviewFingerprint, Overwrite: req.Overwrite,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(encoded)
	return crypto.SHA256Hex(encoded), nil
}

func (a *API) secretSyncTargets(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	configured := map[string]*secretsync.Target{}
	if a.secrets != nil {
		configured = a.secrets.syncTargets(tenantID)
	}
	a.writeJSON(w, http.StatusOK, buildSecretSyncTargetCatalog(time.Now().UTC().Format(time.RFC3339), configured))
}

func (a *API) cloudSecretManagers(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	discoveryCounts, err := a.cloudSecretDiscoveryProviderCounts(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	configuredSync := map[string]*secretsync.Target{}
	if a.secrets != nil {
		configuredSync = a.secrets.syncTargets(tenantID)
	}
	a.writeJSON(w, http.StatusOK, buildCloudSecretManagerIntegration(time.Now().UTC().Format(time.RFC3339), discoveryCounts, configuredSync))
}

func (a *API) unvaultedSecrets(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	sources, err := a.secretVisibilitySourceCounts(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	discoveryCounts, err := a.cloudSecretDiscoveryProviderCounts(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	leakedFindings, err := a.discoveryFindingKindCount(r.Context(), tenantID, "leaked_secret")
	if err != nil {
		a.writeError(w, err)
		return
	}
	configuredSync := map[string]*secretsync.Target{}
	if a.secrets != nil {
		configuredSync = a.secrets.syncTargets(tenantID)
	}
	a.writeJSON(w, http.StatusOK, buildUnvaultedSecretPosture(time.Now().UTC().Format(time.RFC3339), sources, discoveryCounts, configuredSync, leakedFindings))
}

func (a *API) secretVisibilitySourceCounts(ctx context.Context, tenantID string) (secretVisibilitySourceCounts, error) {
	var counts secretVisibilitySourceCounts
	after := store.ZeroUUID
	const limit = 500
	for {
		rows, err := a.store.ListDiscoverySourcesPage(ctx, tenantID, after, limit)
		if err != nil {
			return counts, err
		}
		for _, src := range rows {
			switch src.Kind {
			case secretscan.RepositorySourceKind:
				counts.Repository++
			case secretscan.ThirdPartySourceKind:
				counts.ThirdParty++
			case "cloud_secret":
				counts.Cloud++
			}
		}
		if len(rows) < limit {
			break
		}
		after = rows[len(rows)-1].ID
	}
	return counts, nil
}

func (a *API) discoveryFindingKindCount(ctx context.Context, tenantID, kind string) (int, error) {
	after := store.ZeroUUID
	count := 0
	const limit = 500
	for {
		rows, err := a.store.ListDiscoveryFindingsPage(ctx, tenantID, "", after, limit)
		if err != nil {
			return 0, err
		}
		for _, f := range rows {
			if f.Kind == kind {
				count++
			}
		}
		if len(rows) < limit {
			break
		}
		after = rows[len(rows)-1].ID
	}
	return count, nil
}

func (a *API) cloudSecretDiscoveryProviderCounts(ctx context.Context, tenantID string) (map[string]int, error) {
	counts := map[string]int{}
	after := store.ZeroUUID
	const limit = 500
	for {
		rows, err := a.store.ListDiscoverySourcesPage(ctx, tenantID, after, limit)
		if err != nil {
			return nil, err
		}
		for _, src := range rows {
			// cloud_secret and secret_store sources run the same providers.
			if src.Kind != "cloud_secret" && src.Kind != "secret_store" {
				continue
			}
			var cfg struct {
				Providers []struct {
					Provider string `json:"provider"`
				} `json:"providers"`
			}
			if err := json.Unmarshal(src.Config, &cfg); err != nil {
				continue
			}
			seenInSource := map[string]bool{}
			for _, p := range cfg.Providers {
				id := normalizeCloudSecretManagerProvider(p.Provider)
				if id == "" {
					continue
				}
				seenInSource[id] = true
			}
			for id := range seenInSource {
				counts[id]++
			}
		}
		if len(rows) < limit {
			break
		}
		after = rows[len(rows)-1].ID
	}
	return counts, nil
}

func normalizeCloudSecretManagerProvider(provider string) string {
	switch strings.TrimSpace(strings.ToLower(provider)) {
	case "aws-secrets-manager", "aws-sm", "aws":
		return "aws-secrets-manager"
	case "gcp-secret-manager", "gcp-sm", "gcp":
		return "gcp-secret-manager"
	case "azure-key-vault", "azure-kv", "azure":
		return "azure-key-vault"
	case "hashicorp-vault", "vault":
		return "hashicorp-vault"
	case "github-actions", "gitlab-ci", "infisical", "conjur", "akeyless", "bitwarden-secrets-manager", "1password-connect", "doppler":
		return strings.TrimSpace(strings.ToLower(provider))
	default:
		return ""
	}
}

func buildSecretSyncTargetCatalog(generatedAt string, configured map[string]*secretsync.Target) secretSyncTargetCatalogResponse {
	if generatedAt == "" {
		generatedAt = "1970-01-01T00:00:00Z"
	}
	entries := secretsync.ProviderCatalog()
	targets := make([]secretSyncTargetResponse, 0, len(entries)+len(configured))
	byProvider := make(map[string]secretsync.ProviderCatalogEntry, len(entries))
	for _, entry := range entries {
		byProvider[entry.ID] = entry
	}
	configuredTargets := make([]string, 0, len(configured))
	for target := range configured {
		configuredTargets = append(configuredTargets, target)
	}
	sort.Strings(configuredTargets)
	emitted := make(map[string]bool, len(entries)+len(configured))
	for _, entry := range entries {
		target := configured[entry.ID]
		if target != nil && target.ProviderID() != entry.ID {
			// The operator reused a template ID for a different provider. Do not
			// advertise it as the template's protocol; add its real row below.
			continue
		}
		targets = append(targets, secretSyncTargetCatalogRow(entry.ID, entry, target))
		emitted[entry.ID] = true
	}
	for _, id := range configuredTargets {
		if emitted[id] {
			continue
		}
		target := configured[id]
		entry, known := byProvider[target.ProviderID()]
		if !known {
			entry = secretsync.ProviderCatalogEntry{ID: target.ProviderID(), Name: "Configured target", Platform: target.ProviderID()}
		}
		row := secretSyncTargetCatalogRow(id, entry, target)
		row.Name += " (" + id + ")"
		targets = append(targets, row)
	}
	// The integration catalog's targets with no implementation are listed
	// as discovered, each with what it waits for (A242).
	for _, d := range secretsync.DiscoveredTargets() {
		targets = append(targets, secretSyncTargetResponse{
			ID: d.ID, Name: d.Name, Platform: d.Platform, DeliveryMode: "not built",
			SecretHandling: secretSyncTargetSecretHandling, Capabilities: []string{},
			Qualification: "discovered", Note: d.Note,
		})
	}
	return secretSyncTargetCatalogResponse{
		Capability:        "CAP-SECR-03",
		Served:            true,
		GeneratedAt:       generatedAt,
		Targets:           targets,
		ConfiguredTargets: configuredTargets,
		OutboxMode:        "all target writes are queued in the sealed PostgreSQL outbox before delivery",
		EvidenceRefs: []string{
			"internal/secretsync/secretsync.go",
			"internal/secretsync/pushers.go",
			"internal/api/secrets.go",
			"internal/server/secrets_sync_served_test.go",
		},
		Residuals: []string{
			"operator must configure endpoint credentials for each active target",
			"large rollout orchestration and rollback receipts are separate remediation tracks",
		},
	}
}

func secretSyncTargetCatalogRow(id string, entry secretsync.ProviderCatalogEntry, target *secretsync.Target) secretSyncTargetResponse {
	capabilities := append([]string(nil), entry.Capabilities...)
	authMode := entry.AuthMode
	deliveryMode := entry.DeliveryMode
	if target != nil && target.WorkloadIdentityEnabled() {
		capabilities = append(capabilities, "workload-identity")
		authMode = "short-lived workload identity exchange"
	}
	if target != nil && target.PayloadSigned() && !slices.Contains(capabilities, "signed-payload") {
		// OD-12: a generic CI push the operator gave a signing key.
		capabilities = append(capabilities, "signed-payload")
		deliveryMode = "timestamped, HMAC-SHA256-signed JSON secret push over HTTPS; the receiver verifies X-Trstctl-Signature with the shared key"
	}
	return secretSyncTargetResponse{
		ID: id, Name: entry.Name, Platform: entry.Platform,
		Configured: target != nil, DeliveryMode: deliveryMode,
		AuthMode: authMode, WireFormat: entry.WireFormat,
		SecretHandling: secretSyncTargetSecretHandling, Capabilities: capabilities,
		ScopedSync: entry.ScopedSync, ReadBack: string(entry.ReadBack), Proof: entry.Proof,
		Qualification: entry.Qualification, Generic: entry.Generic,
	}
}

type cloudSecretManagerProviderSpec struct {
	ID                 string
	Name               string
	Platform           string
	DiscoverySupported bool
	DiscoveryReadOps   []string
	SyncSupported      bool
	SyncTargetID       string
	SyncWriteOperation string
	Capabilities       []string
	EvidenceRefs       []string
}

func cloudSecretManagerProviderSpecs() []cloudSecretManagerProviderSpec {
	return []cloudSecretManagerProviderSpec{
		{
			ID:                 "aws-secrets-manager",
			Name:               "AWS Secrets Manager",
			Platform:           "aws",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"secretsmanager.ListSecrets", "secretsmanager.GetSecretValue"},
			SyncSupported:      true,
			SyncTargetID:       "aws-secrets-manager",
			SyncWriteOperation: "secretsmanager.PutSecretValue",
			Capabilities:       []string{"cloud-secret-manager", "metadata-only-discovery", "sealed-outbox-sync", "sigv4", "binary-secret"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/awssm/awssm.go", "internal/secretsync/pushers.go"},
		},
		{
			ID:                 "gcp-secret-manager",
			Name:               "GCP Secret Manager",
			Platform:           "gcp",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"GET projects.secrets.list", "GET versions/latest:access"},
			SyncSupported:      true,
			SyncTargetID:       "gcp-secret-manager",
			SyncWriteOperation: "projects.secrets.addVersion",
			Capabilities:       []string{"cloud-secret-manager", "metadata-only-discovery", "sealed-outbox-sync", "versioned-secret"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/gcpsm/gcpsm.go", "internal/secretsync/pushers.go"},
		},
		{
			ID:                 "azure-key-vault",
			Name:               "Azure Key Vault",
			Platform:           "azure",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"GET /secrets", "GET /secrets/{name}"},
			SyncSupported:      true,
			SyncTargetID:       "azure-key-vault",
			SyncWriteOperation: "PUT /secrets/{name}",
			Capabilities:       []string{"cloud-secret-manager", "metadata-only-discovery", "sealed-outbox-sync", "versioned-secret"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/azurekv/azurekv.go", "internal/secretsync/pushers.go"},
		},
		{
			ID:                 "hashicorp-vault",
			Name:               "HashiCorp Vault KV",
			Platform:           "vault",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"LIST /v1/{mount}/metadata", "GET /v1/{mount}/data"},
			SyncSupported:      false,
			Capabilities:       []string{"cloud-secret-manager", "metadata-only-discovery", "vault-kv-v2"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/vaultkv/vaultkv.go"},
		},
		{
			ID:                 "github-actions",
			Name:               "GitHub secrets (Actions, Dependabot, Codespaces)",
			Platform:           "github",
			DiscoverySupported: true,
			DiscoveryReadOps: []string{"GET /repos/{owner}/{repo}/actions/secrets", "GET /repos/{owner}/{repo}/environments/{env}/secrets", "GET /orgs/{org}/actions/secrets",
				"GET /repos/{owner}/{repo}/dependabot/secrets", "GET /orgs/{org}/dependabot/secrets",
				"GET /repos/{owner}/{repo}/codespaces/secrets", "GET /orgs/{org}/codespaces/secrets", "GET /user", "GET /user/codespaces/secrets"},
			SyncSupported:      true,
			SyncTargetID:       "github-actions",
			SyncWriteOperation: "PUT /repos/{owner}/{repo}/actions/secrets/{name}",
			Capabilities:       []string{"code-host-secret-store", "metadata-only-discovery", "sealed-outbox-sync"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/githubactions/githubactions.go", "internal/secretsync/pushers.go"},
		},
		{
			ID:                 "gitlab-ci",
			Name:               "GitLab CI/CD variables",
			Platform:           "gitlab",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"GET /api/v4/projects/{id}/variables", "GET /api/v4/groups/{id}/variables", "GET /api/v4/admin/ci/variables"},
			SyncSupported:      true,
			SyncTargetID:       "gitlab-ci",
			SyncWriteOperation: "PUT /api/v4/projects/{id}/variables/{key}",
			Capabilities:       []string{"code-host-secret-store", "metadata-only-discovery", "sealed-outbox-sync"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/gitlabci/gitlabci.go", "internal/secretsync/pushers.go"},
		},
		// OD-13: further secret stores, discovery only (no sync target).
		{
			ID:                 "infisical",
			Name:               "Infisical secrets",
			Platform:           "infisical",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"POST /api/v1/auth/universal-auth/login", "GET /api/v1/projects", "GET /api/v4/secrets"},
			Capabilities:       []string{"secret-store", "metadata-only-discovery"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/infisical/infisical.go"},
		},
		{
			ID:                 "conjur",
			Name:               "CyberArk Conjur variables",
			Platform:           "conjur",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"POST /authn/{account}/{login}/authenticate", "GET /resources/{account}?kind=variable", "GET /secrets/{account}/variable/{id}"},
			Capabilities:       []string{"secret-store", "metadata-only-discovery"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/conjur/conjur.go"},
		},
		{
			ID:                 "akeyless",
			Name:               "Akeyless static secrets",
			Platform:           "akeyless",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"POST /auth", "POST /list-items", "POST /get-secret-value"},
			Capabilities:       []string{"secret-store", "metadata-only-discovery"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/akeyless/akeyless.go"},
		},
		// OD-14: restored from A173, discovery only.
		{
			ID:                 "1password-connect",
			Name:               "1Password Connect items",
			Platform:           "1password",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"GET /v1/vaults", "GET /v1/vaults/{id}/items", "GET /v1/vaults/{id}/items/{id}"},
			Capabilities:       []string{"secret-store", "metadata-only-discovery"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/onepassword/onepassword.go"},
		},
		{
			ID:                 "doppler",
			Name:               "Doppler secrets",
			Platform:           "doppler",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"GET /v3/projects", "GET /v3/configs", "GET /v3/configs/config/secrets/names", "GET /v3/configs/config/secrets"},
			Capabilities:       []string{"secret-store", "metadata-only-discovery"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/doppler/doppler.go"},
		},
		{
			ID:                 "bitwarden-secrets-manager",
			Name:               "Bitwarden Secrets Manager secrets",
			Platform:           "bitwarden",
			DiscoverySupported: true,
			DiscoveryReadOps:   []string{"POST /connect/token", "GET /organizations/{id}/secrets", "POST /secrets/get-by-ids"},
			Capabilities:       []string{"secret-store", "metadata-only-discovery", "client-side-decryption"},
			EvidenceRefs:       []string{"internal/discovery/cloudsecret/bitwardensm/bitwardensm.go", "internal/crypto/bwsm/bwsm.go"},
		},
	}
}

func configuredSyncTargetForProvider(configured map[string]*secretsync.Target, providerID, preferredID string) string {
	if target := configured[preferredID]; target != nil && target.ProviderID() == providerID {
		return preferredID
	}
	ids := make([]string, 0, len(configured))
	for id, target := range configured {
		if target != nil && target.ProviderID() == providerID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}

func buildCloudSecretManagerIntegration(generatedAt string, discoveryCounts map[string]int, configuredSync map[string]*secretsync.Target) cloudSecretManagerIntegrationResponse {
	if generatedAt == "" {
		generatedAt = "1970-01-01T00:00:00Z"
	}
	specs := cloudSecretManagerProviderSpecs()
	providers := make([]cloudSecretManagerProviderResponse, 0, len(specs))
	configuredProviders := make([]string, 0, len(specs))
	configuredSyncTargets := make([]string, 0, len(configuredSync))
	cloudSyncProviders := make(map[string]bool, len(specs))
	for _, spec := range specs {
		if spec.SyncSupported {
			cloudSyncProviders[spec.ID] = true
		}
	}
	summary := cloudSecretManagerSummaryResponse{TotalProviders: len(specs)}
	for id, target := range configuredSync {
		if id != "" && target != nil && cloudSyncProviders[target.ProviderID()] {
			configuredSyncTargets = append(configuredSyncTargets, id)
		}
	}
	sort.Strings(configuredSyncTargets)
	for _, spec := range specs {
		discoveryCount := discoveryCounts[spec.ID]
		discoveryConfigured := discoveryCount > 0
		actualSyncTargetID := configuredSyncTargetForProvider(configuredSync, spec.ID, spec.SyncTargetID)
		syncConfigured := actualSyncTargetID != ""
		syncTargetID := spec.SyncTargetID
		if syncConfigured {
			syncTargetID = actualSyncTargetID
		}
		if spec.DiscoverySupported {
			summary.DiscoverySupported++
		}
		if discoveryConfigured {
			summary.DiscoveryConfigured++
			configuredProviders = append(configuredProviders, spec.ID)
		}
		if spec.SyncSupported {
			summary.SyncSupported++
		}
		if syncConfigured {
			summary.SyncConfigured++
		}
		if discoveryConfigured && (!spec.SyncSupported || syncConfigured) {
			summary.FullyConfigured++
		}
		providers = append(providers, cloudSecretManagerProviderResponse{
			ID:                   spec.ID,
			Name:                 spec.Name,
			Platform:             spec.Platform,
			DiscoverySupported:   spec.DiscoverySupported,
			DiscoveryConfigured:  discoveryConfigured,
			DiscoverySourceKind:  "cloud_secret",
			DiscoverySourceCount: discoveryCount,
			DiscoveryReadOps:     append([]string(nil), spec.DiscoveryReadOps...),
			SyncSupported:        spec.SyncSupported,
			SyncConfigured:       syncConfigured,
			SyncTargetID:         syncTargetID,
			SyncWriteOperation:   spec.SyncWriteOperation,
			SecretHandling:       "secret values are read into []byte for certificate inspection or delivery only, then wiped; responses expose metadata only",
			Capabilities:         append([]string(nil), spec.Capabilities...),
			EvidenceRefs:         append([]string(nil), spec.EvidenceRefs...),
		})
	}
	sort.Strings(configuredProviders)
	summary.ConfiguredConnections = summary.DiscoveryConfigured + summary.SyncConfigured
	return cloudSecretManagerIntegrationResponse{
		Capability:            "CAP-SEC-04",
		Served:                true,
		GeneratedAt:           generatedAt,
		Summary:               summary,
		Providers:             providers,
		ConfiguredProviders:   configuredProviders,
		ConfiguredSyncTargets: configuredSyncTargets,
		DiscoveryMode:         "tenant-scoped cloud_secret sources run through the discovery outbox and call provider read APIs only",
		OutboxMode:            "sync writes are enqueued through the sealed PostgreSQL outbox before provider delivery",
		SecretHandling:        "cloud manager values never appear in API responses, audit events, or UI state; delivery and inspection use []byte and wipe buffers",
		ArchitectureControls:  []string{"AN-1 tenant-scoped source and secret rows", "AN-2 discovery/sync events", "AN-5 sync idempotency", "AN-6 outbox delivery", "AN-8 byte-backed secret handling"},
		EvidenceRefs: []string{
			"internal/api/secrets.go",
			"internal/server/discovery.go",
			"internal/discovery/cloudsecret/awssm/awssm.go",
			"internal/discovery/cloudsecret/gcpsm/gcpsm.go",
			"internal/discovery/cloudsecret/azurekv/azurekv.go",
			"internal/discovery/cloudsecret/vaultkv/vaultkv.go",
			"internal/secretsync/pushers.go",
			"internal/server/secrets_sync_served_test.go",
			"internal/server/discovery_served_test.go",
		},
		Residuals: []string{
			"operator must configure provider credential references before discovery or sync can execute",
			"Vault KV is read-only discovery in core; outbound Vault write sync remains a future provider-specific target",
			"estate-wide policy automation across every vault namespace remains broader than this integration posture",
		},
		RecommendedNextActions: []string{
			"configure cloud_secret sources for AWS, GCP, Azure, and Vault estates",
			"configure sync targets for AWS Secrets Manager, GCP Secret Manager, and Azure Key Vault",
			"review discovery findings before promoting imported secret-manager certificates to managed inventory",
		},
	}
}

func buildUnvaultedSecretPosture(generatedAt string, sourceCounts secretVisibilitySourceCounts, discoveryCounts map[string]int, configuredSync map[string]*secretsync.Target, leakedFindings int) unvaultedSecretPostureResponse {
	if generatedAt == "" {
		generatedAt = "1970-01-01T00:00:00Z"
	}
	detectionSources := []unvaultedSecretDetectionSourceResponse{
		{
			ID:              "repositories",
			Name:            "Git repository secret scanning",
			SourceKind:      secretscan.RepositorySourceKind,
			ConfiguredCount: sourceCounts.Repository,
			DetectionMode:   "webhook or served discovery run invokes the pinned Gitleaks runner against a checkout path or safe clone URL",
			SecretHandling:  "findings persist rule/file/line/fingerprint metadata only; matched secret values stay in the redacted scanner report",
			FindingsKind:    "leaked_secret",
			Capabilities:    []string{"unvaulted-secret-detection", "repository-scan", "redacted-findings", "release-gate"},
			EvidenceRefs:    []string{"internal/secretscan/repository.go", "internal/server/discovery.go", "internal/api/secrets.go"},
		},
		{
			ID:              "third-party-artifacts",
			Name:            "CI/CD, registry, Slack, and Jira artifact scanning",
			SourceKind:      secretscan.ThirdPartySourceKind,
			ConfiguredCount: sourceCounts.ThirdParty,
			DetectionMode:   "served ingest creates metadata-only discovery sources and scans operator-owned artifact paths",
			SecretHandling:  "artifact contents remain in the supplied artifact; findings persist redacted scanner metadata only",
			FindingsKind:    "leaked_secret",
			Capabilities:    []string{"unvaulted-secret-detection", "ci-cd-log", "container-registry", "slack-export", "jira-export"},
			EvidenceRefs:    []string{"internal/secretscan/thirdparty.go", "internal/server/discovery.go", "internal/api/secrets.go"},
		},
	}
	providers := make([]unvaultedSecretVaultProviderResponse, 0, len(cloudSecretManagerProviderSpecs()))
	configuredVaults := make([]string, 0, len(discoveryCounts))
	configuredSyncTargets := make([]string, 0, len(configuredSync))
	summary := unvaultedSecretSummaryResponse{
		RepositorySources:       sourceCounts.Repository,
		ThirdPartySources:       sourceCounts.ThirdParty,
		CloudSecretSources:      sourceCounts.Cloud,
		VaultProvidersSupported: len(cloudSecretManagerProviderSpecs()),
		LeakedSecretFindings:    leakedFindings,
	}
	for target := range configuredSync {
		if target != "" {
			configuredSyncTargets = append(configuredSyncTargets, target)
		}
	}
	sort.Strings(configuredSyncTargets)
	summary.SyncTargetsConfigured = len(configuredSyncTargets)
	for _, spec := range cloudSecretManagerProviderSpecs() {
		discoveryCount := discoveryCounts[spec.ID]
		discoveryConfigured := discoveryCount > 0
		syncConfigured := configuredSyncTargetForProvider(configuredSync, spec.ID, spec.SyncTargetID) != ""
		if discoveryConfigured {
			configuredVaults = append(configuredVaults, spec.ID)
			summary.VaultProvidersVisible++
		}
		caps := append([]string{"vault-augmentation", "multi-vault-visibility"}, spec.Capabilities...)
		mode := "discover vault contents as metadata-only secret-manager findings"
		if spec.SyncSupported {
			mode = "discover vault contents and promote remediated secrets into the configured vault through sealed-outbox sync"
		}
		providers = append(providers, unvaultedSecretVaultProviderResponse{
			ID:                   spec.ID,
			Name:                 spec.Name,
			DiscoveryConfigured:  discoveryConfigured,
			DiscoverySourceCount: discoveryCount,
			SyncSupported:        spec.SyncSupported,
			SyncConfigured:       syncConfigured,
			AugmentationMode:     mode,
			Capabilities:         caps,
			EvidenceRefs:         append([]string(nil), spec.EvidenceRefs...),
		})
	}
	sort.Strings(configuredVaults)
	return unvaultedSecretPostureResponse{ // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
		Capability:            "CAP-SECR-07",
		Served:                true,
		GeneratedAt:           generatedAt,
		Summary:               summary,
		DetectionSources:      detectionSources,
		VaultProviders:        providers,
		ConfiguredVaults:      configuredVaults,
		ConfiguredSyncTargets: configuredSyncTargets,
		Workflow: []string{
			"detect unvaulted secrets from served repository and third-party artifact scans",
			"record leaked_secret findings with redacted scanner metadata only",
			"discover existing vault/cloud-secret-manager coverage across AWS, GCP, Azure, and HashiCorp Vault",
			"augment by syncing remediated trstctl secrets to configured AWS/GCP/Azure secret-manager targets through the sealed outbox",
		},
		SecretHandling: "unvaulted detections persist metadata only; vault values and synced secrets are handled as []byte in scanner/provider boundaries and never returned by this posture route",
		ArchitectureControls: []string{
			"AN-1 tenant-scoped discovery sources, findings, and secret sync rows",
			"AN-2 discovery and sync results are event-backed projections",
			"AN-5 sync mutations are idempotent",
			"AN-6 external vault writes use the sealed outbox before provider delivery",
			"AN-8 scanner/provider secret material is redacted or byte-backed and absent from responses",
		},
		EvidenceRefs: []string{
			"internal/secretscan/gitleaks.go",
			"internal/secretscan/repository.go",
			"internal/secretscan/thirdparty.go",
			"internal/server/discovery.go",
			"internal/discovery/cloudsecret",
			"internal/secretsync/pushers.go",
			"internal/server/secrets_sync_served_test.go",
			"internal/api/secrets.go",
		},
		Residuals: []string{
			"automated pull-request rewrites and developer push-back workflows remain outside this posture route",
			"Vault KV is discovery-only in core until a provider-specific outbound Vault sync target is configured",
			"full organization-wide vault ownership campaigns remain part of broader NHI governance work",
		},
		RecommendedNextActions: []string{
			"wire repository and third-party scan sources for every code, CI, registry, chat, and ticketing surface",
			"configure cloud_secret discovery for each vault and cloud secret-manager estate",
			"sync remediated application secrets into configured AWS/GCP/Azure targets and track leaked_secret findings to closure",
		},
	}
}

func (a *API) kubernetesSecretOperator(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, buildKubernetesSecretOperator(time.Now().UTC().Format(time.RFC3339)))
}

func buildKubernetesSecretOperator(generatedAt string) kubernetesSecretOperatorResponse {
	if generatedAt == "" {
		generatedAt = "1970-01-01T00:00:00Z"
	}
	return kubernetesSecretOperatorResponse{
		Capability:  "CAP-SECR-04",
		Served:      true,
		GeneratedAt: generatedAt,
		CRDs: []kubernetesSecretOperatorCRDResponse{
			{
				Kind:       "TrstctlSecretSync",
				APIGroup:   "trstctl.com",
				APIVersion: "trstctl.com/v1alpha1",
				Plural:     "trstctlsecretsyncs",
				Status:     "served",
				Owns: []string{
					"Kubernetes Secret data",
					"status.phase",
					"status.targetSecret",
					"status.contentHash",
					"status.reloadedWorkloads",
				},
				EvidenceRef: "deploy/operator/crd.yaml",
			},
			{
				Kind:       "TrstctlControlPlane",
				APIGroup:   "trstctl.com",
				APIVersion: "trstctl.com/v1alpha1",
				Plural:     "trstctlcontrolplanes",
				Status:     "served",
				Owns: []string{
					"control-plane Deployment",
					"status.phase",
				},
				EvidenceRef: "deploy/operator/crd.yaml",
			},
		},
		SyncFlow: []string{
			"TrstctlSecretSync.spec.data remoteRef.name resolves through GET /api/v1/secrets/store/{name}?resolve=true",
			"operator writes a Kubernetes Secret with base64 data and trstctl.com/secret-sync-hash metadata",
			"operator records status.phase, targetSecret, syncedKeys, contentHash, and reloadedWorkloads",
		},
		ReloadWorkloads: []string{"Deployment", "StatefulSet", "DaemonSet"},
		SecretHandling:  "operator reads resolved values as bytes, writes only Kubernetes Secret data, wipes resolved buffers, and reports metadata only",
		ArchitectureControls: []string{
			"control-plane token is read from a Kubernetes Secret reference",
			"CRD reconciliation is namespace-scoped and idempotent",
			"workload reload is a pod-template annotation patch, not a pod delete",
		},
		EvidenceRefs: []string{
			"internal/operator/secretsync.go",
			"internal/operator/reconcile_test.go",
			"deploy/operator/crd.yaml",
			"deploy/operator/operator.yaml",
			"internal/server/secrets_sync_served_test.go",
		},
		Residuals: []string{
			"operator still uses a polling reconcile loop rather than a shared informer/workqueue controller",
			"Helm still owns service, ingress, network policy, and signer deployment topology",
			"operator status reports last reconciliation state but not a durable per-delivery history",
		},
		RecommendedNextActions: []string{
			"move the polling loop to informer-backed watch queues before very large cluster counts",
			"add drift/remediation receipts for every reload patch",
			"publish Helm examples for isolated signer and NetworkPolicy defaults",
		},
	}
}

func (a *API) secretWorkloadInjection(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, buildSecretWorkloadInjection(time.Now().UTC().Format(time.RFC3339)))
}

func buildSecretWorkloadInjection(generatedAt string) secretWorkloadInjectionResponse {
	if generatedAt == "" {
		generatedAt = "1970-01-01T00:00:00Z"
	}
	return secretWorkloadInjectionResponse{
		Capability:  "CAP-SECR-05",
		Served:      true,
		GeneratedAt: generatedAt,
		CRD: secretWorkloadInjectionCRDResponse{
			Kind:       "TrstctlSecretInjection",
			APIGroup:   "trstctl.com",
			APIVersion: "trstctl.com/v1alpha1",
			Plural:     "trstctlsecretinjections",
			Status:     "served",
			Owns: []string{
				"app-container file mounts",
				"optional env valueFrom secretKeyRef entries",
				"trstctl-agent secret-injection sidecar",
				"status.phase",
				"status.contentHash",
				"status.injectedWorkloads",
			},
			EvidenceRef: "deploy/operator/crd.yaml",
		},
		Modes: []secretWorkloadInjectionModeResponse{
			{ // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
				ID:             "file",
				Name:           "Shared-volume file injection",
				DeliveredBy:    "TrstctlSecretInjection + trstctl-agent --secret-inject sidecar",
				WorkloadChange: "operator patches pod template with source Secret volume, memory emptyDir, sidecar, and app read-only mount",
				SecretHandling: "sidecar reads Kubernetes Secret volume files as []byte and republishes them into the shared volume with restrictive file mode",
				Capabilities:   []string{"no-code-workload-injection", "sidecar-agent", "file-projection", "rotation-republish"},
			},
			{
				ID:             "env",
				Name:           "Environment reference injection",
				DeliveredBy:    "Kubernetes valueFrom.secretKeyRef patched by the operator",
				WorkloadChange: "operator adds env entries that reference source Secret keys without embedding values in the pod template",
				SecretHandling: "secret value resolution stays inside Kubernetes; trstctl stores only the metadata reference",
				Capabilities:   []string{"no-code-workload-injection", "env-reference", "metadata-only-patch"},
			},
		},
		WorkloadKinds:  []string{"Deployment", "StatefulSet", "DaemonSet"},
		SidecarCommand: []string{"/usr/local/bin/trstctl-agent", "--secret-inject", "--secret-inject-source-dir=/var/run/trstctl/source", "--secret-inject-target-dir=/trstctl/secrets"},
		Annotations: []string{
			"trstctl.com/secret-injection-hash",
			"trstctl.com/secret-injection-name",
			"trstctl.com/secret-injection-source",
		},
		SyncDependency: "TrstctlSecretInjection consumes a Kubernetes Secret, commonly produced by TrstctlSecretSync; it does not read trstctl application-secret values directly.",
		SecretHandling: "the operator reads only Kubernetes Secret metadata/content hash; secret values remain in Kubernetes Secret volumes or valueFrom references, and the sidecar copies bytes without converting them to strings",
		ArchitectureControls: []string{
			"AN-1 namespace-scoped CRDs pair with tenant-scoped trstctl secret resolution in TrstctlSecretSync",
			"AN-5 reconcile is level-based and idempotent",
			"AN-7 injection runs in the workload pod sidecar, isolated from control-plane workers",
			"AN-8 values are byte-backed in the sidecar and absent from API, status, audit, and pod-template metadata",
		},
		EvidenceRefs: []string{
			"internal/operator/secretinjection.go",
			"internal/operator/reconcile_test.go",
			"internal/agent/secretinject/secretinject.go",
			"cmd/trstctl-agent/main.go",
			"deploy/operator/crd.yaml",
			"deploy/operator/operator.yaml",
		},
		Residuals: []string{
			"operator still polls rather than using informer-backed work queues",
			"file injection assumes applications can consume mounted files or env references without app code changes",
			"multi-cluster rollout policy and canary orchestration remain broader deployment automation tracks",
		},
		RecommendedNextActions: []string{
			"sync desired trstctl secrets into a namespace-local Kubernetes Secret with TrstctlSecretSync",
			"declare TrstctlSecretInjection items for the app's expected filenames or env names",
			"watch status.injectedWorkloads and rollout annotations before removing legacy secret mounts",
		},
	}
}

// requireApprovedSyncDestinationAuthority (C0351): a single-secret push into the
// destination of an approval-gated scoped sync is the same effect the gate
// guards, so it needs the authority that leaving the gate needs.
func (a *API) requireApprovedSyncDestinationAuthority(ctx context.Context, tenantID string, req secretSyncRequest) error {
	if a.store == nil {
		return nil
	}
	defs, err := a.store.ListSecretScopedSyncs(ctx, tenantID)
	if err != nil {
		return err
	}
	if name, gated := scopedSyncGatesRemoteKey(defs, req.Target, req.RemoteKey); gated {
		return requireScopedSyncGateAuthority(ctx, tenantID, "a sync into the destination of approval-gated sync "+name)
	}
	return nil
}

// scopedSyncGatesRemoteKey reports the approved definition whose destination
// contains remoteKey on target.
func scopedSyncGatesRemoteKey(defs []store.SecretScopedSync, target, remoteKey string) (string, bool) {
	for _, d := range defs {
		if d.Mode != scopedSyncModeApproved || d.Target != target {
			continue
		}
		prefix := strings.Trim(d.DestinationPrefix, "/")
		if prefix == "" || strings.HasPrefix(strings.TrimLeft(remoteKey, "/"), prefix) {
			return d.Name, true
		}
	}
	return "", false
}
