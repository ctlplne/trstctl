// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/envoy"
	"trstctl.com/trstctl/internal/connector/native"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

type connectorCatalogItem struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	DeliveryMode string `json:"delivery_mode"`
	Rollback     string `json:"rollback"`
	// ExecutesRollback reports whether trstctl can PERFORM the rollback above
	// rather than describe it (epic D4). It is read from the connector census,
	// never written beside the prose, because the prose is a procedure and this
	// is a claim about the binary — and an operator reading "we can roll this
	// back" during an incident and finding out otherwise is the specific
	// failure the truth-integrity work exists to prevent.
	ExecutesRollback bool `json:"executes_rollback"`
	// DeviceProven reports whether this family's deploy is exercised against a
	// faithful double of its device API in this repository (epic E1).
	//
	// Distinct from the conformance suite every connector passes. That suite
	// runs against an in-memory double that accepts any request, so it proves a
	// connector respects its capability grant and is replay-deterministic — and
	// proves nothing about whether the appliance would have accepted the call.
	// For an appliance family, whose entire implementation is an API
	// conversation, that is the only question that matters.
	//
	// False on a host connector is not a gap: there is no device API to emulate,
	// so this is simply not the proof that covers it.
	DeviceProven bool `json:"device_proven"`
	// Support is the attested support surface for this family (epic E3):
	// which management API it speaks, which operations are exercised against a
	// double of it, and what it cannot do. Absent for host connectors, whose
	// "API contract" is the filesystem.
	Support *connectorSupportRow `json:"support,omitempty"`
	// B-6: the catalog described WHAT each connector deploys but not what it
	// is permitted to do or how it behaves on a redelivery — the two facts an
	// operator actually needs before authorizing a privileged deployment.
	// These are read from the live registry, never hardcoded beside the
	// description, so the catalog cannot drift from what the process will
	// enforce.
	//
	// Native is true when this build carries a native implementation;
	// otherwise delivery falls to a signed plugin or a receipt.
	Native bool `json:"native"`
	// Capabilities is the sandbox grant the family declares (fs.read,
	// fs.write, net.dial, process.exec): the registry's for a connector this
	// process runs, the shipped census's for one an enrolled agent runs
	// (A75). Empty means no privileged operation, or a family this build does
	// not ship.
	Capabilities []string `json:"capabilities"`
	// GrantSource says where Capabilities came from: "registry" (this
	// process's live connector), "shipped" (the binary's grant census for a
	// family an agent executes), or "none".
	GrantSource string `json:"grant_source"`
	// Executor says who performs this family's deploys in this estate (A74):
	// "host_agent" (the enrolled host agent's binary), "network_relay" (an
	// enrolled relay's binary), "control_plane" (this process's registry), or
	// "none" — listed for its description, but nothing here executes it, and
	// a target for it cannot deploy until the family is enabled or a relay
	// reports carrying a plugin by that name.
	Executor string `json:"executor"`
	// Isolation says how this control plane runs the family's code (A153):
	// wasm_sandbox (a fresh instance of the embedded connector module per
	// operation, reaching only the family's capability-gated sandbox) or
	// in_process (trusted code in this process). Empty when the control plane
	// does not run the family: an enrolled agent chooses its own isolation.
	Isolation string `json:"isolation,omitempty"`
	// ReplaySafety is the audited redelivery contract: "reconciled" when the
	// receiver converges on retry, "at-most-once" otherwise. It fails closed
	// to at-most-once for anything unregistered.
	ReplaySafety string `json:"replay_safety"`
	// TargetVantage is where this connector's deploy work executes (epic A3):
	// "host_agent" for services on a machine an agent can run on,
	// "network_relay" for appliances driven from inside their segment, and
	// "control_plane" for cloud stores — and for anything undeclared, because
	// unaudited work stays where it always ran. Read from the live registry
	// census, never hardcoded beside the description.
	TargetVantage string `json:"target_vantage"`
	// ApplianceKeyGeneration is true for a family whose appliance can generate
	// the subject key itself and send only a CSR, which a target asks for with
	// key_generation=appliance (A122). Read from the appliance-key census.
	ApplianceKeyGeneration bool `json:"appliance_key_generation"`
	// RelayParity is this family's position in the accepted E1 relay migration.
	// It is present for all thirteen source-plan families, including families
	// whose current runtime is host-agent or control-plane. Omitting those rows
	// would let implementation scope silently shrink product acceptance.
	RelayParity *connectorRelayParity `json:"relay_parity,omitempty"`
	// Qualification is how far the family is proven (A242): implemented,
	// served, locally-proven or vendor-qualified (discovered for a name with
	// no implementation).
	Qualification string `json:"qualification"`
}

// connectorRelayParity is one appliance family's E1 gate status.
//
// Missing gates are named individually rather than summarized as a percentage.
// A number lets a reader believe the remainder is small and similar; the names
// say that cisco is held back by having no rollback and no readback, which is a
// different conversation from f5 being held back by HA-peer sync.
type connectorRelayParity struct {
	Met     []string `json:"met"`
	Missing []string `json:"missing"`
	// Disposition is the closed status: migrated, architecture_exception, or
	// unimplemented. It is authoritative; the booleans below remain for older
	// clients that predate AUD-33.
	Disposition string `json:"disposition"`
	// Outstanding are E1 deliverables that do not block migration but are not
	// built. Reported so a migrated family cannot read as a finished one.
	Outstanding   []string `json:"outstanding"`
	RelayMigrated bool     `json:"relay_migrated"`
	// CPRetained marks a family whose control-plane path remains an open
	// architecture exception because its device API cannot express the required
	// rollback/readback. ScopeNote carries the exact reason.
	CPRetained bool   `json:"cp_retained"`
	ScopeNote  string `json:"scope_note,omitempty"`
	Detail     string `json:"detail"`
}

// connectorSupportRow is what this repository can truthfully attest about a
// family (epic E3).
//
// Deliberately NOT a firmware compatibility range. A version range is a claim
// about hardware somebody ran, and nothing here runs against a device — so
// publishing one would be marketing in the shape of evidence, and an operator
// would plan a migration around it. What is published instead is the API
// contract, the operations exercised against a faithful double of it, and the
// limits, every part of which is backed by a test that runs in CI.
type connectorSupportRow struct {
	APIContract      string   `json:"api_contract"`
	ProvenOperations []string `json:"proven_operations"`
	KnownLimits      []string `json:"known_limits"`
	// HardwareTested is false for every family today. It is a field rather than
	// a footnote so the surface cannot quietly imply otherwise.
	HardwareTested bool `json:"hardware_tested"`
	// Detail is the sentence that stops a reader inferring more than is meant.
	Detail string `json:"detail"`
}

type connectorCatalogResponse struct {
	Items []connectorCatalogItem `json:"items"`
	// RelayPlugins is a bounded page of certificate-bound relay runtime views.
	// It is separate from Items because a third-party name need not be one of the
	// native catalog's static families, and because provenance/grants belong to
	// the exact relay that loaded the module.
	RelayPlugins           []relayPluginRuntime `json:"relay_plugins"`
	RelayPluginsNextCursor string               `json:"relay_plugins_next_cursor,omitempty"`
}

type relayPluginRuntime struct {
	AgentID           string               `json:"agent_id"`
	AgentName         string               `json:"agent_name"`
	AgentStatus       string               `json:"agent_status"`
	ReportedAt        string               `json:"reported_at"`
	SignerFingerprint string               `json:"signer_fingerprint"`
	SignatureVerified bool                 `json:"signature_verified"`
	MetadataOnly      bool                 `json:"metadata_only"`
	Plugins           []plugincensus.Entry `json:"plugins"`
}

type deploymentTargetRequest struct {
	Name      string          `json:"name"`
	Connector string          `json:"connector"`
	Config    json.RawMessage `json:"config"`
	Enabled   *bool           `json:"enabled,omitempty"`
}

type deploymentTargetResponse struct {
	ID         string          `json:"id"`
	RevisionID string          `json:"revision_id"`
	TenantID   string          `json:"tenant_id"`
	Name       string          `json:"name"`
	Connector  string          `json:"connector"`
	Config     json.RawMessage `json:"config"`
	Enabled    bool            `json:"enabled"`
	CreatedAt  time.Time       `json:"created_at"`
	// RollbackReadiness is present on the single-target read (A46): whether a
	// rollback would find a predecessor to restore, and if not, why.
	RollbackReadiness *rollbackReadiness `json:"rollback_readiness,omitempty"`
	// RenewalPausedIdentities lists identities whose automatic renewal an operator
	// rollback holds on this target (B4-8); present on the single-target read.
	RenewalPausedIdentities []string `json:"renewal_paused_identities,omitempty"`
	// KeyStorage is where the device says the key in use lives, for a kind of
	// destination that tells; present on the single-target read.
	KeyStorage *targetKeyStorageResponse `json:"key_storage,omitempty"`
}

type identityConnectorTargetRequest struct {
	TargetID string `json:"target_id"`
}

type endpointBindingRequest struct {
	PoolIdentityID      string `json:"pool_identity_id,omitempty"`
	SubjectKeyAlgorithm string `json:"subject_key_algorithm,omitempty"`
	OwnerID             string `json:"owner_id"`
	// ConfirmedCertificate is the person's answer about the certificate that the preview showed.
	ConfirmedCertificate string                   `json:"confirmed_certificate_sha256,omitempty"`
	ReplaceIdentityID    string                   `json:"replace_identity_id,omitempty"`
	IdentityName         string                   `json:"identity_name"`
	ProfileName          string                   `json:"profile_name,omitempty"`
	TargetID             string                   `json:"target_id"`
	Target               *deploymentTargetRequest `json:"target"`
	Issuer               endpointIssuerRequest    `json:"issuer"`
	Reason               string                   `json:"reason"`
	PreviewFingerprint   string                   `json:"preview_fingerprint"`
	// WildcardAcknowledged is a person's acceptance that one key then works for
	// every host directly under the domain.
	WildcardAcknowledged bool `json:"wildcard_blast_radius_acknowledged,omitempty"`
}

type endpointBindingResponse struct {
	Identity               identityResponse         `json:"identity"`
	ReplacedIdentityID     string                   `json:"replaced_identity_id,omitempty"`
	Target                 deploymentTargetResponse `json:"target"`
	Issuer                 endpointIssuerSummary    `json:"issuer"`
	PreviewFingerprint     string                   `json:"preview_fingerprint"`
	QueuedLifecycleIntents []string                 `json:"queued_lifecycle_intents"`
	RenewalIntent          string                   `json:"renewal_intent"`
}

const (
	endpointIssuerPlatform = "platform"
	endpointIssuerPrivate  = "private"
	endpointIssuerExternal = "external"
	endpointPlatformCAID   = "trstctl-issuing-ca"
)

type endpointIssuerRequest struct {
	Source string `json:"source"`
	ID     string `json:"id"`
}

type endpointIssuerSummary struct {
	Source       string `json:"source"`
	ID           string `json:"id"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Availability string `json:"availability"`
	// upstreamDNS01 is in-process only: the authority needs a tenant DNS-01
	// provider config to validate names (see checkEndpointIssuerValidationPrerequisites).
	upstreamDNS01 bool
}

type endpointBindingTargetSummary struct {
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name"`
	Connector string          `json:"connector"`
	Config    json.RawMessage `json:"config"`
	Enabled   bool            `json:"enabled"`
	Revision  string          `json:"revision,omitempty"`
}

type endpointBindingCustody struct {
	KeyOrigin              string `json:"key_origin"`
	PrivateKeyControlPlane bool   `json:"private_key_enters_control_plane"`
	Detail                 string `json:"detail"`
}

type endpointBindingPreviewResponse struct {
	WildcardAcknowledged    bool   `json:"wildcard_blast_radius_acknowledged,omitempty"`
	PoolIdentityID          string `json:"pool_identity_id,omitempty"`
	poolDigest              string
	SubjectKeyAlgorithm     string                                  `json:"subject_key_algorithm,omitempty"`
	ExistingIdentityVersion uint64                                  `json:"existing_identity_version,omitempty"`
	Issuance                *store.OperationApprovalIssuanceBinding `json:"issuance"`
	ApprovalRequired        bool                                    `json:"approval_required"`
	// CurrentKey is the key the site has now, when the inventory knows it, and NewKey the key it gets.
	CurrentKey              string            `json:"current_key,omitempty"`
	NewKey                  string            `json:"new_key"`
	Capability              string            `json:"capability"`
	Ready                   bool              `json:"ready"`
	EffectFree              bool              `json:"effect_free"`
	RequestFingerprint      string            `json:"request_fingerprint"`
	OwnerID                 string            `json:"owner_id"`
	IdentityName            string            `json:"identity_name"`
	ExistingIdentity        *identityResponse `json:"existing_identity,omitempty"`
	ReplacedIdentity        *identityResponse `json:"replaced_identity,omitempty"`
	ReplacedIdentityVersion uint64            `json:"replaced_identity_version,omitempty"`
	replacementSource       store.Identity
	Issuer                  endpointIssuerSummary        `json:"issuer"`
	Target                  endpointBindingTargetSummary `json:"target"`
	Custody                 endpointBindingCustody       `json:"custody"`
	Changes                 []string                     `json:"changes"`
	// DestinationCertificate is set when a person has to say that a certificate is theirs.
	DestinationCertificate *endpointDestinationCertificate `json:"destination_certificate,omitempty"`
	QueuedLifecycleIntents []string                        `json:"queued_lifecycle_intents"`
	RecoverySteps          []string                        `json:"recovery_steps"`
	RecoveryReadiness      *endpointRecoveryReadiness      `json:"recovery_readiness,omitempty"`
	VerificationSteps      []string                        `json:"verification_steps"`
	PreviewWrites          []string                        `json:"preview_writes"`
	PreviewExternalEffects []string                        `json:"preview_external_effects"`
}

type connectorTargetActionRequest struct {
	IdentityID string `json:"identity_id"`
	Reason     string `json:"reason"`
	// takesMoveBack is set by a move's way back: its pause ends with the replacement.
	takesMoveBack bool
}

type connectorDeliveryResponse struct {
	Retry          *store.HostDeliveryRetry `json:"retry,omitempty"`
	RetryPending   bool                     `json:"retry_pending,omitempty"`
	ID             string                   `json:"id"`
	TenantID       string                   `json:"tenant_id"`
	OutboxID       *int64                   `json:"outbox_id,omitempty"`
	IdentityID     *string                  `json:"identity_id,omitempty"`
	Destination    string                   `json:"destination"`
	Connector      string                   `json:"connector"`
	Target         string                   `json:"target"`
	Fingerprint    string                   `json:"fingerprint"`
	Status         string                   `json:"status"`
	Attempts       int                      `json:"attempts"`
	Reason         string                   `json:"reason"`
	Detail         string                   `json:"detail"`
	RollbackRef    string                   `json:"rollback_ref"`
	IdempotencyKey string                   `json:"idempotency_key"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

type outboxCircuitResponse struct {
	TenantID    string     `json:"tenant_id"`
	Destination string     `json:"destination"`
	State       string     `json:"state"`
	Failures    int        `json:"failures"`
	OpenUntil   *time.Time `json:"open_until,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastError   string     `json:"last_error,omitempty"`
}

type rotationRunResponse struct {
	ID                     string                   `json:"id"`
	TenantID               string                   `json:"tenant_id"`
	IdentityID             string                   `json:"identity_id"`
	OutboxID               *int64                   `json:"outbox_id,omitempty"`
	Status                 string                   `json:"status"`
	Trigger                string                   `json:"trigger"`
	Reason                 string                   `json:"reason"`
	PredecessorFingerprint string                   `json:"predecessor_fingerprint"`
	SuccessorFingerprint   string                   `json:"successor_fingerprint"`
	RollbackRef            string                   `json:"rollback_ref"`
	Error                  string                   `json:"error"`
	IdempotencyKey         string                   `json:"idempotency_key"`
	CreatedAt              time.Time                `json:"created_at"`
	UpdatedAt              time.Time                `json:"updated_at"`
	CompletedAt            *time.Time               `json:"completed_at,omitempty"`
	HostJob                *rotationHostJobResponse `json:"host_job,omitempty"`
}

type rotationHostJobResponse struct {
	ID          int64      `json:"id"`
	Status      string     `json:"status"`
	Attempts    int        `json:"attempts"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

func toOutboxCircuitResponse(s orchestrator.CircuitSnapshot) outboxCircuitResponse {
	var openUntil *time.Time
	if !s.OpenUntil.IsZero() {
		t := s.OpenUntil
		openUntil = &t
	}
	return outboxCircuitResponse{
		TenantID: s.TenantID, Destination: s.Destination, State: string(s.State),
		Failures: s.Failures, OpenUntil: openUntil, UpdatedAt: s.UpdatedAt, LastError: s.LastError,
	}
}

func toConnectorDeliveryResponse(r store.ConnectorDeliveryReceipt) connectorDeliveryResponse {
	if advice := store.HostRefusalAdvice(r.Detail); advice != "" {
		r.Detail += ". " + advice
	}
	return connectorDeliveryResponse{
		ID: r.ID, TenantID: r.TenantID, OutboxID: maskOutboxIDPtr(r.TenantID, r.OutboxID), IdentityID: r.IdentityID,
		Destination: r.Destination, Connector: r.Connector, Target: r.Target,
		Fingerprint: r.Fingerprint, Status: r.Status, Attempts: r.Attempts,
		Reason: r.Reason, Detail: r.Detail, RollbackRef: r.RollbackRef,
		IdempotencyKey: r.IdempotencyKey, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func toDeploymentTargetResponse(t store.DeploymentTarget) deploymentTargetResponse {
	cfg := t.Config
	if len(cfg) == 0 {
		cfg = json.RawMessage("{}")
	}
	return deploymentTargetResponse{
		ID: t.ID, RevisionID: t.RevisionID, TenantID: t.TenantID, Name: t.Name, Connector: t.Type, Config: cfg, Enabled: t.Enabled, CreatedAt: t.CreatedAt,
	}
}

func deploymentTargetRequestEnabled(enabled *bool) bool {
	return enabled == nil || *enabled
}

func requireDeploymentTargetEnabled(target store.DeploymentTarget) error {
	if target.Enabled {
		return nil
	}
	return errStatus(http.StatusConflict,
		"deployment target is disabled; enable it only after its agent or relay and endpoint have been verified; nothing was queued or changed")
}

func requireIdentityConnectorCompatible(identity store.Identity, target store.DeploymentTarget) error {
	if len(identity.Attributes) == 0 {
		return nil
	}
	var attributes struct {
		IntendedConnector string `json:"intended_connector"`
	}
	if err := json.Unmarshal(identity.Attributes, &attributes); err != nil {
		return errStatus(http.StatusConflict,
			"identity connector intent could not be read; repair its metadata before selecting a destination; nothing was queued or changed")
	}
	intended := strings.TrimSpace(attributes.IntendedConnector)
	connectorName := strings.TrimSpace(target.Type)
	if intended == "" || strings.EqualFold(intended, connectorName) {
		return nil
	}
	return errStatus(http.StatusConflict,
		"identity is intended for "+intended+", but the selected destination uses "+connectorName+"; choose a matching destination; nothing was queued or changed")
}

// requireIdentityBoundForRollback (C0321): a re-bind restores a predecessor
// from the identity's own delivery history, so the identity must be the one
// bound to this target. A host target is bound by its agent's deploy evidence.
func requireIdentityBoundForRollback(identity store.Identity, target store.DeploymentTarget) error {
	if connector.CanRollbackOnHost(target.Type) || identityDeploymentTargetID(identity) == target.ID {
		return nil
	}
	return errStatus(http.StatusConflict,
		"this identity is not bound to this deployment target, so its certificates were never delivered here; no rollback was queued or recorded")
}

func identityDeploymentTargetID(identity store.Identity) string {
	if len(identity.Attributes) == 0 {
		return ""
	}
	var attributes struct {
		DeploymentTargetID string `json:"deployment_target_id"`
	}
	if err := json.Unmarshal(identity.Attributes, &attributes); err != nil {
		return ""
	}
	return strings.TrimSpace(attributes.DeploymentTargetID)
}

func toRotationRunResponse(r store.RotationRun) rotationRunResponse {
	return rotationRunResponse{
		ID: r.ID, TenantID: r.TenantID, IdentityID: r.IdentityID, OutboxID: maskOutboxIDPtr(r.TenantID, r.OutboxID),
		Status: r.Status, Trigger: r.Trigger, Reason: r.Reason,
		PredecessorFingerprint: r.PredecessorFingerprint, SuccessorFingerprint: r.SuccessorFingerprint,
		RollbackRef: r.RollbackRef, Error: r.Error, IdempotencyKey: r.IdempotencyKey,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, CompletedAt: r.CompletedAt,
	}
}

// rotationRunAsDelivered is a run as a person has to read it: a renewal whose certificate is
// not at its destination has not succeeded, whatever it recorded when it queued the delivery.
func (a *API) rotationRunAsDelivered(ctx context.Context, tenantID string, r store.RotationRun) (rotationRunResponse, error) {
	response := toRotationRunResponse(r)
	if r.Status != "succeeded" || r.SuccessorFingerprint == "" {
		return response, nil
	}
	receipt, found, err := a.store.IdentityNewestDelivery(ctx, tenantID, r.IdentityID, r.SuccessorFingerprint)
	if err != nil || !found || receipt.Status != "failed" {
		return response, err
	}
	response.Status, response.Error, response.CompletedAt = "failed", receipt.Detail, nil
	if store.WaitingDelivery(receipt) {
		response.Status = "waiting"
	}
	return response, nil
}

var servedConnectorCatalog = []connectorCatalogItem{
	{Name: "nginx", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous fullchain/key pair and reload nginx"},
	{Name: "apache", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous SSLCertificateFile and graceful reload"},
	{Name: "caddy", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous watched cert/key files and reload Caddy"},
	{Name: "haproxy", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous bundle and reload HAProxy"},
	{Name: "envoy", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous SDS secret material"},
	{Name: "iis", Kind: "windows", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous binding thumbprint"},
	{Name: "postfix", Kind: "mail", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous Postfix/Dovecot certificate/key files"},
	{Name: "traefik", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous file-provider cert/key files"},
	{Name: "aws-acm", Kind: "cloud", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "re-bind for a target that names its load balancer listener (listener_arn): the listener is pointed back at the predecessor's certificate; none in place"},
	{Name: "azure-keyvault", Kind: "cloud", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "re-import: the predecessor's retained version is imported again as the newest (its key must be exportable)"},
	{Name: "gcp-certificate-manager", Kind: "cloud", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "re-point the certificate map entry at the prior fingerprint-named certificate (targets with certificate_map_entry)"},
	{Name: "java-keystore", Kind: "keystore", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous keystore object"},
	{Name: "postgresql", Kind: "database", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous server certificate/key files"},
	{Name: "mysql", Kind: "database", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous server certificate/key files"},
	{Name: "rabbitmq", Kind: "messaging", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous broker certificate/key files"},
	{Name: "elasticsearch", Kind: "search", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous watched HTTP TLS files"},
	{Name: "tomcat", Kind: "application-server", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous connector certificate/key files"},
	{Name: "files", Kind: "file/process", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore the previous certificate, key and bundle files and run the reload action"},
	{Name: "k8s_secret", Kind: "kubernetes", DeliveryMode: "in-cluster agent; the key is generated in the cluster", Rollback: "restore the previous certificate and key into the Secret from the agent's encrypted predecessor ledger"},
	{Name: "f5", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "swap virtual server back to previous cert/key object"},
	{Name: "netscaler", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "bind previous certKey to the service group"},
	{Name: "a10", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous client-SSL template certificate/key binding"},
	{Name: "kemp", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "rebind virtual service to previous certificate object"},
	{Name: "cisco", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous trustpoint binding"},
	{Name: "fortigate", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "restore previous local certificate reference"},
	{Name: "paloalto", Kind: "appliance", DeliveryMode: "native registry, signed plugin, or receipt", Rollback: "revert candidate config to prior certificate object"},
}

func (a *API) listConnectorCatalog(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	// Spec and static-catalog tests intentionally construct an API without a
	// datastore. Keep the pre-E4 static surface usable in that narrow shape;
	// assembled servers always supply the tenant-scoped store.
	if a.store == nil {
		a.writeJSON(w, http.StatusOK, connectorCatalogResponse{
			Items: a.connectorCatalogWithSandbox(), RelayPlugins: []relayPluginRuntime{},
		})
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	afterID := store.ZeroUUID
	var afterCreatedAt *time.Time
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		createdAt, id, err := decodeAgentCursor(cursor)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
			return
		}
		afterCreatedAt, afterID = createdAt, id
	}
	agents, err := a.store.ListAgentsPage(r.Context(), tenantID, afterCreatedAt, afterID, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	relayPlugins := make([]relayPluginRuntime, 0, len(agents))
	for _, agent := range agents {
		if agent.RelayPluginsReportedAt == nil {
			continue
		}
		relayPlugins = append(relayPlugins, relayPluginRuntime{
			AgentID: agent.ID, AgentName: agent.Name, AgentStatus: agent.Status,
			ReportedAt:        agent.RelayPluginsReportedAt.UTC().Format(time.RFC3339),
			SignerFingerprint: agent.RelayPluginsSignerFingerprint,
			SignatureVerified: len(agent.RelayPluginsSignature) > 0 && agent.RelayPluginsStatement != "",
			MetadataOnly:      true, Plugins: relayPluginResponseEntries(agent.RelayPlugins),
		})
	}
	next := ""
	if len(agents) == limit {
		next = encodeAgentCursor(agents[len(agents)-1])
	}
	a.writeJSON(w, http.StatusOK, connectorCatalogResponse{
		Items: a.connectorCatalogWithSandbox(), RelayPlugins: relayPlugins,
		RelayPluginsNextCursor: next,
	})
}

//trstctl:mutation
func (a *API) createConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		req, err := decodeDeploymentTargetRequest(r)
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireAdmittedConnector(ctx, tenantID, req.Connector); err != nil {
			return 0, nil, err
		}
		if err := a.requireModuleInputs(ctx, tenantID, req.Connector, req.Config); err != nil {
			return 0, nil, err
		}
		// X3-L2: where an observer sees the endpoint behind NAT or a load balancer.
		if _, err := migration.ObservedAddresses(req.Config); err != nil {
			return 0, nil, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		// A235-L2: every secret:// reference in the config is redeemed for
		// the connector's endpoint; a caller may name only secrets it could read.
		if err := a.requireSecretReferencesReadIn(ctx, tenantID, "config", req.Config); err != nil {
			return 0, nil, err
		}
		if deploymentTargetRequestEnabled(req.Enabled) {
			if _, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, req.Connector, req.Config); err != nil {
				return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
			}
		}
		if err := a.checkApplianceHSM(req.Connector, req.Config); err != nil {
			return 0, nil, err
		}
		target, err := a.orch.UpsertDeploymentTarget(ctx, tenantID, store.DeploymentTarget{
			Name: req.Name, Type: req.Connector, Config: req.Config,
			Enabled: deploymentTargetRequestEnabled(req.Enabled), EnabledSet: true,
		})
		if err != nil {
			return 0, nil, err
		}
		if err := a.applianceHSMSaved(ctx, tenantID, target); err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toDeploymentTargetResponse(target), nil
	})
}

func (a *API) listConnectorTargets(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if review, _ := r.Context().Value(mcpReviewKey{}).(*mcpReview); review != nil && review.tenant == tenantID && review.route.OperationID == "listConnectorTargets" {
		a.listMCPDeploymentTargets(w, r, tenantID)
		return
	}
	rows, err := a.store.ListDeploymentTargets(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]deploymentTargetResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toDeploymentTargetResponse(row))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func (a *API) getConnectorTarget(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	target, err := a.store.GetDeploymentTarget(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	response := toDeploymentTargetResponse(target)
	readiness := a.rollbackReadiness(r.Context(), tenantID, target)
	if readiness.PredecessorFingerprint != "" {
		previous, err := a.store.GetCertificateByFingerprint(r.Context(), tenantID, readiness.PredecessorFingerprint)
		if err != nil && !store.IsNotFound(err) {
			a.writeError(w, err)
			return
		}
		readiness.PredecessorNotAfter = previous.NotAfter
	}
	response.RollbackReadiness = &readiness
	response.RenewalPausedIdentities, err = a.store.PausedIdentityIDsOnTarget(r.Context(), tenantID, target.ID)
	if err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "could not read renewal pauses for this target; retry"))
		return
	}
	if response.KeyStorage, err = a.targetKeyStorage(r.Context(), tenantID, target); err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "could not read where the key in use is held; retry"))
		return
	}
	a.writeJSON(w, http.StatusOK, response)
}

//trstctl:mutation
func (a *API) updateConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		req, err := decodeDeploymentTargetRequest(r)
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireAdmittedConnector(ctx, tenantID, req.Connector); err != nil {
			return 0, nil, err
		}
		if err := a.requireModuleInputs(ctx, tenantID, req.Connector, req.Config); err != nil {
			return 0, nil, err
		}
		// X3-L2: where an observer sees the endpoint behind NAT or a load balancer.
		if _, err := migration.ObservedAddresses(req.Config); err != nil {
			return 0, nil, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		// A235-L2: every secret:// reference in the config is redeemed for
		// the connector's endpoint; a caller may name only secrets it could read.
		if err := a.requireSecretReferencesReadIn(ctx, tenantID, "config", req.Config); err != nil {
			return 0, nil, err
		}
		current, err := a.store.GetDeploymentTarget(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		// C0087: re-pointing a target that issued identities deliver to moves
		// their next renewal (certificate and key) just as a rebind would, so it
		// needs the same authority.
		bound, err := a.destinationIdentities(ctx, tenantID, current, req.Connector, req.Config)
		if err != nil {
			return 0, nil, err
		}
		enabled := current.Enabled
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		if enabled {
			if _, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, req.Connector, req.Config); err != nil {
				return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
			}
		}
		if err := a.checkApplianceHSM(req.Connector, req.Config); err != nil {
			return 0, nil, err
		}
		next := store.DeploymentTarget{ID: id, Name: req.Name, Type: req.Connector, Config: req.Config, Enabled: enabled, EnabledSet: true}
		decided, err := a.decideDestinationChange(ctx, tenantID, &current, next, bound...)
		if err != nil {
			return 0, nil, err
		}
		target, err := a.orch.UpsertDeploymentTarget(decided, tenantID, next)
		if err != nil {
			return 0, nil, err
		}
		if err := a.applianceHSMSaved(ctx, tenantID, target); err != nil {
			return 0, nil, err
		}
		// What waits for this target takes the saved settings at once.
		if err := a.store.WakeTargetDeliveries(ctx, tenantID, target.ID); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toDeploymentTargetResponse(target), nil
	})
}

//trstctl:mutation
func (a *API) deleteConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if err := a.orch.DeleteDeploymentTarget(ctx, tenantID, target.ID); err != nil {
			if errors.Is(err, orchestrator.ErrTargetCallInProgress) || errors.Is(err, orchestrator.ErrTargetCleanupPending) {
				return 0, nil, errWithStatus(http.StatusConflict, err)
			}
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

//trstctl:mutation
func (a *API) bindIdentityConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	identityID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req identityConnectorTargetRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if strings.TrimSpace(req.TargetID) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "target_id is required")
		}
		if !validUUIDText(strings.TrimSpace(req.TargetID)) {
			return 0, nil, errStatus(http.StatusBadRequest, "target_id must be the UUID of a deployment target; list them with GET /api/v1/connectors/targets")
		}
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, strings.TrimSpace(req.TargetID))
		if err != nil {
			return 0, nil, err
		}
		if err := requireDeploymentTargetEnabled(target); err != nil {
			return 0, nil, err
		}
		identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
		if err != nil {
			return 0, nil, err
		}
		if err := requireIdentityConnectorCompatible(identity, target); err != nil {
			return 0, nil, err
		}
		if err := requireIdentityConnectorBindAuthority(ctx, tenantID, identity); err != nil {
			return 0, nil, err
		}
		if err := requireNoRouteOverwrite(identity, target.ID); err != nil {
			return 0, nil, err
		}
		decided := ctx
		if orchestrator.State(identity.Status) != orchestrator.StateRequested && identityDeploymentTargetID(identity) != target.ID {
			if decided, err = a.decideDestinationChange(ctx, tenantID, nil, target, identity.ID); err != nil {
				return 0, nil, err
			}
		}
		identity, err = a.orch.BindIdentityDeploymentTarget(decided, tenantID, identityID, target)
		if err != nil {
			return 0, nil, err
		}
		response, err := a.observedIdentity(ctx, tenantID, identity)
		return http.StatusOK, response, err
	})
}

// requireIdentityConnectorBindAuthority makes a connector-target bind carry the
// authority of what it changes: the route's connectors:write is not enough,
// because the bind rewrites an identity's delivery route and the next renewal
// ships its certificate and private key there. The caller also needs
// identities:write, and certs:issue once the identity is in a state that issues
// or renews (C0087).
func requireIdentityConnectorBindAuthority(ctx context.Context, tenantID string, identity store.Identity) error {
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	if !p.Can(authz.IdentitiesWrite, scope) {
		return errStatus(http.StatusForbidden, "binding a connector target changes an identity's delivery route and requires identities:write as well as connectors:write; nothing was changed")
	}
	switch orchestrator.State(identity.Status) {
	case orchestrator.StateIssued, orchestrator.StateDeployed, orchestrator.StateRenewing, orchestrator.StateRenewalFailed:
		if !p.Can(authz.CertsIssue, scope) {
			return errStatus(http.StatusForbidden, "binding a connector target to an issued identity redirects its next renewal and requires certs:issue; nothing was changed")
		}
	}
	return nil
}

// connectorTargetDestinationChanged reports whether an update changes where a
// target delivers: its connector or its configuration. A rename or an
// enable/disable does not.
func connectorTargetDestinationChanged(current store.DeploymentTarget, connector string, config json.RawMessage) bool {
	if !strings.EqualFold(strings.TrimSpace(current.Type), strings.TrimSpace(connector)) {
		return true
	}
	var have, want bytes.Buffer
	if json.Compact(&have, current.Config) != nil || json.Compact(&want, config) != nil {
		return !bytes.Equal(current.Config, config)
	}
	return !bytes.Equal(have.Bytes(), want.Bytes())
}

// requireTargetRepointAuthority is the authority a delivery redirect carries
// when issued identities are bound to the target (C0087).
func requireTargetRepointAuthority(ctx context.Context, tenantID string) error {
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	if !p.Can(authz.IdentitiesWrite, scope) || !p.Can(authz.CertsIssue, scope) {
		return errStatus(http.StatusForbidden, "this target delivers issued identities; changing its connector or config redirects their next renewal and requires identities:write and certs:issue as well as connectors:write; nothing was changed")
	}
	return nil
}

// requireNoRouteOverwrite refuses to repoint an issued identity that already
// delivers to a different target; that redirect goes through the reviewed
// endpoint-binding flow, not this route (C0087).
func requireNoRouteOverwrite(identity store.Identity, targetID string) error {
	switch orchestrator.State(identity.Status) {
	case orchestrator.StateIssued, orchestrator.StateDeployed, orchestrator.StateRenewing, orchestrator.StateRenewalFailed:
	default:
		return nil
	}
	var attrs struct {
		TargetID string `json:"deployment_target_id"`
	}
	if len(identity.Attributes) == 0 || json.Unmarshal(identity.Attributes, &attrs) != nil {
		return nil
	}
	if cur := strings.TrimSpace(attrs.TargetID); cur != "" && cur != targetID {
		return errStatus(http.StatusConflict, "identity already delivers to another target; use the reviewed endpoint binding flow to move it; nothing was changed")
	}
	return nil
}

//trstctl:mutation
func (a *API) testConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	targetID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		return a.runConnectorTargetTest(ctx, tenantID, targetID, idempotencyKey)
	})
}

// runConnectorTargetTest is the target-vantage dry run behind the test route;
// a retry rehearsal (A247) runs the same operation.
func (a *API) runConnectorTargetTest(ctx context.Context, tenantID, targetID, idempotencyKey string) (int, any, error) {
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if err != nil {
		return 0, nil, err
	}
	if err := requireDeploymentTargetEnabled(target); err != nil {
		return 0, nil, err
	}
	if _, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config); err != nil {
		return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
	}
	// D5: when a relay can take the work, this enqueues a real dry-run that
	// reaches the target and returns a mutation plan. When it cannot — no
	// job ledger, or connector.test not enabled — it falls back to the
	// honest local answer rather than pretending, exactly as before.
	if a.enqueueConnectorTest != nil {
		queued, err := a.enqueueConnectorTest(ctx, tenantID, target, idempotencyKey)
		if err != nil {
			return 0, nil, err
		}
		if queued != nil {
			return http.StatusAccepted, toConnectorDeliveryResponse(*queued), nil
		}
	}
	// The target is not contacted here: this route resolves schema and
	// credential references locally and nothing else. The status says exactly
	// that (servedstatus.ConnectorConfigValidated) rather than claiming a
	// successful test — truth-integrity 3.
	receipt, err := a.orch.RecordConnectorDelivery(ctx, tenantID, store.ConnectorDeliveryReceipt{
		Destination: "connector.test", Connector: target.Type, Target: target.Name,
		Status: servedstatus.ConnectorConfigValidated, Attempts: 1, Reason: "target_config_validated",
		Detail:         "connector target metadata and credential references validated locally; no relay is enabled for connector.test, so the target was not contacted and nothing was changed",
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, toConnectorDeliveryResponse(receipt), nil
}

// deployStateRefusal says why an identity in this state cannot be deployed to the target, or
// nil for one that has not been issued yet. The check before an assistant's request uses it too.
func deployStateRefusal(state orchestrator.State, identity store.Identity, target store.DeploymentTarget) error {
	switch state {
	case orchestrator.StateRequested:
		return nil
	case orchestrator.StateIssued:
		return errStatus(http.StatusConflict,
			"trstctl accepted the issuance request but does not retain the private key needed for a new deployment. Check the original request and its bound delivery before planning a renewal or reissue. For this attempt, nothing was queued or changed.")
	case orchestrator.StateRenewing:
		return errStatus(http.StatusConflict,
			"this identity is already renewing; wait for the successor credential and its bound connector delivery instead of queuing a keyless deploy; nothing was queued or changed")
	case orchestrator.StateRenewalFailed:
		return errStatus(http.StatusConflict,
			"the last renewal failed, so there is no successor credential to deploy; retry the renewal after repairing its failure; nothing was queued or changed")
	case orchestrator.StateRevoked, orchestrator.StateRetired, orchestrator.StateHandedOver:
		return errStatus(http.StatusConflict,
			"a revoked or retired identity cannot be deployed; issue an active replacement instead; nothing was queued or changed")
	case orchestrator.StateDeployed:
		if identityDeploymentTargetID(identity) != target.ID {
			return errStatus(http.StatusConflict,
				"this identity is already deployed to a different target, and trstctl does not retain its private key for copying elsewhere; bind the new target and renew/reissue first; nothing was queued or changed")
		}
		return errStatus(http.StatusConflict,
			"this identity was deployed before, but that historical state does not prove what the target serves now; trstctl does not retain its private key for another deploy. Bind the target and renew or reissue to deliver fresh credential material, then independently verify the listener; nothing was queued or changed")
	default:
		return errStatus(http.StatusConflict,
			"this identity state cannot safely produce a credential-bearing deployment; issue or renew it after binding the target; nothing was queued or changed")
	}
}

//trstctl:mutation
func (a *API) deployConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	targetID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		req, err := decodeConnectorTargetActionRequest(r)
		if err != nil {
			return 0, nil, err
		}
		if strings.TrimSpace(req.IdentityID) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "identity_id is required")
		}
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
		if err != nil {
			return 0, nil, err
		}
		if err := requireDeploymentTargetEnabled(target); err != nil {
			return 0, nil, err
		}
		if err := a.requireTargetHostProfileUsable(ctx, tenantID, target, "deploy to "+target.Name); err != nil {
			return 0, nil, err
		}
		identity, err := a.store.GetIdentity(ctx, tenantID, req.IdentityID)
		if err != nil {
			return 0, nil, err
		}
		if err := requireIdentityConnectorCompatible(identity, target); err != nil {
			return 0, nil, err
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "connector target deploy"
		}
		state, err := a.orch.State(ctx, tenantID, req.IdentityID)
		if err != nil {
			return 0, nil, err
		}
		if err := deployStateRefusal(state, identity, target); err != nil {
			return 0, nil, err
		}
		if state == orchestrator.StateRequested {
			if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
				return 0, nil, err
			}
			// Refuse before the binding is written, not after it.
			if err := a.endpointIssuanceRefusal(ctx, tenantID, endpointBindingTargetSummary{Connector: target.Type, Config: target.Config},
				&identityResponse{ID: identity.ID, Status: identity.Status, Attributes: identity.Attributes}); err != nil {
				return 0, nil, err
			}
			// Keep a retry on its existing destination. The full identity snapshot
			// participates in approval evidence and is checked again at issuance.
			if identityDeploymentTargetID(identity) != target.ID {
				if _, err := a.orch.BindIdentityDeploymentTarget(ctx, tenantID, req.IdentityID, target); err != nil {
					return 0, nil, err
				}
			}
			reviewedIdentity, version, err := a.store.IdentityApprovalTarget(ctx, tenantID, req.IdentityID)
			if err != nil {
				return 0, nil, err
			}
			principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
			if _, _, err := a.executeIdentityTransition(ctx, tenantID, principal, req.IdentityID,
				transitionRequest{To: string(orchestrator.StateIssued), Reason: reason, ExpectedVersion: &version, reviewedIdentity: &reviewedIdentity}, idempotencyKey); err != nil {
				return 0, nil, err
			}
		}
		identity, err = a.store.GetIdentity(ctx, tenantID, req.IdentityID)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, acceptedIssuanceResponse(identity), nil
	})
}

//trstctl:mutation
func (a *API) rollbackConnectorTarget(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	targetID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		req, err := decodeConnectorTargetActionRequest(r)
		if err != nil {
			return 0, nil, err
		}
		return a.queueTargetRollback(ctx, tenantID, targetID, req, idempotencyKey)
	})
}

// queueTargetRollback queues the restore of a destination's predecessor certificate and
// holds the identity's automatic renewal there, with every check of the command.
func (a *API) queueTargetRollback(ctx context.Context, tenantID, targetID string, req connectorTargetActionRequest, idempotencyKey string) (int, any, error) {
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if err != nil {
		return 0, nil, err
	}
	if err := requireDeploymentTargetEnabled(target); err != nil {
		return 0, nil, err
	}
	var identityID *string
	fingerprint := ""
	if strings.TrimSpace(req.IdentityID) != "" {
		identityID = &req.IdentityID
		identity, err := a.store.GetIdentity(ctx, tenantID, req.IdentityID)
		if err != nil {
			return 0, nil, err
		}
		if err := requireIdentityConnectorCompatible(identity, target); err != nil {
			return 0, nil, err
		}
		if err := requireIdentityBoundForRollback(identity, target); err != nil {
			return 0, nil, err
		}
		certs, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
		if err != nil {
			return 0, nil, err
		}
		if len(certs) > 0 {
			fingerprint = certs[len(certs)-1].Fingerprint
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "operator rollback"
	}
	// D4/AUD32: this EXECUTES where it can.
	//
	// For a host target, the predecessor is the last certificate this
	// exact agent proved serving before the new deployment. Issuance
	// ancestry can differ after a successful rollback. Where the connector
	// family can address an installed object
	// separately from uploading one, the rollback is queued as a real
	// connector.rollback job a network relay claims and performs as a
	// re-bind. A host connector instead routes to the exact host agent whose
	// encrypted local ledger holds the predecessor bundle; the control plane
	// never receives that bundle or its key.
	//
	// A family without either execution model is refused below; it never gets
	// a rollback-shaped success receipt.
	predecessor := resolvePredecessorCertificate(ctx, a.store, tenantID, identityID)
	var rollbackRef string
	if !connector.CanExecuteRollback(target.Type) {
		msg := "this connector family has no executable rollback route; no rollback receipt was recorded"
		if why := connector.RollbackUnsupportedReason(target.Type); why != "" {
			msg += ". " + why
		}
		return 0, nil, errStatus(http.StatusConflict, msg)
	}
	if connector.CanRollback(target.Type) && !connector.CanRollbackOnHost(target.Type) {
		// A re-bind family whose target does not name the binding deploys
		// in place and leaves nothing to re-bind; refuse here rather than
		// queue work its executor would decline (the same refusal
		// rollback_readiness reports).
		if why := rebindBindingMissing(target.Type, target.Config); why != "" {
			return 0, nil, errStatus(http.StatusConflict, why+"; no rollback was queued or recorded")
		}
	}
	if a.orch == nil {
		return 0, nil, errors.New("connector rollback orchestrator is not configured")
	}
	statusReason := "rollback_queued_for_agent_execution"
	var requiredAgentID string
	if connector.CanRollbackOnHost(target.Type) {
		evidence, found, evidenceErr := a.reviewedHostDeployment(ctx, tenantID, target.ID)
		err = evidenceErr
		if err != nil {
			return 0, nil, err
		}
		if !found {
			return 0, nil, errStatus(http.StatusConflict,
				"no successful enrolled host-agent deploy owns a predecessor for this target; no rollback was queued or recorded")
		}
		if strings.TrimSpace(req.IdentityID) != "" && evidence.IdentityID != strings.TrimSpace(req.IdentityID) {
			return 0, nil, errStatus(http.StatusConflict,
				"the latest host deploy belongs to a different identity; no rollback was queued or recorded")
		}
		requiredAgentID = evidence.AgentID
		if err := a.requireAgentJobKind("connector.rollback", "a rollback on this host"); err != nil {
			return 0, nil, err
		}
		req.IdentityID = evidence.IdentityID
		if req.IdentityID != "" {
			identityID = &req.IdentityID
		}
		fingerprint = evidence.Fingerprint
		if evidence.PredecessorFingerprint == "" {
			return 0, nil, errStatus(http.StatusConflict,
				"this host has no confirmed prior served certificate for the same identity and target; no rollback was queued or recorded")
		}
		previous, previousErr := a.store.GetCertificateByFingerprint(ctx, tenantID, evidence.PredecessorFingerprint)
		if previousErr != nil {
			return 0, nil, previousErr
		}
		predecessor = predecessorCertificate{Serial: previous.Serial, Fingerprint: previous.Fingerprint}
	}
	if predecessor.Fingerprint == "" {
		return 0, nil, errStatus(http.StatusConflict,
			"this target has no predecessor certificate to restore; no rollback receipt was recorded")
	}
	if connector.CanRollback(target.Type) && !connector.CanRollbackOnHost(target.Type) && identityID != nil {
		// C0321: issuance ancestry is not delivery history. A re-bind
		// restores only a certificate a connector delivered to this target.
		delivered, err := a.store.TargetDeliveredFingerprint(ctx, tenantID, target.ID, *identityID, predecessor.Fingerprint)
		if err != nil {
			return 0, nil, err
		}
		if !delivered {
			return 0, nil, errStatus(http.StatusConflict,
				"no successful delivery of the predecessor certificate to this target is recorded for this identity; no rollback was queued or recorded")
		}
	}

	// Execution uses the configured route; receipt text names the destination.
	rollbackTarget := orchestrator.DeploymentRoute(target)
	if strings.TrimSpace(rollbackTarget) == "" {
		rollbackTarget = target.Name
	}
	if connector.CanRollbackOnHost(target.Type) {
		rollbackRef = "queued for exact enrolled host-agent execution on " + target.Name +
			": restore predecessor certificate serial " + predecessor.Serial +
			" (fingerprint " + predecessor.Fingerprint + ") from that agent's encrypted local ledger. " +
			"The predecessor key never passes through the control plane. " +
			"The agent reloads the service and reverifies the configured listener; missing or mismatched local state fails closed."
	} else if a.rollbackExecutesOnControlPlane(ctx, tenantID, target.Type) {
		statusReason = "rollback_queued_for_control_plane_execution"
		rollbackRef = "queued for control-plane execution on " + target.Name +
			": re-bind to the predecessor certificate serial " + predecessor.Serial +
			" (fingerprint " + predecessor.Fingerprint + ") through the provider API, where this family's deploys also run. " +
			"No key is uploaded. Whether that object still exists in the provider is verified when it runs; " +
			"if it is gone the rollback fails rather than reporting success."
	} else {
		rollbackRef = "queued for enrolled network-relay execution on " + target.Name +
			": re-bind to the predecessor certificate serial " + predecessor.Serial +
			" (fingerprint " + predecessor.Fingerprint + "). No key is uploaded. " +
			"Whether that object is still installed on the target is verified by the relay when it runs; " +
			"if it is gone the rollback fails rather than reporting success."
	}
	queued, receipt, err := a.orch.RequestConnectorRollbackWithReceipt(ctx, tenantID, orchestrator.ConnectorRollbackRequest{
		Connector: target.Type, Target: rollbackTarget, TargetID: target.ID,
		IdentityID: strings.TrimSpace(req.IdentityID), TargetConfig: target.Config, TargetRevision: target.RevisionID,
		PredecessorFingerprint: predecessor.Fingerprint, PredecessorSerial: predecessor.Serial,
		SuccessorFingerprint: fingerprint, RequiredAgentID: requiredAgentID, Reason: reason,
		// A45: an appliance predecessor delivered before fingerprint naming
		// sits under the target-derived name; the relay tries the
		// fingerprint-named object first and says which one it re-bound to.
		AllowLegacyObject: connector.CanRollback(target.Type),
	}, store.ConnectorDeliveryReceipt{
		IdentityID: identityID, Target: target.Name, Reason: statusReason, Detail: reason,
		RollbackRef: rollbackRef, IdempotencyKey: idempotencyKey,
	})
	if errors.Is(err, store.ErrUnsafeRollback) {
		return 0, nil, errStatus(http.StatusConflict, store.ErrUnsafeRollback.Error())
	}
	if err != nil {
		return 0, nil, err
	}
	if !queued.Queued {
		return 0, nil, errStatus(http.StatusConflict,
			"a rollback for this target and predecessor exists and could not be re-queued; "+
				"inspect the connector delivery receipts for its outcome before retrying")
	}
	pauseKind := "operator rollback: "
	if req.takesMoveBack {
		pauseKind = orchestrator.MoveTakenBackPause
	}
	// B4-8: an operator's rollback holds automatic renewal of this identity on
	// this target until an operator resumes it; its other targets keep renewing.
	if pausedIdentity := strings.TrimSpace(req.IdentityID); pausedIdentity != "" {
		if err := a.orch.PauseIdentityRenewal(ctx, tenantID, pausedIdentity, target.ID, pauseKind+reason); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusOK, toConnectorDeliveryResponse(receipt), nil
}

// predecessorCertificate is the credential a rollback binds back to.
type predecessorCertificate struct {
	Serial      string
	Fingerprint string
}

// resolvePredecessorCertificate adapts the store's chain walk to this
// package's local type. The walk itself lives in the store because the
// verification path (D2) resolves the same predecessor when it decides a
// rollback is warranted, and two copies would drift.
func resolvePredecessorCertificate(ctx context.Context, st *store.Store, tenantID string, identityID *string) predecessorCertificate {
	if st == nil || identityID == nil {
		return predecessorCertificate{}
	}
	p := st.ResolvePredecessorCertificate(ctx, tenantID, *identityID)
	return predecessorCertificate{Serial: p.Serial, Fingerprint: p.Fingerprint}
}

func (a *API) previewEndpointBinding(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireEndpointIssuancePermission(r.Context(), tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	req, err := decodeEndpointBindingRequest(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if req.Target != nil {
		// A235-L2: an inline destination's references, as for a target.
		if err := a.requireSecretReferencesReadIn(r.Context(), tenantID, "target.config", req.Target.Config); err != nil {
			a.writeError(w, err)
			return
		}
	}
	preview, err := a.endpointBindingPreview(r.Context(), tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

func endpointBindingReason(req endpointBindingRequest) string {
	if req.Reason != "" {
		return req.Reason
	}
	return "endpoint binding automation"
}

// endpointReplacementGuidance keeps the operator's plan tied to the source's
// actual lifecycle state. A revoked source may still be on a listener, but it
// cannot be revoked a second time or restored as a recovery predecessor.
func endpointReplacementGuidance(source store.Identity, name, ownerName, ownerID string) (change, recovery string) {
	change = "Create a separate replacement for X.509 identity " + source.ID + " at " + name +
		" owned by " + strings.TrimSpace(ownerName) + " (" + ownerID + "). "
	if source.Status == "revoked" {
		return change + "The original is already revoked and may still be served until the replacement is verified on a fresh connection. Retire it after confirming issuing-CA revocation and target readback. Never restore a revoked certificate.",
			"Do not roll back to the revoked predecessor. If replacement deployment fails, stop or disable the destination through its host-owned procedure until a fresh valid certificate is verified."
	}
	return change + "Keep the original until the replacement is verified. Nothing revokes it: when you no longer need it, revoke and retire it as a step of its own. Renewal of the original is held once replacement issuance is queued.",
		"Use the connector delivery receipt and predecessor fingerprint for supported rollback."
}

func (a *API) endpointBindingPreview(ctx context.Context, tenantID string, req endpointBindingRequest) (endpointBindingPreviewResponse, error) {
	owner, err := a.store.GetOwner(ctx, tenantID, req.OwnerID)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	// Mirror the lifecycle exactly: issued->deployed checks ownership readiness
	// only when an attestation cadence is configured, so the preview refuses
	// only what deployment would refuse.
	if cadence := a.ownershipAttestationCadence; cadence > 0 {
		if ready, why := ownerReadyForLifecycle(owner, time.Now().UTC(), cadence); !ready {
			return endpointBindingPreviewResponse{}, errStatus(http.StatusUnprocessableEntity,
				endpointOwnerReadinessMessage(owner, why))
		}
	}
	continuedFailed, resumes, err := a.continuedInstall(ctx, tenantID, req)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if resumes {
		req.TargetID, req.Target = continuedFailed.TargetID, nil
	}
	target, err := a.endpointBindingPreviewTarget(ctx, tenantID, req)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	cfg, err := canonicalEndpointBindingConfig(target.Config)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	target.Config = cfg
	agentID, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, target.Connector, target.Config)
	if err != nil {
		return endpointBindingPreviewResponse{}, errWithStatus(http.StatusUnprocessableEntity, err)
	}
	certificate, err := a.reviewDestinationCertificate(ctx, tenantID, agentID, req.IdentityName, req.ConfirmedCertificate, target)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.validateEndpointExecutionReady(ctx, tenantID, target); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.requireTargetPathsAllowed(ctx, tenantID, target); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.requireHostProbeForPostQuantum(ctx, tenantID, req.SubjectKeyAlgorithm, target); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := validateEndpointBindingVerificationName(req.IdentityName, target.Config); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	issuer, err := a.resolveEndpointIssuer(ctx, tenantID, req.Issuer)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.checkEndpointIssuerValidationPrerequisites(ctx, tenantID, issuer, req.IdentityName); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if externalIssuerRequiresHostCustody(issuer.Source, target.Connector, target.Config) {
		return endpointBindingPreviewResponse{}, errStatus(http.StatusUnprocessableEntity,
			"selected external CA answers asynchronously, and destination "+target.Name+" ("+target.Connector+") executes on a host agent with control-plane key custody; "+
				"a slow CA answer would strand the certificate without its private key. Set \"executor\": \"agent\" on the destination so the enrolled host agent generates the key, submits only a CSR, installs the certificate, and verifies the listener; no CA was substituted and nothing was queued")
	}
	// DP2-019: discovery may already have claimed this DNS name into an identity.
	// Bind that identity instead of minting a twin, and say so in the preview; its
	// id is part of the request fingerprint so a change between preview and create
	// is caught like any other.
	var existingResp *identityResponse
	var existingVersion uint64
	var replacedResp *identityResponse
	var replaced store.Identity
	var replacedVersion uint64
	identityChange := "Create one X.509 identity for " + req.IdentityName + " owned by " + strings.TrimSpace(owner.Name) + " (" + req.OwnerID + ")."
	recoveryStep := "Use the connector delivery receipt and predecessor fingerprint for supported rollback."
	var poolDigest string
	if req.PoolIdentityID != "" {
		poolDigest, err = a.orch.ReviewEndpointPoolMember(ctx, tenantID, req.poolMember(target.Revision))
		if errors.Is(err, store.ErrIdentityEnrollmentConflict) {
			return endpointBindingPreviewResponse{}, errWithStatus(http.StatusConflict, err)
		}
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		identityChange = "Add " + target.Name + " as a separate server for " + req.IdentityName + " under " + strings.TrimSpace(owner.Name) + ". Keep the original server (" + req.PoolIdentityID + ") unchanged. The new host generates its own key and requests a separate certificate."
		recoveryStep = "If verification fails, repair only this listener and retry its delivery from the failed receipt."
	} else if req.ReplaceIdentityID != "" {
		replaced, replacedVersion, err = a.store.IdentityApprovalTarget(ctx, tenantID, req.ReplaceIdentityID)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		unconfirmed, err := a.store.InstalledUnconfirmed(ctx, tenantID, replaced.ID)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		if err := store.ValidateEndpointReplacementSource(replaced, req.IdentityName, req.TargetID, unconfirmed); err != nil {
			return endpointBindingPreviewResponse{}, errWithStatus(http.StatusConflict, err)
		}
		resp, err := a.observedIdentity(ctx, tenantID, replaced)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		replacedResp = &resp
		identityChange, recoveryStep = endpointReplacementGuidance(replaced, req.IdentityName, owner.Name, req.OwnerID)
	} else if existing, found, err := a.store.FindIdentityByName(ctx, tenantID, req.IdentityName); err != nil {
		return endpointBindingPreviewResponse{}, err
	} else if found {
		existing, existingVersion, err = a.store.IdentityApprovalTarget(ctx, tenantID, existing.ID)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		if existing.Name != req.IdentityName {
			return endpointBindingPreviewResponse{}, errStatus(http.StatusConflict, "existing identity changed during preview; preview again")
		}
		if !resumes {
			if err := store.ValidateIdentityEndpointIssuer(existing, store.IdentityEndpointIssuer{
				OwnerID: req.OwnerID, Source: issuer.Source, ID: issuer.ID, Name: issuer.Name, SubjectKeyAlgorithm: req.SubjectKeyAlgorithm,
			}); err != nil {
				return endpointBindingPreviewResponse{}, errWithStatus(http.StatusConflict, err)
			}
		}
		resp, err := a.observedIdentity(ctx, tenantID, existing)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		existingResp = &resp
		identityChange = "Continue with the existing X.509 identity " + existing.ID + " for " + req.IdentityName + " owned by " + strings.TrimSpace(owner.Name) + " (" + req.OwnerID + ")."
		if resumes {
			identityChange = "Try the failed installation of " + req.IdentityName + " on " + target.Name + " again, under the request that was accepted before."
		}
		current, err := a.orch.IdentityProfileName(ctx, tenantID, existing)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		if current == "" && req.ProfileName != "" {
			identityChange += " It has no certificate profile yet and takes " + req.ProfileName + " for its first certificate and every renewal."
		}
	}
	wildcard, err := a.endpointWildcard(ctx, tenantID, req, existingResp, replacedResp)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	subjectAlgorithm, err := endpointSubjectChoice(req.SubjectKeyAlgorithm, existingResp, replacedResp)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := validateEndpointSubjectChoice(subjectAlgorithm, target); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	profileRequirement, err := a.endpointIssuanceRequirement(ctx, tenantID, existingResp, req.ProfileName, req.IdentityName)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	continued := req.PoolIdentityID
	if existingResp != nil {
		continued = existingResp.ID
	} else if replacedResp != nil {
		continued = replacedResp.ID
	}
	if err := a.refuseUnboundEndpointIssuance(ctx, tenantID, continued, profileRequirement); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.refuseReviewDroppedByBinding(ctx, tenantID, continued, profileRequirement); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.validateEndpointProfileMetadata(ctx, tenantID, []string{req.IdentityName}, issuer, profileRequirement, subjectAlgorithm); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	if err := a.endpointIssuanceRefusal(ctx, tenantID, target, existingResp); err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	fingerprintInput := struct {
		SubjectKeyAlgorithm     string                                  `json:"subject_key_algorithm,omitempty"`
		ExistingIdentityVersion uint64                                  `json:"existing_identity_version,omitempty"`
		Issuance                *store.OperationApprovalIssuanceBinding `json:"issuance"`
		ApprovalRequired        bool                                    `json:"approval_required"`
		OwnerID                 string                                  `json:"owner_id"`
		IdentityName            string                                  `json:"identity_name"`
		Reason                  string                                  `json:"reason"`
		Issuer                  endpointIssuerSummary                   `json:"issuer"`
		Target                  endpointBindingTargetSummary            `json:"target"`
		ExistingIdentity        *identityResponse                       `json:"existing_identity,omitempty"`
		ReplacedIdentity        *identityResponse                       `json:"replaced_identity,omitempty"`
		ReplacedVersion         uint64                                  `json:"replaced_identity_version,omitempty"`
		PoolDigest              string                                  `json:"pool_digest,omitempty"`
		WildcardAcknowledged    bool                                    `json:"wildcard_blast_radius_acknowledged,omitempty"`
		Certificate             *endpointDestinationCertificate         `json:"destination_certificate,omitempty"`
		TakenBack               int                                     `json:"replacements_taken_back,omitempty"`
	}{subjectAlgorithm, existingVersion, profileRequirement.IssuanceBinding(), a.gate.RequireApproval || profileRequirement.RequiresApproval, req.OwnerID, req.IdentityName, endpointBindingReason(req), issuer, target, existingResp, replacedResp, replacedVersion, poolDigest, wildcard, certificate, 0}
	if replacedResp != nil {
		if fingerprintInput.TakenBack, err = a.store.EndedReplacementCount(ctx, tenantID, replaced.ID); err != nil {
			return endpointBindingPreviewResponse{}, err
		}
	}
	raw, err := json.Marshal(fingerprintInput)
	if err != nil {
		return endpointBindingPreviewResponse{}, err
	}
	fingerprint := crypto.SHA256Hex(raw)
	if target.ID != "" {
		identityID, predecessorID := "", ""
		if existingResp != nil {
			identityID = existingResp.ID
		}
		if replacedResp != nil {
			predecessorID = replaced.ID
			identityID = orchestrator.EndpointReplacementIdentityID(tenantID, replaced.ID, fingerprint)
		}
		conflicts, err := a.store.ConflictingTargetBindings(ctx, tenantID, target.ID, identityID, predecessorID, true)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		if len(conflicts) != 0 {
			return endpointBindingPreviewResponse{}, errStatus(http.StatusConflict,
				"destination is already bound to another active identity "+strings.Join(conflicts, ", ")+"; retire or move the competing identity before issuing to this destination; nothing was queued or changed")
		}
	}
	if replacedResp != nil {
		active, err := a.store.ActiveEndpointReplacement(ctx, tenantID, replaced.ID)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		if active != "" && active != orchestrator.EndpointReplacementIdentityID(tenantID, replaced.ID, fingerprint) {
			return endpointBindingPreviewResponse{}, errStatus(http.StatusConflict,
				"original already has active replacement "+active+"; complete or revoke it before starting another; nothing was queued or changed")
		}
	}
	var recovery *endpointRecoveryReadiness
	if replacedResp != nil {
		keyCustody, err := a.endpointDeployKeyCustody(ctx, tenantID, profileRequirement, target.Connector)
		if err != nil {
			return endpointBindingPreviewResponse{}, err
		}
		if recovery, err = a.endpointRecoveryReadiness(ctx, tenantID, replaced.ID, target, keyCustody); err != nil {
			return endpointBindingPreviewResponse{}, err
		}
	}
	currentKey, newKey, keyChange := a.endpointKeyChange(ctx, tenantID, target, subjectAlgorithm)
	changes := []string{
		identityChange,
		"Pin issuance and renewal to " + issuer.Name + " (" + issuer.Source + ":" + issuer.ID + ").",
		"Bind the identity to " + target.Name + " through the " + target.Connector + " connector.",
		"Replace the certificate and key now at this destination's paths with the new ones once the install succeeds. If the host refuses the new files, it keeps serving what it has now.",
		"The certificate it replaces is not revoked. It stays valid at its own CA until it ends or somebody revokes it there.",
		"Every server makes its own key. Servers that share a name each need their own destination and their own certificate.",
	}
	// A store that the control plane writes to has no server of its own and takes the key.
	if connector.ControlPlaneCarriesNatively(target.Connector) {
		changes[len(changes)-3] = "Write the new certificate and its key to " + target.Name + " through " + target.Connector + ". If it refuses them, it keeps what it has, and trstctl tries again by itself."
		changes[len(changes)-1] = "trstctl makes the key and sends it to " + target.Connector + ". No server makes a key of its own here."
	}
	if certificate != nil && certificate.Confirmed {
		changes = append(changes, destinationCertificateFact(certificate))
	}
	if wildcard {
		changes = append(changes, "The certificate and its key work for every host directly under "+strings.TrimPrefix(req.IdentityName, "*.")+". Somebody who takes the key from this server can pretend to be any of them.")
	}
	if keyChange != "" {
		changes = append(changes[:1], append([]string{keyChange}, changes[1:]...)...)
	}
	agentKeygen := custody.TargetGeneratesKeyOnHost(target.Connector, target.Config)
	custodySummary := endpointBindingCustody{
		KeyOrigin:              "control_plane",
		PrivateKeyControlPlane: true,
		Detail:                 "trstctl generates the subject key in locked memory, retains a tenant-bound encrypted copy for delivery recovery, sends the key only to the selected connector, and wipes temporary plaintext buffers",
	}
	if agentKeygen {
		custodySummary = endpointBindingCustody{
			KeyOrigin:              "host_agent",
			PrivateKeyControlPlane: false,
			Detail:                 "the host agent generates the subject key, sends only a CSR, installs the returned certificate, and verifies the listener",
		}
	}
	return withRecoveryReadiness(endpointBindingPreviewResponse{
		SubjectKeyAlgorithm:     subjectAlgorithm,
		WildcardAcknowledged:    wildcard,
		ExistingIdentityVersion: existingVersion,
		Issuance:                profileRequirement.IssuanceBinding(),
		ApprovalRequired:        a.gate.RequireApproval || profileRequirement.RequiresApproval,
		ExistingIdentity:        existingResp,
		ReplacedIdentity:        replacedResp,
		ReplacedIdentityVersion: replacedVersion,
		replacementSource:       replaced,
		PoolIdentityID:          req.PoolIdentityID, poolDigest: poolDigest,
		Capability:             "endpoint_binding",
		Ready:                  certificate == nil || certificate.Confirmed,
		DestinationCertificate: certificate,
		EffectFree:             true,
		RequestFingerprint:     fingerprint,
		OwnerID:                req.OwnerID,
		IdentityName:           req.IdentityName,
		Issuer:                 issuer,
		Target:                 target,
		Custody:                custodySummary,
		Changes:                changes,
		CurrentKey:             currentKey, NewKey: newKey,
		QueuedLifecycleIntents: []string{"ca.issue", "connector.deploy"},
		RecoverySteps: []string{
			"Stop or disable the destination before retrying if deployment is unsafe.",
			recoveryStep,
		},
		VerificationSteps: []string{
			"Wait for the issuance and connector delivery receipts to reach a terminal state.",
			"Open a fresh connection to the listener and compare hostname, fingerprint, chain, and application response.",
		},
		PreviewWrites:          []string{},
		PreviewExternalEffects: []string{},
	}, recovery, replaced.ID), nil
}

// endpointWildcard says whether the binding is for a wildcard name, and refuses
// one whose reach nobody accepted: in this request, or on the identity that it
// continues, replaces or adds a server to.
func (a *API) endpointWildcard(ctx context.Context, tenantID string, req endpointBindingRequest, existing, replaced *identityResponse) (bool, error) {
	if !strings.HasPrefix(req.IdentityName, "*.") {
		return false, nil
	}
	if req.WildcardAcknowledged {
		return true, nil
	}
	var accepted []json.RawMessage
	for _, identity := range []*identityResponse{existing, replaced} {
		if identity != nil {
			accepted = append(accepted, identity.Attributes)
		}
	}
	if req.PoolIdentityID != "" {
		source, err := a.store.GetIdentity(ctx, tenantID, req.PoolIdentityID)
		if err != nil {
			return false, err
		}
		accepted = append(accepted, source.Attributes)
	}
	for _, attributes := range accepted {
		var values struct {
			Acknowledged any `json:"wildcard_blast_radius_acknowledged"`
		}
		if json.Unmarshal(attributes, &values) == nil && values.Acknowledged == true {
			return true, nil
		}
	}
	return false, errStatus(http.StatusBadRequest, req.IdentityName+" is a wildcard name: its certificate and key work for every host directly under "+
		strings.TrimPrefix(req.IdentityName, "*.")+". Send wildcard_blast_radius_acknowledged=true to accept that")
}

// validateEndpointBindingVerificationName stops a deploy that is guaranteed to
// fail its own post-write TLS proof. A host connector's verify_server_name is
// the SNI/DNS name clients are expected to use. The single-name endpoint
// workflow must issue that same name; otherwise the connector can replace the
// files successfully and only discover the mistake after the listener reloads.
func validateEndpointBindingVerificationName(identityName string, raw json.RawMessage) error {
	var target struct {
		VerifyServerName string `json:"verify_server_name"`
	}
	if err := json.Unmarshal(raw, &target); err != nil {
		return errWithStatus(http.StatusBadRequest, err)
	}
	if strings.TrimSpace(target.VerifyServerName) == "" || store.CertificateNameCovers(identityName, target.VerifyServerName) {
		return nil
	}
	return errStatus(http.StatusConflict,
		"requested DNS name "+identityName+" does not match destination verify_server_name "+target.VerifyServerName+
			"; use the exact hostname clients use or choose a destination configured for this hostname; nothing was queued or changed")
}

func (a *API) endpointBindingPreviewTarget(ctx context.Context, tenantID string, req endpointBindingRequest) (endpointBindingTargetSummary, error) {
	if req.TargetID != "" {
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, req.TargetID)
		if err != nil {
			return endpointBindingTargetSummary{}, err
		}
		if err := requireDeploymentTargetEnabled(target); err != nil {
			return endpointBindingTargetSummary{}, err
		}
		if err := envoyManagementError(target.Type, target.Config); err != nil {
			return endpointBindingTargetSummary{}, err
		}
		return endpointBindingTargetSummary{
			ID: target.ID, Name: target.Name, Connector: target.Type, Config: target.Config,
			Enabled: target.Enabled, Revision: target.RevisionID,
		}, nil
	}
	if req.Target == nil || !deploymentTargetRequestEnabled(req.Target.Enabled) {
		return endpointBindingTargetSummary{}, errStatus(http.StatusConflict,
			"deployment target is disabled; enable it only after its agent or relay and endpoint have been verified; nothing was queued or changed")
	}
	if err := a.requireAdmittedConnector(ctx, tenantID, req.Target.Connector); err != nil {
		return endpointBindingTargetSummary{}, err
	}
	return endpointBindingTargetSummary{
		Name: req.Target.Name, Connector: req.Target.Connector, Config: req.Target.Config, Enabled: true,
	}, nil
}

func (a *API) resolveEndpointIssuer(ctx context.Context, tenantID string, req endpointIssuerRequest) (endpointIssuerSummary, error) {
	switch req.Source {
	case endpointIssuerPlatform:
		if req.ID != endpointPlatformCAID {
			return endpointIssuerSummary{}, errStatus(http.StatusUnprocessableEntity,
				"platform issuer id must be trstctl-issuing-ca; no CA was selected")
		}
		return endpointIssuerSummary{Source: req.Source, ID: req.ID, Name: "trstctl built-in issuing CA", Type: "x509", Availability: "available"}, nil
	case endpointIssuerPrivate:
		if a.caHierarchy == nil {
			return endpointIssuerSummary{}, ErrCAHierarchyUnavailable
		}
		items, err := a.caHierarchy.ListAuthorities(ctx, tenantID)
		if err != nil {
			return endpointIssuerSummary{}, err
		}
		for _, item := range items {
			if item.ID != req.ID {
				continue
			}
			if item.Status != "active" || strings.TrimSpace(item.SignerHandle) == "" {
				return endpointIssuerSummary{}, errStatus(http.StatusConflict,
					"selected private CA is not active and signer-backed; no CA was substituted and nothing was queued")
			}
			return endpointIssuerSummary{Source: req.Source, ID: item.ID, Name: item.CommonName, Type: item.Kind, Availability: item.Status}, nil
		}
		return endpointIssuerSummary{}, errStatus(http.StatusUnprocessableEntity,
			"selected private CA is not configured for this tenant; no CA was substituted and nothing was queued")
	case endpointIssuerExternal:
		if a.externalCAs == nil {
			return endpointIssuerSummary{}, ErrExternalCAUnavailable
		}
		items, err := a.externalCAs.ListExternalCAs(ctx, tenantID)
		if err != nil {
			return endpointIssuerSummary{}, err
		}
		for _, item := range items {
			if item.ID != req.ID {
				continue
			}
			if item.Status != "available" {
				return endpointIssuerSummary{}, errStatus(http.StatusConflict,
					"selected external CA is unavailable; no CA was substituted and nothing was queued")
			}
			return endpointIssuerSummary{Source: req.Source, ID: item.ID, Name: item.Name, Type: item.Type, Availability: item.Status, upstreamDNS01: item.UpstreamDNS01}, nil
		}
		return endpointIssuerSummary{}, errStatus(http.StatusUnprocessableEntity,
			"selected external CA is not configured for this tenant; no CA was substituted and nothing was queued")
	default:
		return endpointIssuerSummary{}, errStatus(http.StatusBadRequest,
			"issuer.source must be platform, private, or external")
	}
}

// checkEndpointIssuerValidationPrerequisites fails the preview closed when the
// pinned authority cannot validate the requested name. An ACME authority with
// upstream DNS-01 publishes its challenge through a tenant DNS-01 provider
// config; without one covering the name (dns-01 allowed, wildcards where needed,
// allow_upstream_dv on) issuance would queue, fail asynchronously, and dead-letter
// while the identity reads "waiting to be issued". The preview promises
// readiness, so it must check the prerequisite the worker will enforce, using
// the same matching rule (acme.DNS01ZoneCovers).
func (a *API) checkEndpointIssuerValidationPrerequisites(ctx context.Context, tenantID string, issuer endpointIssuerSummary, identityNames ...string) error {
	if issuer.Source != endpointIssuerExternal || !issuer.upstreamDNS01 {
		return nil
	}
	if a.store == nil {
		return nil
	}
	configs, err := a.store.ListACMEDNS01ProviderConfigs(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, identityName := range identityNames {
		name := strings.TrimSpace(identityName)
		covered, consented := evaluateDNS01Coverage(configs, name)
		switch {
		case consented:
			continue
		case covered:
			return errStatus(http.StatusUnprocessableEntity,
				"selected external CA "+issuer.Name+" validates "+name+" with DNS-01, and a tenant DNS-01 provider config covers that zone but none is enabled for upstream domain validation; set allow_upstream_dv on the config that should publish challenge records, then preview again; no CA was substituted and nothing was queued")
		default:
			return errStatus(http.StatusUnprocessableEntity,
				"selected external CA "+issuer.Name+" validates "+name+" with DNS-01, but no tenant DNS-01 provider config covers that zone; add one (POST /api/v1/acme/dns-01/provider-configs or `trstctl-cli acme dns-01 provider-configs`) with dns-01 allowed and allow_upstream_dv enabled, then preview again; no CA was substituted and nothing was queued")
		}
	}
	return nil
}

// evaluateDNS01Coverage reports whether any tenant DNS-01 provider config could
// publish a challenge for name (covered) and whether one of those is enabled for
// upstream domain validation (consented). It mirrors the worker's selection
// rule so the preview and order-time automation cannot disagree.
func evaluateDNS01Coverage(configs []store.ACMEDNS01ProviderConfig, name string) (covered, consented bool) {
	for _, cfg := range configs {
		if !stringInList(cfg.AllowedMethods, acme.ChallengeDNS01) {
			continue
		}
		if acme.IsWildcard(name) && !cfg.AllowWildcards {
			continue
		}
		if !acme.DNS01ZoneCovers(cfg.Zone, cfg.ChallengeDomain, name) {
			continue
		}
		covered = true
		if cfg.AllowUpstreamDV {
			return true, true
		}
	}
	return covered, false
}

// externalIssuerRequiresHostCustody is the custody rule the preview enforces for
// external authorities. An external CA is asynchronous from the control plane's
// point of view (an outbox worker submits the CSR and waits), while a
// control-plane-generated key lives only for one attempt (AN-8) and is wiped on
// timeout. If the CA answers after that attempt, the retry recovers the
// certificate by issuance key with no key to deploy: the identity reads issued,
// the listener never changes, and nothing errors. Host-executed connectors have
// the supported alternative — executor=agent, where the host generates the key,
// sends only a CSR, installs, and verifies — so the preview requires it.
func externalIssuerRequiresHostCustody(source, connector string, cfg json.RawMessage) bool {
	if source != endpointIssuerExternal {
		return false
	}
	if !relay.ExecutesOnHost(strings.TrimSpace(connector)) {
		return false
	}
	return !custody.TargetExecutorIsAgent(cfg)
}

func endpointOwnerReadinessMessage(o store.Owner, why string) string {
	action := "Attest"
	if o.OwnershipAttested() {
		action = "Re-attest"
	}
	return "owner " + strings.TrimSpace(o.Name) + " is not ready to own a deployed credential. " + why +
		". Deployment would be refused after issuance. Complete the accountability record and use Ownership → " + action + ", then preview again. No certificate was issued and nothing was queued."
}

// ownerReadyForLifecycle is the preview's copy of the rule the lifecycle enforces
// at issued->deployed (ownership readiness). Checking it before authorization
// turns a silent post-deploy refusal into an actionable 422 while nothing has
// been issued yet.
func ownerReadyForLifecycle(o store.Owner, now time.Time, cadence time.Duration) (bool, string) {
	switch {
	case !o.OwnershipComplete():
		return false, "the record has no application ID or environment"
	case !o.OwnershipAttested():
		return false, "no human has attested this ownership yet"
	case !o.OwnershipCurrent(now, cadence):
		return false, "the ownership attestation is stale or no longer matches the record"
	}
	return true, ""
}

func stringInList(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func canonicalEndpointBindingConfig(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage("{}"), nil
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, errStatus(http.StatusBadRequest, "target config must be a JSON object")
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func (a *API) listOutboxCircuits(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.outboxCircuits == nil {
		a.writeJSON(w, http.StatusOK, listResponse{Items: []outboxCircuitResponse{}})
		return
	}
	items := []outboxCircuitResponse{}
	for _, snapshot := range a.outboxCircuits() {
		if snapshot.TenantID != tenantID {
			continue
		}
		items = append(items, toOutboxCircuitResponse(snapshot))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

// acmCertificateARN is an AWS Certificate Manager certificate ARN in any AWS
// partition.
var acmCertificateARN = regexp.MustCompile(`^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:certificate/[A-Za-z0-9-]+$`)

func decodeDeploymentTargetRequest(r *http.Request) (deploymentTargetRequest, error) {
	var raw json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		return deploymentTargetRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	return parseDeploymentTargetRequestIn(r.Context(), raw)
}

// parseDeploymentTargetRequest validates one connector target definition,
// whether an operator's request or a tenant baseline names it.
func parseDeploymentTargetRequest(raw json.RawMessage) (deploymentTargetRequest, error) {
	return parseDeploymentTargetRequestIn(context.Background(), raw)
}

// parseDeploymentTargetRequestIn is parseDeploymentTargetRequest for the body of a request,
// whose route says which fields of an answer may be sent back.
func parseDeploymentTargetRequestIn(ctx context.Context, raw json.RawMessage) (deploymentTargetRequest, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "request body must be a JSON object")
	}
	// The body and its config are stored: one spelling of each field.
	if err := inputtext.OneSpelling(raw); err != nil {
		return deploymentTargetRequest{}, errStatusFrom(http.StatusBadRequest, err)
	}
	if containsInlineSecret(obj) {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "connector targets accept credential references, not inline secret values")
	}
	var req deploymentTargetRequest
	if err := decodeStrictRaw(ctx, raw, &req); err != nil {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "invalid connector target request: "+err.Error())
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Connector = strings.TrimSpace(req.Connector)
	if req.Name == "" {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "name is required")
	}
	if req.Connector == "" {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "connector is required")
	}
	if !servedConnectorName(req.Connector) && !pluginConnectorName(req.Connector) {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "connector must name a served connector catalog entry or a plugin name")
	}
	if len(req.Config) == 0 {
		req.Config = json.RawMessage("{}")
	}
	// C0305: the config rides in one audit event; keep it under the archive limit.
	if len(req.Config) > maxIdentityAttributesBytes {
		return deploymentTargetRequest{}, errStatus(http.StatusRequestEntityTooLarge, "connector target config is limited to 64 KiB")
	}
	var cfg any
	if err := json.Unmarshal(req.Config, &cfg); err != nil {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "config must be valid JSON")
	}
	if _, ok := cfg.(map[string]any); !ok {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "config must be a JSON object")
	}
	if err := envoyManagementError(req.Connector, req.Config); err != nil {
		return deploymentTargetRequest{}, err
	}
	if err := unknownTargetFieldError(req.Connector, cfg.(map[string]any)); err != nil {
		return deploymentTargetRequest{}, err
	}
	if req.Connector == "aws-acm" {
		// C-07: without listener_arn the connector re-imports in place under
		// the target's name, so that name must be the ACM certificate's ARN; a
		// first deploy cannot create it. Say so here, not as a deploy that
		// retries ResourceNotFoundException.
		config := cfg.(map[string]any)
		if listener, _ := config["listener_arn"].(string); strings.TrimSpace(listener) == "" && !acmCertificateARN.MatchString(req.Name) {
			return deploymentTargetRequest{}, errStatus(http.StatusUnprocessableEntity,
				"an aws-acm target without listener_arn re-imports in place into one ACM certificate, so its name must be that certificate's ARN "+
					"(arn:aws:acm:<region>:<account>:certificate/<id>): import a certificate into ACM first and name the target with its ARN, "+
					"or set listener_arn to import each certificate new and point the load balancer listener at it")
		}
	}
	if req.Connector == "haproxy" {
		config := cfg.(map[string]any)
		crtPath, _ := config["crt_path"].(string)
		configPath, _ := config["config_path"].(string)
		if crtPath != "" && configPath != "" && path.Clean(crtPath) == path.Clean(configPath) {
			return deploymentTargetRequest{}, errStatus(http.StatusUnprocessableEntity,
				"haproxy crt_path must differ from config_path")
		}
	}
	return req, nil
}

func decodeEndpointBindingRequest(r *http.Request) (endpointBindingRequest, error) {
	var raw json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		return endpointBindingRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	return parseEndpointBindingRequestIn(r.Context(), raw)
}

// parseEndpointBindingRequest checks one endpoint binding request, as a single request or as a
// site of a batch.
func parseEndpointBindingRequest(raw json.RawMessage) (endpointBindingRequest, error) {
	return parseEndpointBindingRequestIn(context.Background(), raw)
}

func parseEndpointBindingRequestIn(ctx context.Context, raw json.RawMessage) (endpointBindingRequest, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "request body must be a JSON object")
	}
	if targetRaw, ok := obj["target"]; ok && len(targetRaw) > 0 && string(targetRaw) != "null" {
		var targetObj map[string]json.RawMessage
		if err := json.Unmarshal(targetRaw, &targetObj); err != nil || targetObj == nil {
			return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "target must be a JSON object")
		}
		if containsInlineSecret(targetObj) {
			return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "connector targets accept credential references, not inline secret values")
		}
	}
	var req endpointBindingRequest
	if err := decodeStrictRaw(ctx, raw, &req); err != nil {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "invalid endpoint binding request: "+err.Error())
	}
	req.OwnerID = strings.TrimSpace(req.OwnerID)
	req.ReplaceIdentityID = strings.TrimSpace(req.ReplaceIdentityID)
	req.PoolIdentityID = strings.TrimSpace(req.PoolIdentityID)
	req.IdentityName = strings.TrimSpace(req.IdentityName)
	req.ProfileName = strings.TrimSpace(req.ProfileName)
	req.SubjectKeyAlgorithm = strings.TrimSpace(req.SubjectKeyAlgorithm)
	if err := store.ValidateEndpointSubjectAlgorithm(req.SubjectKeyAlgorithm); err != nil {
		return endpointBindingRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.Issuer.Source = strings.ToLower(strings.TrimSpace(req.Issuer.Source))
	req.Issuer.ID = strings.TrimSpace(req.Issuer.ID)
	req.Reason = strings.TrimSpace(req.Reason)
	req.PreviewFingerprint = strings.ToLower(strings.TrimSpace(req.PreviewFingerprint))
	if req.OwnerID == "" {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "owner_id is required")
	}
	if req.IdentityName == "" {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "identity_name is required")
	}
	if req.Issuer.Source == "" || req.Issuer.ID == "" {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "issuer.source and issuer.id are required")
	}
	if req.TargetID != "" && req.Target != nil {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "provide target_id or target, not both")
	}
	if req.PoolIdentityID != "" {
		if err := checkAddingServer(req); err != nil {
			return endpointBindingRequest{}, err
		}
	}
	if req.ReplaceIdentityID != "" && req.TargetID == "" {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "replacement requires the original destination's target_id")
	}
	if req.TargetID == "" && req.Target == nil {
		return endpointBindingRequest{}, errStatus(http.StatusBadRequest, "target_id or target is required")
	}
	if req.Target != nil {
		target, err := validateDeploymentTargetRequest(*req.Target)
		if err != nil {
			return endpointBindingRequest{}, err
		}
		req.Target = &target
	}
	return req, nil
}

func validateDeploymentTargetRequest(req deploymentTargetRequest) (deploymentTargetRequest, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Connector = strings.TrimSpace(req.Connector)
	if req.Name == "" {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "name is required")
	}
	if req.Connector == "" {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "connector is required")
	}
	if !servedConnectorName(req.Connector) && !pluginConnectorName(req.Connector) {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "connector must name a served connector catalog entry or a plugin name")
	}
	if len(req.Config) == 0 {
		req.Config = json.RawMessage("{}")
	}
	var cfg any
	if err := json.Unmarshal(req.Config, &cfg); err != nil {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "config must be valid JSON")
	}
	if containsInlineSecret(cfg) {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "connector targets accept credential references, not inline secret values")
	}
	cfgObject, ok := cfg.(map[string]any)
	if !ok {
		return deploymentTargetRequest{}, errStatus(http.StatusBadRequest, "config must be a JSON object")
	}
	if err := envoyManagementError(req.Connector, req.Config); err != nil {
		return deploymentTargetRequest{}, err
	}
	if err := applianceEndpointSchemeError(req.Connector, cfgObject); err != nil {
		return deploymentTargetRequest{}, err
	}
	if err := unknownTargetFieldError(req.Connector, cfgObject); err != nil {
		return deploymentTargetRequest{}, err
	}
	if req.Connector == "paloalto" && paloalto.IsInspectionDestination(req.Config) {
		if _, err := paloalto.ParseInspectionSettings(req.Config); err != nil {
			return deploymentTargetRequest{}, errStatus(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), "paloalto: "))
		}
	}
	if value, set := cfgObject[relay.VerifyProtocolKey]; set {
		if protocol, ok := value.(string); !ok || !relay.KnownVerifyProtocol(protocol) {
			return deploymentTargetRequest{}, errStatus(http.StatusBadRequest,
				"verify_protocol must be tls, smtp, imap, pop3, ldap, postgresql or mysql")
		}
	}
	return req, nil
}

// unknownTargetFieldError refuses a cloud certificate store target with a key
// nothing reads (RC-02): its connector would refuse the whole target at every
// delivery, after the certificate was issued.
func unknownTargetFieldError(connectorName string, cfg map[string]any) error {
	field, accepted := native.UnknownField(connectorName, cfg)
	if field == "" {
		return nil
	}
	return errStatus(http.StatusUnprocessableEntity, fmt.Sprintf(
		"%s does not read config field %q; it takes %s, and any target takes verify_address and verify_server_name",
		connectorName, field, strings.Join(accepted, ", ")))
}

// Reject an unusable management address before issuing a certificate. A host
// agent can reach only its own Envoy. Network relays can reach a remote SDS
// management service with HTTPS and a stored bearer reference.
func envoyManagementError(family string, config json.RawMessage) error {
	if family != "envoy" {
		return nil
	}
	vantage, _, err := connector.TargetVantageOverride(family, config)
	if err != nil {
		return errWithStatus(http.StatusUnprocessableEntity, err)
	}
	var target struct {
		Endpoint string `json:"endpoint"`
		TokenRef string `json:"token_ref"`
	}
	if json.Unmarshal(config, &target) != nil {
		return errStatus(http.StatusUnprocessableEntity, "Envoy endpoint and token_ref must be strings")
	}
	if err := envoy.ValidateEndpointScheme(target.Endpoint); err != nil {
		return errWithStatus(http.StatusUnprocessableEntity, err)
	}
	u, err := url.Parse(target.Endpoint)
	if err != nil || u.Hostname() == "" {
		return errStatus(http.StatusUnprocessableEntity, "Envoy endpoint must be an absolute HTTP(S) URL with a host")
	}
	local := envoy.IsLoopbackHost(u.Hostname())
	if !local && vantage != connector.VantageNetworkRelay {
		return errStatus(http.StatusUnprocessableEntity, "a host Envoy endpoint must be loopback; for a remote endpoint set vantage to network and use HTTPS with token_ref")
	}
	if !local || target.TokenRef != "" {
		if _, err := credref.Parse(target.TokenRef); err != nil {
			return errStatus(http.StatusUnprocessableEntity, "Envoy token_ref must name a canonical secret:// reference for a bearer token")
		}
	}
	return nil
}

// applianceConnectorFamilies are the connectors that send an admin credential
// and the subject private key to the appliance's management endpoint.
var applianceConnectorFamilies = map[string]bool{
	"cisco": true, "f5": true, "fortigate": true, "paloalto": true, "netscaler": true, "a10": true, "kemp": true,
}

// applianceEndpointSchemeError (N0020) refuses a cleartext http:// management
// endpoint for an appliance target: the delivery would send the appliance
// credential and the private key unencrypted. Plain http is accepted only for
// a loopback host, where nothing crosses a network.
func applianceEndpointSchemeError(connector string, cfg map[string]any) error {
	if !applianceConnectorFamilies[strings.ToLower(strings.TrimSpace(connector))] {
		return nil
	}
	for _, key := range []string{"endpoint", "peer_endpoint"} {
		raw, ok := cfg[key].(string)
		if !ok || !strings.Contains(raw, "://") {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return errStatus(http.StatusBadRequest, key+" must be a valid https URL or host:port")
		}
		if strings.EqualFold(u.Scheme, "https") {
			continue
		}
		if strings.EqualFold(u.Scheme, "http") && applianceLoopbackHost(u.Hostname()) {
			continue
		}
		return errStatus(http.StatusBadRequest, key+" must use https: an appliance target sends its credential and the private key to that endpoint")
	}
	return nil
}

func applianceLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func decodeConnectorTargetActionRequest(r *http.Request) (connectorTargetActionRequest, error) {
	if r.Body == nil {
		return connectorTargetActionRequest{}, nil
	}
	var req connectorTargetActionRequest
	if err := decodeJSON(r, &req); err != nil {
		return connectorTargetActionRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	req.IdentityID = strings.TrimSpace(req.IdentityID)
	req.Reason = strings.TrimSpace(req.Reason)
	return req, nil
}

// pluginConnectorName is the shape of a WASM connector plugin name as the
// relay census normalizes it: the catalog check lets such a name through to
// the tenant-aware admission below, which asks whether a relay carries it.
func pluginConnectorName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '-' || r == '_' || r == '.') && i > 0:
		default:
			return false
		}
	}
	return true
}

// requireAdmittedConnector admits a target's connector when it is a served
// catalog family or, for a plugin name, when one of this tenant's network
// relays has reported carrying that plugin (A63). A plugin nobody carries is
// refused here rather than becoming a target whose deploys can only fail.
func (a *API) requireAdmittedConnector(ctx context.Context, tenantID, name string) error {
	if servedConnectorName(name) {
		return nil
	}
	if a.store != nil {
		carries, err := a.store.TenantNetworkRelayCarriesPlugin(ctx, tenantID, name)
		if err != nil {
			return err
		}
		if carries {
			return nil
		}
	}
	return errStatus(http.StatusUnprocessableEntity,
		"connector "+name+" is not a served connector family and no enrolled network relay in this tenant reports carrying a plugin by that name")
}

func servedConnectorName(name string) bool {
	name = strings.TrimSpace(name)
	for _, item := range servedConnectorCatalog {
		if item.Name == name {
			return true
		}
	}
	return false
}

func (a *API) listConnectorDeliveries(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, afterUpdatedAt, after, err := a.connectorReceiptPageParams(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	attention, err := attentionRequested(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if attention {
		a.listConnectorDeliveryAttention(w, r, tenantID, limit, afterUpdatedAt, after)
		return
	}
	identityID := r.URL.Query().Get("identity_id")
	key := r.URL.Query().Get("idempotency_key")
	if len(key) > 2048 {
		a.writeError(w, errStatus(http.StatusBadRequest, "idempotency_key must not exceed 2048 bytes"))
		return
	}
	rows, err := a.store.ListConnectorDeliveryReceiptsNewestPage(r.Context(), tenantID, identityID, key, after, afterUpdatedAt, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]connectorDeliveryResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toConnectorDeliveryResponse(row))
	}
	next := ""
	if len(rows) == limit {
		next = encodeConnectorReceiptCursor(rows[len(rows)-1])
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getConnectorDelivery(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	row, err := a.store.GetConnectorDeliveryReceipt(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	response := toConnectorDeliveryResponse(row)
	if row.Status == "verify_failed" || row.Reason == "agent_delivered_verification_failed" {
		response.Retry, response.RetryPending, err = a.store.HostDeliveryRetryReview(r.Context(), tenantID, row.ID)
		if err != nil {
			a.writeError(w, err)
			return
		}
	} else if row.Status == "failed" {
		response.Retry, err = a.store.ServerDeliveryRetryReview(r.Context(), tenantID, row.ID)
		if err != nil {
			a.writeError(w, err)
			return
		}
	}
	a.writeJSON(w, http.StatusOK, response)
}

func (a *API) listRotationRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	attention, err := attentionRequested(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if attention {
		a.listRotationRunAttention(w, r, tenantID, limit, after)
		return
	}
	identityID := r.URL.Query().Get("identity_id")
	rows, err := a.store.ListRotationRunsPage(r.Context(), tenantID, identityID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.endFailedRotations(r.Context(), tenantID, rows); err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]rotationRunResponse, 0, len(rows))
	for _, row := range rows {
		item, err := a.rotationRunAsDelivered(r.Context(), tenantID, row)
		if err != nil {
			a.writeError(w, err)
			return
		}
		items = append(items, item)
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getRotationRun(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	row, err := a.store.GetRotationRun(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	one := []store.RotationRun{row}
	if err := a.endFailedRotations(r.Context(), tenantID, one); err != nil {
		a.writeError(w, err)
		return
	}
	response, err := a.rotationRunAsDelivered(r.Context(), tenantID, one[0])
	if err != nil {
		a.writeError(w, err)
		return
	}
	job, err := a.store.RotationRunHostJob(r.Context(), tenantID, row)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if job != nil {
		response.HostJob = &rotationHostJobResponse{ID: tenantview.MaskID(tenantID, tenantview.OutboxID, job.ID), Status: job.Status, Attempts: job.Attempt, CompletedAt: job.CompletedAt}
	}
	a.writeJSON(w, http.StatusOK, response)
}

// rotationFailedReason is what a run says when the host that had to install its
// certificate reported that it could not.
const rotationFailedReason = "the renewal did not complete; the identity says why (renewal_failure)"

// endFailedRotations reads a run of a failed renewal as failed. A host that cannot install
// a certificate reports on the identity, and the run that handed the work to it is still
// recorded as running. The record stays as it is, so a later try that succeeds can end it.
func (a *API) endFailedRotations(ctx context.Context, tenantID string, rows []store.RotationRun) error {
	failed := map[string]bool{}
	for i := range rows {
		if rows[i].Status != "running" {
			continue
		}
		done, seen := failed[rows[i].IdentityID]
		if !seen {
			identity, err := a.store.GetIdentity(ctx, tenantID, rows[i].IdentityID)
			if err != nil && !store.IsNotFound(err) {
				return err
			}
			done = identity.Status == string(orchestrator.StateRenewalFailed)
			failed[rows[i].IdentityID] = done
		}
		if done {
			rows[i].Status, rows[i].Error = "failed", rotationFailedReason
		}
	}
	return nil
}

// connectorCatalogWithSandbox annotates the static descriptions with the live
// registry's sandbox facts. Without a registry (an assembly that serves no
// native connectors) every row reports native=false and the conservative
// at-most-once contract rather than claiming a capability the process cannot
// enforce.
func (a *API) connectorCatalogWithSandbox() []connectorCatalogItem {
	out := make([]connectorCatalogItem, 0, len(servedConnectorCatalog))
	for _, item := range servedConnectorCatalog {
		item.Capabilities = []string{}
		item.ReplaySafety = replaySafetyLabel(connector.ReplaySafetyAtMostOnce)
		item.TargetVantage = string(connector.VantageControlPlane)
		if vantage, shipped := connector.ShippedTargetVantage(item.Name); shipped {
			item.TargetVantage = string(vantage)
		}
		item.ExecutesRollback = connector.CanExecuteRollback(item.Name)
		item.DeviceProven = connector.DeviceProven(item.Name)
		item.ApplianceKeyGeneration = connector.ApplianceKeyFamily(item.Name)
		if connector.IsE1Family(item.Name) {
			status := connector.ParityStatusFor(item.Name)
			item.RelayParity = &connectorRelayParity{
				Met:           parityGateNames(status.Met),
				Missing:       parityGateNames(status.Missing),
				Disposition:   string(status.Disposition),
				Outstanding:   parityGateNames(status.Outstanding),
				RelayMigrated: status.RelayMigrated,
				CPRetained:    status.CPRetained,
				ScopeNote:     status.ScopeNote,
				Detail: "E1's accepted denominator contains thirteen families. Migrated means every " +
					"gate is proven and the old path is refused; architecture_exception means a " +
					"documented control-plane path still keeps E1 open; unimplemented means the " +
					"family has no network-relay execution and refusal proof.",
			}
		}
		if row, ok := connector.SupportRowFor(item.Name); ok {
			detail := "These operations are exercised by this connector's repository tests. " +
				"No physical, vendor-hosted, or external target has been run, so this is not a firmware claim."
			if connector.DeviceProven(item.Name) {
				detail = "These operations are exercised against a faithful in-process double of " +
					"the named management API. No physical or vendor-hosted device has been run."
			}
			item.Support = &connectorSupportRow{
				APIContract:      row.APIContract,
				ProvenOperations: row.ProvenOperations,
				KnownLimits:      row.KnownLimits,
				HardwareTested:   row.HardwareTested,
				Detail:           detail,
			}
		}
		item.GrantSource = "none"
		if a.connectorRegistry != nil && a.connectorRegistry.Has(item.Name) {
			item.Native = a.connectorRegistry.Has(item.Name)
			if caps := a.connectorRegistry.CapabilitiesFor(item.Name); len(caps) > 0 {
				item.Capabilities = caps
				item.GrantSource = "registry"
			}
			item.ReplaySafety = replaySafetyLabel(a.connectorRegistry.ReplaySafetyFor(item.Name))
			item.TargetVantage = string(a.connectorRegistry.TargetVantageFor(item.Name))
		}
		if item.GrantSource == "none" && a.connectorGrantCensus != nil {
			if caps := a.connectorGrantCensus(item.Name); len(caps) > 0 {
				item.Capabilities = caps
				item.GrantSource = "shipped"
			}
		}
		item.Executor = connectorExecutorFor(item.TargetVantage, item.Native)
		item.Isolation = connectorIsolationFor(item.Executor, a.connectorRegistry.IsolationFor(item.Name))
		item.Qualification = string(connector.QualificationFor(item.Name, true, item.Executor != "none"))
		out = append(out, item)
	}
	return out
}

// connectorIsolationFor says how the executor runs a family, when this control
// plane knows: its own registry's declaration. An enrolled agent chooses its
// own (--connector-isolation, the WASM sandbox by default) and does not report
// it, so the catalog makes no claim for agent-executed families.
func connectorIsolationFor(executor, registered string) string {
	if executor == "control_plane" {
		return registered
	}
	return ""
}

// connectorExecutorFor names who performs a family's deploys (A74). A host or
// relay family is executed by the enrolled agent's binary, which ships every
// family in this census whatever this process enabled; a control-plane family
// runs here only when connectors.enabled turned it on.
func connectorExecutorFor(vantage string, native bool) string {
	switch vantage {
	case string(connector.VantageHostAgent):
		return "host_agent"
	case string(connector.VantageNetworkRelay):
		return "network_relay"
	}
	if native {
		return "control_plane"
	}
	return "none"
}

// rollbackExecutesOnControlPlane reports whether a re-bind family's rollback
// runs on the control plane's outbox worker rather than on a network relay: a
// cloud certificate store (A58/A59) while the tenant has no relay enrolled. It
// mirrors the orchestrator's routing; a presence read error answers false so
// the receipt never promises control-plane execution it may not get.
func (a *API) rollbackExecutesOnControlPlane(ctx context.Context, tenantID, family string) bool {
	if !connector.CanRollback(family) || !connector.ControlPlaneCarriesNatively(family) || a.store == nil {
		return false
	}
	hasRelay, err := a.store.TenantHasNetworkRelay(ctx, tenantID)
	return err == nil && !hasRelay
}

func replaySafetyLabel(safety connector.ReplaySafety) string {
	if safety == connector.ReplaySafetyReconciled {
		return "reconciled"
	}
	return "at-most-once"
}

// parityGateNames renders gates for the wire, never nil.
//
// An omitted array and an empty one decode differently in most clients, and
// "this family is missing nothing" is a claim worth transmitting explicitly.
func parityGateNames(gates []connector.ParityGate) []string {
	out := make([]string, 0, len(gates))
	for _, gate := range gates {
		out = append(out, string(gate))
	}
	return out
}

// identityRenewalResumeRequest names the target whose pause the operator lifts.
type identityRenewalResumeRequest struct {
	TargetID string `json:"target_id"`
}

// resumeIdentityRenewal lifts an operator rollback's renewal pause (B4-8). The
// identity.renewal_resumed event this appends is the audit record: its actor
// is the caller, its payload the identity and target.
func (a *API) resumeIdentityRenewal(w http.ResponseWriter, r *http.Request) {
	idem := r.Header.Get("Idempotency-Key")
	identityID := r.PathValue("id")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body identityRenewalResumeRequest
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if strings.TrimSpace(body.TargetID) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "target_id is required: a pause is held per target")
		}
		if err := a.orch.ResumeIdentityRenewal(ctx, tenantID, identityID, body.TargetID); err != nil {
			if errors.Is(err, orchestrator.ErrInvalidTransition) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			return 0, nil, err
		}
		ident, err := a.store.GetIdentity(ctx, tenantID, identityID)
		if err != nil {
			return 0, nil, err
		}
		response, err := a.observedIdentity(ctx, tenantID, ident)
		return http.StatusOK, response, err
	})
}

// maskOutboxIDPtr is the tenant's masked form of an outbox row ID. The row ID
// counts every tenant's outbound work, so it is never shown as itself (M0067).
func maskOutboxIDPtr(tenantID string, id *int64) *int64 {
	if id == nil {
		return nil
	}
	masked := tenantview.MaskID(tenantID, tenantview.OutboxID, *id)
	return &masked
}

func maskOutboxIDs(tenantID string, ids []int64) []int64 {
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		out = append(out, tenantview.MaskID(tenantID, tenantview.OutboxID, id))
	}
	return out
}

// checkAddingServer says which part of an add-a-server request is wrong and how to
// fix it. A server of its own needs its own destination and its own certificate.
func checkAddingServer(req endpointBindingRequest) error {
	switch {
	case !validUUIDText(req.PoolIdentityID):
		return errStatus(http.StatusBadRequest, "pool_identity_id must be the id of the identity of the first server. Read it with trstctl-cli identities list --q NAME: it is the id of the row with that name")
	case req.ReplaceIdentityID != "":
		return errStatus(http.StatusBadRequest, "choose either adding a server (pool_identity_id) or replacing a certificate (replace_identity_id), not both")
	case req.TargetID == "":
		return errStatus(http.StatusBadRequest, "adding a server needs a destination of its own. Create it with trstctl-cli connector target create -f target.json, then send its id as target_id with pool_identity_id (the first server's identity id, from trstctl-cli identities list --q NAME)")
	}
	return nil
}
