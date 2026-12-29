// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cmdbexport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/ownership"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
)

const (
	ctSubmissionEventQueued                                  = "ct.submission.queued"
	ctSubmissionDestination                                  = "ct.submit"
	ctSubmissionCapability                                   = "CAP-REV-06"
	licensedCryptoMigrationReissueDestination                = "licensed_crypto.migration.reissue"
	licensedCryptoMigrationTLSPostureDestination             = "connector.licensed_crypto.migration.tls_posture"
	licensedCryptoMigrationTLSRollbackDestination            = "connector.licensed_crypto.migration.tls_posture.rollback"
	licensedCryptoHostPostureDestination                     = "pqc.posture"
	licensedCryptoHostPostureRollbackDestination             = "pqc.posture.rollback"
	licensedCryptoMigrationTLSRollbackRequestedEvent         = "licensed_crypto.migration.tls_posture.rollback_requested"
	licensedCryptoMigrationCertificateRollbackRequestedEvent = "licensed_crypto.migration.certificate.rollback_requested"
)

type licensedCryptoMigrationTLSRollbackIntent struct {
	TargetID          string          `json:"target_id"`
	AssetIDs          []string        `json:"asset_ids"`
	IdempotencyKey    string          `json:"idempotency_key"`
	Payload           json.RawMessage `json:"payload"`
	RequiredAgentID   string          `json:"required_agent_id,omitempty"`
	RequiredAgentRole string          `json:"required_agent_role,omitempty"`
}

// postureAgentRole is the claim role of a pinned PQC posture row. Events
// written before A104 carry no role: their rows were always host work.
func postureAgentRole(role string) string {
	if role == "" {
		return "host"
	}
	return role
}

type licensedCryptoMigrationTLSRollbackRequested struct {
	RunID   string                                     `json:"run_id"`
	Intents []licensedCryptoMigrationTLSRollbackIntent `json:"intents"`
}

type licensedCryptoMigrationHostCertificateRollbackIntent struct {
	AssetID         string          `json:"asset_id"`
	TargetID        string          `json:"target_id"`
	IdempotencyKey  string          `json:"idempotency_key"`
	RequiredAgentID string          `json:"required_agent_id"`
	Payload         json.RawMessage `json:"payload"`
}

type licensedCryptoMigrationHostCertificateRollbackRequested struct {
	RunID   string                                                 `json:"run_id"`
	Intents []licensedCryptoMigrationHostCertificateRollbackIntent `json:"intents"`
}

// Orchestrator is the command (write) side of the event-sourced spine. It drives
// an identity through its lifecycle state machine and records every served
// domain mutation (owners, issuers, identities, certificates) as an event (AN-2,
// the source of truth). For a lifecycle transition it atomically projects the
// read-model status change and enqueues any outbox side effect (AN-6) in one
// transaction. The read model is written only by the projector, so the state and
// history are reconstructable purely from the event log.
type Orchestrator struct {
	log                                 *events.Log
	store                               *store.Store
	outbox                              *Outbox
	proj                                *projections.Projector
	eventProtectionDestructionAuthority *eventprivacy.DestructionAuthority
	eventProtectionSourcePolicy         *eventprivacy.SourcePolicy
	// pqcPilotReportSigner signs a finished pilot's readiness report inside
	// the isolated signer (A28/A29); nil leaves finished pilots unsigned.
	pqcPilotReportSigner PQCPilotReportSigner
	durableIdem          *Idempotency
	tenantDataRewrite    []events.TenantDataRewriteOption
	tenantCommandService *tenantCommandService
	// effectRole classifies a transition side effect's per-row agent-role demand
	// (epic A3) from its destination and RAW (pre-seal) payload. Injected by the
	// composition root; nil means every row gets the empty demand, which is the
	// pre-A3 behavior.
	effectRole SideEffectRoleClassifier
	// controlPlaneKeygenGuard refuses a first issuance that would generate the
	// subject key in the control plane while the tenant has it off (owner
	// decision 2026-10-24); nil allows it.
	controlPlaneKeygenGuard ControlPlaneKeygenGuard
	// issuanceAdmissionGuard refuses a first issuance the effective
	// certificate profile would refuse at the mint for reasons that need no
	// key (its protocol and validity); nil allows it.
	issuanceAdmissionGuard      IssuanceAdmissionGuard
	issuanceRequestCSRInspector func([]byte) (crypto.CSRInfo, error)
	// ownershipAttestationCadence enables the I1 steady-state authority gate.
	// Zero keeps source-compatible embedded/test orchestrators disabled; the
	// shipped composition always supplies its validated production setting.
	ownershipAttestationCadence time.Duration
	// ownershipLapseStopsRenewal refuses to start the renewal of a certificate
	// whose owner record nobody confirmed in time.
	ownershipLapseStopsRenewal bool
	// twoPersonRules is set where the installation asks a second person for privileged
	// actions; a new certificate rule that grants more than the others then waits too.
	twoPersonRules bool
	// authority says which changes of rights need a decision of two people.
	authority AuthorityRules
	// claimableAgentJobKinds is the server-owned dispatch allowlist. The
	// configured bit distinguishes legacy embedded orchestrators (which did not
	// supply this production concern) from a served agent channel whose explicit
	// empty set must fail closed instead of admitting work nobody can claim.
	claimableAgentJobKinds map[string]struct{}
	// memberChangeHooks queue licensed follow-up work with a member change.
	memberChangeHooks                []MemberChangeHook
	claimableAgentJobKindsConfigured bool
	// keepScannedChains has TLS discovery sweeps return their certificates'
	// public bytes (A211, agent_channel.probe_scanned_certificates).
	keepScannedChains bool
	// agentHeartbeatInterval is the served channel's next-beat hint. Discovery
	// admission uses the same two-beat freshness window as Agents presence.
	agentHeartbeatInterval time.Duration
	// certificateRecoveryVisited counts the certificate-metadata events past
	// the recovery checkpoint that recording scans have read: about one per
	// recording, however large the inventory. certificateHistoryReverified
	// counts the already-verified events the rotating re-verification checked
	// again: at most one receipt page per recording.
	certificateRecoveryVisited   atomic.Uint64
	certificateHistoryReverified atomic.Uint64
	certificateReverifyEvery     time.Duration
	certificateReverifyMu        sync.Mutex
	certificateReverifiedAt      map[string]time.Time
}

// OrchestratorOption configures served command-side behavior while keeping the
// long-standing NewOrchestrator call source-compatible.
type OrchestratorOption func(*Orchestrator)

// WithProjector supplies the already-assembled live projector. The server uses
// this to give tenant lifecycle commands the same licensed projection set as
// catch-up/tail, allowing opted-in transactional extensions to join the core
// lifecycle transaction instead of running after its fence is released.
func WithProjector(projector *projections.Projector) OrchestratorOption {
	return func(orchestrator *Orchestrator) {
		if projector != nil {
			orchestrator.proj = projector
		}
	}
}

// WithTwoPersonRules says that the installation asks a second person for privileged actions.
func WithTwoPersonRules(on bool) OrchestratorOption {
	return func(orchestrator *Orchestrator) { orchestrator.twoPersonRules = on }
}

// WithDurableIdempotency supplies the production result-protected recorder used
// by command families whose durable recovery authority must inspect or rewrite
// the generic idempotency receiver. Each family still owns its narrower lock
// order and receiver protocol.
func WithDurableIdempotency(idempotency *Idempotency) OrchestratorOption {
	return func(orchestrator *Orchestrator) {
		if idempotency != nil {
			orchestrator.durableIdem = idempotency
		}
	}
}

// WithTenantRegistrationIdempotency is the source-compatible name retained for
// embedders compiled against the original tenant-registration-only seam. New
// composition roots should use WithDurableIdempotency because the same protected
// receiver owner also resolves scheduler privacy erasure.
func WithTenantRegistrationIdempotency(idempotency *Idempotency) OrchestratorOption {
	return WithDurableIdempotency(idempotency)
}

// WithSideEffectRoleClassifier wires the function that stamps a transition side
// effect's required agent role onto its outbox row (epic A3). The classifier
// sees the destination and the raw payload BEFORE any sealing transform; for
// connector deploys the composition root consults the shipped vantage census by
// the payload's connector name. The result is durable in the lifecycle event's
// side-effect record, so reconciliation replays the same stamp instead of
// re-deriving it against a possibly-changed census.
// SideEffectRoleClassifier stamps a side effect's required agent role from its
// destination and raw payload, in the tenant the effect belongs to: the tenant
// matters because a plugin-backed connector is relay work only where one of
// that tenant's relays has reported carrying the plugin (A63).
type SideEffectRoleClassifier func(ctx context.Context, tenantID, destination string, payload []byte) string

func WithSideEffectRoleClassifier(classify SideEffectRoleClassifier) OrchestratorOption {
	return func(orchestrator *Orchestrator) {
		orchestrator.effectRole = classify
	}
}

func WithOwnershipAttestationCadence(cadence time.Duration) OrchestratorOption {
	return func(orchestrator *Orchestrator) {
		if cadence > 0 {
			orchestrator.ownershipAttestationCadence = cadence
		}
	}
}

// WithOwnershipLapseStoppingRenewal makes a lapsed owner confirmation end the renewals of the
// certificates in service too, and not only the first deployment of new ones.
func WithOwnershipLapseStoppingRenewal() OrchestratorOption {
	return func(orchestrator *Orchestrator) { orchestrator.ownershipLapseStopsRenewal = true }
}

// KeepsScannedCertificateChains reports whether discovery keeps the public
// bytes of the certificates it finds (A211, and cloud listings: B13-L1).
func (o *Orchestrator) KeepsScannedCertificateChains() bool {
	return o != nil && o.keepScannedChains
}

// WithScannedCertificateChains has TLS discovery sweeps keep the public bytes
// of the certificates they find, so revocation can be probed for certificates
// known only from scans (A211).
func WithScannedCertificateChains(keep bool) OrchestratorOption {
	return func(orchestrator *Orchestrator) { orchestrator.keepScannedChains = keep }
}

// WithClaimableAgentJobKinds gives queue admission the same allowlist the agent
// channel enforces at claim time. Supplying an empty slice is meaningful: the
// channel is served but no estate-touching job kind has been enabled.
func WithClaimableAgentJobKinds(kinds []string) OrchestratorOption {
	return func(orchestrator *Orchestrator) {
		orchestrator.claimableAgentJobKindsConfigured = true
		orchestrator.claimableAgentJobKinds = make(map[string]struct{}, len(kinds))
		for _, kind := range kinds {
			kind = strings.TrimSpace(kind)
			if kind != "" {
				orchestrator.claimableAgentJobKinds[kind] = struct{}{}
			}
		}
	}
}

// WithAgentHeartbeatInterval keeps discovery queue admission aligned with the
// channel's authenticated heartbeat cadence.
func WithAgentHeartbeatInterval(interval time.Duration) OrchestratorOption {
	return func(orchestrator *Orchestrator) {
		if interval > 0 {
			orchestrator.agentHeartbeatInterval = interval
		}
	}
}

// WithTenantDataRewriteOptions wires the mandatory history-generation proof
// walls used by subject erasure. The slice is copied so a caller cannot replace
// production authority callbacks after assembly.
func WithTenantDataRewriteOptions(options ...events.TenantDataRewriteOption) OrchestratorOption {
	copied := append([]events.TenantDataRewriteOption(nil), options...)
	return func(orchestrator *Orchestrator) {
		orchestrator.tenantDataRewrite = copied
	}
}

// NewOrchestrator returns an Orchestrator over the event log, read store, and
// outbox. It builds its own projector so a mutation it records is projected with
// the same logic a rebuild uses.
func NewOrchestrator(log *events.Log, st *store.Store, ob *Outbox, options ...OrchestratorOption) *Orchestrator {
	orch := &Orchestrator{
		log: log, store: st, outbox: ob, proj: projections.New(st, projections.WithCanonicalEventSource(log)),
		durableIdem: NewIdempotency(st), certificateReverifyEvery: certificateHistoryReverifyEvery,
	}
	for _, option := range options {
		if option != nil {
			option(orch)
		}
	}
	return orch
}

// SideEffectPayloadContext is the final outbox boundary for a lifecycle side
// effect: destination and idempotency key have been derived, but the row has not
// been inserted yet. Callers use it to transform sensitive payloads before they
// become durable outbox bytes.
type SideEffectPayloadContext struct {
	TenantID       string
	Destination    string
	IdempotencyKey string
	Payload        []byte
}

// SideEffectPayloadTransform returns the payload bytes to store in outbox.payload.
// The caller context is carried through so tenant-custody transforms can hold the
// same cross-replica fence as the surrounding authenticated mutation.
type SideEffectPayloadTransform func(context.Context, SideEffectPayloadContext) ([]byte, error)

// Transition moves an identity from its current state to "to". It rejects an
// invalid transition with a *TransitionError before any effect. For a valid
// transition it appends the lifecycle event, then in a single tenant-scoped
// transaction updates the identity's status and enqueues any outbox side effect,
// so the external call is recorded with the state change (AN-6).
func (o *Orchestrator) Transition(ctx context.Context, tenantID, identityID string, to State, reason string) error {
	return o.transition(ctx, tenantID, identityID, to, reason, nil, "", "", nil, nil, nil, nil, "")
}

// HandOver ends trstctl's part in a site without touching its certificate. The
// reason records to whom the site went.
func (o *Orchestrator) HandOver(ctx context.Context, tenantID, identityID, reason string) error {
	return o.transition(ctx, tenantID, identityID, StateHandedOver, reason, nil, "", "", nil, nil, nil, nil, "",
		transitionOptions{handOver: true})
}

// TakeBack gives trstctl a handed-over site again, in the state that it can work
// from: renewal and watching go on. The reason records who took it back.
func (o *Orchestrator) TakeBack(ctx context.Context, tenantID, identityID string, to State, reason string) error {
	return o.transition(ctx, tenantID, identityID, to, reason, nil, "", "", nil, nil, nil, nil, "",
		transitionOptions{takeBack: true})
}

// RequireDeploymentReadiness refuses a first deployment whose owner is not
// ready, before anything is queued. The deployed edge is checked again when the
// delivery's receipt records it.
func (o *Orchestrator) RequireDeploymentReadiness(ctx context.Context, tenantID, identityID string) error {
	if o.ownershipAttestationCadence <= 0 {
		return nil
	}
	return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := o.store.ResolveOwnershipReadinessTx(ctx, tx, tenantID, identityID,
			time.Now().UTC(), o.ownershipAttestationCadence)
		return err
	})
}

// TransitionAfterCompletedSideEffect records the lifecycle edge after a trusted
// receiver has already performed and evidenced the edge's external effect. It
// validates the named destination against the lifecycle registry and suppresses
// only that exact outbox enqueue. This is intentionally narrower than a generic
// "no side effect" escape hatch: callers cannot use it on an internal edge or
// claim that one receiver completed another receiver's work.
func (o *Orchestrator) TransitionAfterCompletedSideEffect(ctx context.Context, tenantID, identityID string, to State, reason, completedDestination string) error {
	completedDestination = strings.TrimSpace(completedDestination)
	if completedDestination == "" {
		return errors.New("orchestrator: completed side-effect destination is required")
	}
	return o.transition(ctx, tenantID, identityID, to, reason, nil, "", "", nil, nil, nil, nil, completedDestination)
}

// TransitionAfterVerifiedRollback records that the host restored a signed,
// exact predecessor. The managed certificate remains issued but is no longer
// served. Only the trusted agent-result receiver may use this edge; generic
// lifecycle mutations cannot claim a rollback happened.
func (o *Orchestrator) TransitionAfterVerifiedRollback(ctx context.Context, tenantID, identityID string, expectedVersion ...uint64) error {
	if len(expectedVersion) > 1 {
		return errors.New("orchestrator: multiple rollback lifecycle versions")
	}
	var version *uint64
	if len(expectedVersion) == 1 {
		version = &expectedVersion[0]
	}
	return o.transition(ctx, tenantID, identityID, StateIssued, "pqc_host_predecessor_restored",
		nil, "", "", nil, nil, nil, version, "connector.rollback", transitionOptions{verifiedRollback: true})
}

// TransitionAfterVerifiedPurge records that the enrolled host removed the
// deployed material (B5-3). The certificate remains issued but is served
// nowhere, so the identity reads issued, not deployed. Only the trusted
// agent-result receiver may use this edge, and it queues no rollback: the
// completed effect is the purge itself.
func (o *Orchestrator) TransitionAfterVerifiedPurge(ctx context.Context, tenantID, identityID string) error {
	return o.transition(ctx, tenantID, identityID, StateIssued, "host_material_purged",
		nil, "", "", nil, nil, nil, nil, "endpoint.purge", transitionOptions{verifiedPurge: true})
}

// TransitionWithIdempotency moves an identity like Transition, but binds any
// outbox side effect to the served request's Idempotency-Key. The generic HTTP
// idempotency cache should normally catch a replay before this method is called;
// carrying the same key into the lifecycle event is the second guard that keeps
// async issue/revoke/deploy work from minting twice if the response cache is not
// the layer that observes the retry (CORRECT-001).
func (o *Orchestrator) TransitionWithIdempotency(ctx context.Context, tenantID, identityID string, to State, reason, idempotencyKey string) error {
	return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, "", nil, nil, nil, nil, "")
}

// TransitionWithSubjectCSR is TransitionWithIdempotency for a requested→issued
// transition whose subject key was generated by the caller (epic B1). The CSR
// travels on the transition payload so the issuance dispatcher signs it instead
// of minting a key of its own — the custody difference between "we made your key"
// and "you made your key and we signed for it".
//
// The CSR is public material and is stored as-is. Callers must have parsed and
// validated it first; this method carries it, it does not vouch for it.
func (o *Orchestrator) TransitionWithSubjectCSR(ctx context.Context, tenantID, identityID string, to State, reason, idempotencyKey, csrPEM string, issuance ...*store.OperationApprovalIssuanceBinding) error {
	if len(issuance) > 1 {
		return errors.New("orchestrator: lifecycle transition has multiple issuance bindings")
	}
	var binding *store.OperationApprovalIssuanceBinding
	if len(issuance) == 1 {
		binding = issuance[0]
	}
	if strings.TrimSpace(csrPEM) == "" {
		return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, "", nil, nil, binding, nil, "")
	}
	return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, csrPEM, nil, nil, binding, nil, "")
}

// TransitionWithSubjectCSRAtVersion is the reviewed console path. A nil version
// preserves API compatibility for callers that intentionally did not preview;
// a supplied version is checked while the identity row is locked in the same
// transaction that appends and projects the lifecycle event.
func (o *Orchestrator) TransitionWithSubjectCSRAtVersion(ctx context.Context, tenantID, identityID string, to State, reason, idempotencyKey, csrPEM string, expectedVersion *uint64, issuance ...*store.OperationApprovalIssuanceBinding) error {
	if len(issuance) > 1 {
		return errors.New("orchestrator: lifecycle transition has multiple issuance bindings")
	}
	var binding *store.OperationApprovalIssuanceBinding
	if len(issuance) == 1 {
		binding = issuance[0]
	}
	csrPEM = strings.TrimSpace(csrPEM)
	return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, csrPEM, nil, nil, binding, expectedVersion, "")
}

// TransitionWithSubjectCSRAtIdentitySnapshot additionally pins identity metadata.
// The check occurs in the issuance transaction, after policy evaluation and before
// append. A lifecycle version alone cannot detect connector/attribute edits.
func (o *Orchestrator) TransitionWithSubjectCSRAtIdentitySnapshot(ctx context.Context, tenantID, identityID string, to State, reason, idempotencyKey, csrPEM string, expectedVersion *uint64, reviewed *store.Identity, issuance *store.OperationApprovalIssuanceBinding) error {
	return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, strings.TrimSpace(csrPEM), nil, nil, issuance, expectedVersion, "", transitionOptions{reviewed: []*store.Identity{reviewed}})
}

// RenewReviewedCertificate uses the ordinary policy-authorized lifecycle event.
func (o *Orchestrator) RenewReviewedCertificate(ctx context.Context, tenantID string, identity store.Identity, reason, key string, version *uint64, selection *store.ReviewedCertificateRenewal, approval *store.OperationApprovalUse) error {
	if selection == nil || version == nil || key == "" {
		return ErrStaleLifecyclePreview
	}
	if _, err := selection.EvidenceRef(); err != nil {
		return err
	}
	return o.transition(ctx, tenantID, identity.ID, StateRenewing, reason, nil, key, "", nil, approval, nil, version, "", transitionOptions{reviewed: []*store.Identity{&identity}, selectedRenewal: selection})
}

// TransitionWithSubjectCSRAndApproval is the served dual-control path. The exact
// request/digest authority is embedded in the lifecycle event; its projection
// consumes that authority in the same PostgreSQL transaction as the status and
// external-effect outbox intent.
func (o *Orchestrator) TransitionWithSubjectCSRAndApproval(ctx context.Context, tenantID, identityID string, to State, reason, idempotencyKey, csrPEM string, approval store.OperationApprovalUse) error {
	return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, strings.TrimSpace(csrPEM), nil, &approval, nil, nil, "")
}

// TransitionWithSubjectCSRAndApprovalAtVersion combines dual-control authority
// with the same atomic reviewed-version fence used by non-approval transitions.
func (o *Orchestrator) TransitionWithSubjectCSRAndApprovalAtVersion(ctx context.Context, tenantID, identityID string, to State, reason, idempotencyKey, csrPEM string, approval store.OperationApprovalUse, expectedVersion *uint64, reviewed ...*store.Identity) error {
	return o.transition(ctx, tenantID, identityID, to, reason, nil, idempotencyKey, strings.TrimSpace(csrPEM), nil, &approval, nil, expectedVersion, "", transitionOptions{reviewed: reviewed})
}

// TransitionWithSideEffectPayload moves an identity through the normal lifecycle
// state machine but stores payload as the replayable outbox body for transitions
// that have a side effect. The payload is durable event-log and outbox data; callers
// carrying sensitive bytes must use TransitionWithSideEffectPayloadTransform to seal
// or otherwise transform them before persistence.
func (o *Orchestrator) TransitionWithSideEffectPayload(ctx context.Context, tenantID, identityID string, to State, reason string, payload []byte) error {
	if len(payload) == 0 {
		return o.Transition(ctx, tenantID, identityID, to, reason)
	}
	return o.transition(ctx, tenantID, identityID, to, reason, payload, "", "", nil, nil, nil, nil, "")
}

// TransitionWithSideEffectPayloadTransform is TransitionWithSideEffectPayload with
// a storage-boundary transform. It is used for sensitive side effects whose
// durable event/outbox body must be sealed with AAD that includes the final outbox
// idempotency key.
func (o *Orchestrator) TransitionWithSideEffectPayloadTransform(ctx context.Context, tenantID, identityID string, to State, reason string, payload []byte, transform SideEffectPayloadTransform) error {
	if len(payload) == 0 {
		return o.Transition(ctx, tenantID, identityID, to, reason)
	}
	return o.transition(ctx, tenantID, identityID, to, reason, payload, "", "", transform, nil, nil, nil, "")
}

type transitionOptions struct {
	// handOver admits the edges to handed_over, which the generic mutation does not take.
	handOver bool
	// takeBack admits the edges out of handed_over.
	takeBack        bool
	selectedRenewal *store.ReviewedCertificateRenewal
	reviewed        []*store.Identity
	renewalAttempt  *store.RenewalAttempt
	// undelivered marks a failed renewal whose certificate its destination did not take.
	undelivered      bool
	compromise       *EndpointContainmentRequest
	verifiedRollback bool
	// verifiedPurge is the host's signed statement that the deployed material was
	// removed (B5-3): the identity is issued but served nowhere, and no rollback
	// is queued or claimed.
	verifiedPurge bool
	// verifiedInstallation names the host's verified installation check that
	// lets an issued, requester-installed certificate become deployed. The
	// check is the completed effect: no connector delivery is claimed.
	verifiedInstallation string
}

// FailRenewalAttempt records the exact authenticated job attempt in the durable
// failure warning. SQL recovery must preserve this binding and its first snapshot.
func (o *Orchestrator) FailRenewalAttempt(ctx context.Context, tenantID, identityID, reason string, attempt store.RenewalAttempt) error {
	return o.transition(ctx, tenantID, identityID, StateRenewalFailed, reason, nil, "", "", nil, nil, nil, nil, "", transitionOptions{renewalAttempt: &attempt})
}

// FailRenewalDelivery ends a renewal whose certificate its destination did not take. The words
// stay the same for every attempt, so that a repeated one records the same event; the notice
// takes the destination and the reason from the delivery's receipt.
func (o *Orchestrator) FailRenewalDelivery(ctx context.Context, tenantID, identityID string) error {
	return o.transition(ctx, tenantID, identityID, StateRenewalFailed, "the renewed certificate did not reach its destination; its delivery receipt says why",
		nil, "", "", nil, nil, nil, nil, "", transitionOptions{undelivered: true})
}

func (o *Orchestrator) transition(ctx context.Context, tenantID, identityID string, to State, reason string, sideEffectPayload []byte, idempotencyKey, subjectCSRPEM string, transform SideEffectPayloadTransform, approval *store.OperationApprovalUse, issuance *store.OperationApprovalIssuanceBinding, expectedVersion *uint64, completedDestination string, options ...transitionOptions) error {
	if err := o.applyTransition(ctx, tenantID, identityID, to, reason, sideEffectPayload, idempotencyKey, subjectCSRPEM, transform, approval, issuance, expectedVersion, completedDestination, options...); err != nil {
		return err
	}
	if to == StateRevoked || to == StateRetired {
		// The site has left service by now. An error here must not tell the caller that it has not.
		if err := o.retireUnusedSiteCertificates(ctx, tenantID, identityID); err != nil {
			slog.Default().WarnContext(ctx, "certificates that no host installed stay active for a site that left service; revoke or retire them in the inventory",
				slog.String("tenant_id", tenantID), slog.String("identity_id", identityID), slog.String("error", err.Error()))
		}
	}
	return nil
}

// retireUnusedSiteCertificates supersedes the certificates that were signed for a site
// that has now left service and that no host ever installed. No renewal will follow to
// retire them, so they would stay active beside nothing.
func (o *Orchestrator) retireUnusedSiteCertificates(ctx context.Context, tenantID, identityID string) error {
	ids, err := o.store.UnusedSignedCertificateIDsOfClosedSite(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, id := range ids {
		cert, err := o.store.GetCertificate(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if err := o.SupersedeCertificate(ctx, tenantID, cert.Fingerprint, cert.Serial, "", now); err != nil {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) applyTransition(ctx context.Context, tenantID, identityID string, to State, reason string, sideEffectPayload []byte, idempotencyKey, subjectCSRPEM string, transform SideEffectPayloadTransform, approval *store.OperationApprovalUse, issuance *store.OperationApprovalIssuanceBinding, expectedVersion *uint64, completedDestination string, options ...transitionOptions) error {
	if to == StateRevoked {
		reason = strings.TrimSpace(reason)
		if reason == "" {
			reason = string(crypto.RevocationReasonUnspecified)
		}
		if !crypto.IsRevocationActionReason(reason) {
			return fmt.Errorf("orchestrator: invalid certificate revocation reason %q", reason)
		}
	}
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return admissionErr
	}
	defer releaseTenant()

	if (to == StateRevoked || to == StateRetired) && !o.store.IdentityIssuanceFenceHeld(ctx, tenantID, identityID) {
		return o.store.WithIdentityIssuanceFence(ctx, tenantID, identityID, func(fenced context.Context) error {
			return o.applyTransition(fenced, tenantID, identityID, to, reason, sideEffectPayload, idempotencyKey, subjectCSRPEM, transform, approval, issuance, expectedVersion, completedDestination, options...)
		})
	}
	var option transitionOptions
	if len(options) > 1 {
		return errors.New("orchestrator: multiple transition options")
	}
	if len(options) == 1 {
		option = options[0]
	}
	reviewed := option.reviewed
	compromise := option.compromise
	if len(reviewed) > 1 {
		return errors.New("orchestrator: multiple reviewed identity snapshots")
	}
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if compromise != nil {
		if to != StateRevoked || reason != "keyCompromise" ||
			completedDestination != "" || len(sideEffectPayload) != 0 || transform != nil {
			return errors.New("orchestrator: compound key compromise needs an ordinary revocation side effect")
		}
		if err := validateKeyCompromiseContainment(identityID, idempotencyKey, *compromise); err != nil {
			return err
		}
	}
	subjectCSRPEM = strings.TrimSpace(subjectCSRPEM)
	if approval != nil && issuance != nil {
		return errors.New("orchestrator: lifecycle issuance binding must have one authority source")
	}
	if issuance != nil {
		if _, err := issuance.EvidenceRefs(); err != nil {
			return fmt.Errorf("orchestrator: invalid lifecycle issuance binding: %w", err)
		}
	}
	ident, err := o.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return fmt.Errorf("orchestrator: load identity %s: %w", identityID, err)
	}
	from := State(ident.Status)
	if from == StateRequested && to == StateIssued {
		if err := o.validateIssuanceRequestTransition(ctx, tenantID, identityID, idempotencyKey, subjectCSRPEM); err != nil {
			return err
		}
	}
	if from == StateRequested && to == StateIssued && o.controlPlaneKeygenGuard != nil && completedDestination == "" {
		if err := o.controlPlaneKeygenGuard(ctx, tenantID, ident, subjectCSRPEM); err != nil {
			return err
		}
	}
	if from == StateRequested && to == StateIssued && o.issuanceAdmissionGuard != nil && completedDestination == "" {
		binding := issuance
		if approval != nil {
			binding = approval.Issuance
		}
		if err := o.issuanceAdmissionGuard(ctx, tenantID, ident, subjectCSRPEM, binding); err != nil {
			return err
		}
	}
	if (from == StateDeployed && to == StateIssued) != (option.verifiedRollback || option.verifiedPurge) ||
		(option.verifiedRollback && completedDestination != "connector.rollback") ||
		(option.verifiedPurge && completedDestination != "endpoint.purge") {
		return errors.New("orchestrator: deployed-to-issued requires a verified host rollback or purge")
	}
	if (completedDestination == projections.InstallationCheckCompletedDestination) != (option.verifiedInstallation != "") {
		return errors.New("orchestrator: an installation check completes only the verified-installation edge")
	}
	if option.verifiedInstallation != "" && (from != StateIssued || to != StateDeployed) {
		if from == StateDeployed && to == StateDeployed {
			return nil
		}
		return &TransitionError{IdentityID: identityID, From: from, To: to}
	}
	firstIssuance := from == StateRequested && to == StateIssued && boundDeploymentTargetID(ident) != ""
	if o.ownershipAttestationCadence > 0 &&
		(firstIssuance || o.ownershipLapseStopsRenewal && to == StateRenewing && from != to) {
		// A deployment-bound first issuance ends at the deployed edge, where the
		// ownership-readiness gate below is enforced. By then the external work
		// has happened: a host agent has generated a key, the CA has signed it,
		// and the listener serves it, so a refusal there can only fail the job
		// after the fact. Resolve the same authority now, before any effect is
		// queued, so an unattested owner is refused at the deploy call with the
		// same reason instead of after the host has done the work. A renewal is
		// refused here only when the installation asks for it, and never later.
		if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, resolveErr := o.store.ResolveOwnershipReadinessTx(ctx, tx, tenantID, identityID,
				time.Now().UTC(), o.ownershipAttestationCadence)
			return resolveErr
		}); err != nil {
			return err
		}
	}
	if approval != nil && from == to {
		// DoDurableEffectBound may retry after the target transaction committed but
		// before its HTTP result was cached. The consumed request is not enough by
		// itself: load the one deterministic event and prove its envelope, edge,
		// command body, side effect, and current projected version before returning
		// the original success.
		eventID := approvalExecutionEventID(tenantID, *approval)
		retained, found, loadErr := lifecycleApprovalEventByID(ctx, o.log, eventID)
		if loadErr != nil {
			return loadErr
		}
		if !found {
			return fmt.Errorf("%w: consumed lifecycle approval has no retained target event", store.ErrIdempotencyConflict)
		}
		return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			current, version, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, identityID, true)
			if err != nil {
				return err
			}
			request, err := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, approval.RequestID)
			if err != nil {
				return err
			}
			if request.Status != store.ApprovalStatusConsumed || request.ConsumedEventID != eventID ||
				State(current.Status) != to || version != retained.Sequence || request.Reason != reason {
				return store.ErrApprovalDrifted
			}
			if err := projections.ValidateLifecycleApprovalAttemptEvidence(request.EvidenceRefs, idempotencyKey, subjectCSRPEM); err != nil {
				return err
			}
			if err := validateRetainedLifecycleApprovalEvent(retained, tenantID, identityID, to,
				reason, idempotencyKey, subjectCSRPEM, *approval, compromise); err != nil {
				return err
			}
			return o.store.ConsumeOperationApprovalTx(ctx, tx, tenantID, *approval, eventID, retained.Time)
		})
	}

	evType, ok := EventTypeFor(from, to)
	if option.handOver || option.takeBack {
		evType, ok = transitionEvents[edge{from, to}]
	}
	if option.verifiedRollback || option.verifiedPurge {
		// The deployed -> issued edge is reachable only through a verified host
		// rollback or purge, never through the generic lifecycle mutation.
		evType, ok = transitionEvents[edge{from, to}]
	}
	if from == StateIssued && to == StateRenewing {
		// Only a certificate that is on its host and that no check has found, or one
		// whose delivery failed, may be renewed before it counts as deployed. The
		// first could let the site run out, and a new certificate is how the second
		// reaches its destination once the key of the old one cannot be sent again.
		unconfirmed, err := o.store.ListUnconfirmedInstallations(ctx, tenantID, []string{identityID}, 1)
		if err != nil {
			return err
		}
		undelivered, err := o.store.DeliveryFailedSite(ctx, tenantID, identityID)
		if err != nil {
			return err
		}
		if len(unconfirmed) == 1 || undelivered {
			evType, ok = transitionEvents[edge{from, to}]
		}
	}
	if !ok {
		return &TransitionError{IdentityID: identityID, From: from, To: to}
	}
	if issuance != nil && (from != StateRequested || to != StateIssued) {
		return errors.New("orchestrator: issuance binding is only valid for requested -> issued")
	}
	commandTime := time.Now().UTC()
	terminal := to == StateRevoked || to == StateRetired
	if terminal {
		commandTime = commandTime.Truncate(time.Microsecond)
	}
	var ownershipReadiness *store.OwnershipReadinessEvidence
	// A site that is taken back was installed before it left: nothing is deployed now.
	if o.ownershipAttestationCadence > 0 && to == StateDeployed && from != StateHandedOver {
		if approval != nil || issuance != nil {
			return errors.New("orchestrator: ownership-readiness deployment cannot carry issuance authority")
		}
		resolve := o.store.ResolveOwnershipReadinessTx
		if from == StateRenewing || from == StateRenewalFailed {
			// The certificate was in service before. Its renewal is not refused for
			// an owner record that nobody confirmed in time: that would turn a
			// missed reminder into an outage. The event records the lapse.
			resolve = o.store.ResolveRenewalOwnershipTx
		}
		var evidence store.OwnershipReadinessEvidence
		if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var resolveErr error
			evidence, resolveErr = resolve(ctx, tx, tenantID, identityID, commandTime, o.ownershipAttestationCadence)
			return resolveErr
		}); err != nil {
			return err
		}
		ownershipReadiness = &evidence
	}

	sideEffectDest, hasSideEffect := sideEffectFor(from, to)
	sideEffectCompleted, confirmedBy := completedDestination != "", ""
	if completedDestination != "" {
		purgeCompletes := option.verifiedPurge && completedDestination == "endpoint.purge"
		installationCompletes := option.verifiedInstallation != "" && from == StateIssued && to == StateDeployed &&
			completedDestination == projections.InstallationCheckCompletedDestination
		if !hasSideEffect || (sideEffectDest != completedDestination && !purgeCompletes && !installationCompletes) {
			return fmt.Errorf("orchestrator: completed side effect %q does not satisfy %s -> %s", completedDestination, from, to)
		}
		if installationCompletes {
			// The event says that the check completed the edge, not a connector.
			confirmedBy = completedDestination
		}
	}
	schemaVersion := 0
	if idempotencyKey != "" {
		schemaVersion = projections.LifecycleEventSchemaVersion
	}
	eventID := ""
	sideEffectKey := ""
	if hasSideEffect {
		if terminal {
			// A terminal command stores this ID in its own durable row before the
			// append, where a recovery pass may append it too: it keeps the
			// lookup, so no mint token.
			eventID = uuid.NewString()
		} else {
			// Minted with ctx, which the Append below receives. Nothing but this
			// call knows the ID before then (the outbox row carrying it commits
			// with the event), and a transaction retry that appends the ID again
			// finds the mint already claimed and looks it up.
			ctx, eventID = events.MintEventID(ctx)
		}
		sideEffectKey = transitionOutboxIdempotencyKey(eventID, idempotencyKey)
		schemaVersion = projections.LifecycleSideEffectEventSchemaVersion
	}
	var coveredBy *store.ApprovalCover
	if approval != nil && from == StateRequested && to == StateIssued {
		if coveredBy, err = o.store.SigningCover(ctx, tenantID, approval.RequestID); err != nil {
			return err
		}
	}
	basePayload := transitionPayload{ApprovalCoveredBy: coveredBy, SelectedRenewal: option.selectedRenewal, IdentityID: identityID, From: from, To: to, Reason: reason, IdempotencyKey: idempotencyKey, SubjectCSRPEM: subjectCSRPEM, Approval: approval, Issuance: issuance, OwnershipReadiness: ownershipReadiness}
	terminalRequestBinding := ""
	if terminal {
		boundRequest, err := json.Marshal(struct {
			TenantID, CompletedDestination string
			Payload                        transitionPayload
			Compromise                     *EndpointContainmentRequest
			SideEffectPayload              []byte
			ExpectedVersion                *uint64
		}{tenantID, completedDestination, basePayload, compromise, sideEffectPayload, expectedVersion})
		if err != nil {
			return err
		}
		terminalRequestBinding = crypto.SHA256Hex(boundRequest)
	}
	if approval != nil {
		schemaVersion = projections.LifecycleApprovalEventSchemaVersion
		eventID = approvalExecutionEventID(tenantID, *approval)
		if hasSideEffect {
			sideEffectKey = transitionOutboxIdempotencyKey(eventID, idempotencyKey)
		}
	}
	if issuance != nil {
		schemaVersion = projections.LifecycleIssuanceEventSchemaVersion
	}
	if ownershipReadiness != nil {
		schemaVersion = projections.LifecycleOwnershipReadinessEventSchemaVersion
	}
	if option.selectedRenewal != nil {
		schemaVersion = projections.LifecycleSelectedRenewalEventSchemaVersion
	}
	if sideEffectCompleted {
		schemaVersion = projections.LifecycleCompletedSideEffectEventSchemaVersion
	}
	if compromise != nil {
		if !hasSideEffect || sideEffectDest != "revocation.publish" {
			return errors.New("orchestrator: compound key compromise has no CA publication intent")
		}
		// The containment names its outbox row by the tenant's reference, which is
		// its own envelope version (C0543): an older binary stops on it.
		schemaVersion = projections.LifecycleKeyCompromiseRefEventSchemaVersion
		if approval == nil {
			eventID = keyCompromiseEventID(tenantID, identityID, idempotencyKey)
		}
		sideEffectKey = transitionOutboxIdempotencyKey(eventID, idempotencyKey)
	}
	if terminal && eventID == "" {
		eventID = uuid.NewString()
	}
	// Classify the claim demand from the RAW side-effect payload, before any
	// sealing transform makes it opaque (epic A3). The classifier is injected by
	// the composition root because vantage is the connector registry's census,
	// and the orchestrator must not import the registry.
	requiredAgentRole := ""
	if hasSideEffect && !sideEffectCompleted && o.effectRole != nil {
		requiredAgentRole = o.effectRole(ctx, tenantID, sideEffectDest, sideEffectPayload)
	}
	requiredAgentID := ""
	if requiredAgentRole == "host" {
		var route struct {
			Connector string          `json:"connector"`
			Config    json.RawMessage `json:"target_config"`
		}
		if err := json.Unmarshal(sideEffectPayload, &route); err != nil {
			return err
		}
		var err error
		requiredAgentID, err = o.store.ValidateHostTargetAssignment(ctx, tenantID, route.Connector, route.Config)
		if err != nil {
			return err
		}
		// Unknown extension families still need an exact host when their census
		// declares host execution; a missing ID remains unclaimable.
		if requiredAgentID == "" {
			requiredAgentID, err = connector.TargetHostAgentID(route.Config)
			if err != nil {
				return err
			}
		}
	}
	payload, err := json.Marshal(basePayload)
	if err != nil {
		return err
	}
	outboxPayload := payload
	if len(sideEffectPayload) > 0 {
		outboxPayload = sideEffectPayload
	}
	if hasSideEffect && !sideEffectCompleted && len(sideEffectPayload) > 0 && transform != nil {
		outboxPayload, err = transform(ctx, SideEffectPayloadContext{
			TenantID:       tenantID,
			Destination:    sideEffectDest,
			IdempotencyKey: sideEffectKey,
			Payload:        outboxPayload,
		})
		if err != nil {
			return err
		}
	}
	if hasSideEffect {
		replayPayload := append([]byte(nil), outboxPayload...)
		if sideEffectCompleted || approval != nil || issuance != nil || compromise != nil || option.selectedRenewal != nil || (ownershipReadiness != nil && len(sideEffectPayload) == 0) {
			// V4 approval, v5 issuance, and v6 ownership-readiness events have one command body, not an
			// opaque base64 copy inside themselves. An ownership-ready transition
			// with an EXPLICIT side-effect body is different: its transformed body
			// may be a tenant-sealed credential that cannot be reconstructed from
			// the outer ownership metadata, so v6 retains that exact replay body.
			// Warm enqueue and boot reconciliation derive only the ordinary body by
			// removing this SideEffect object from the canonical event.
			replayPayload = nil
		}
		basePayload.SideEffect = &transitionSideEffect{
			Destination:       sideEffectDest,
			IdempotencyKey:    sideEffectKey,
			Payload:           replayPayload,
			RequiredAgentRole: requiredAgentRole,
			RequiredAgentID:   requiredAgentID,
			Completed:         sideEffectCompleted,
			ConfirmedBy:       confirmedBy,
		}
		payload, err = json.Marshal(basePayload)
		if err != nil {
			return err
		}
	}

	var terminalApprovalErr error
	apply := func(ctx context.Context) error {
		return o.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			eventTime := commandTime
			if to == StateIssued {
				if err := o.validateEndpointReplacementIssuanceTx(ctx, tx, tenantID, ident); err != nil {
					return err
				}
			}
			locked, version, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, identityID, true)
			if err != nil {
				return err
			}
			if from == StateRequested && to == StateIssued {
				// A preview or a different idempotency key cannot authorize
				// using another rule after the initial request was approved.
				binding := issuance
				if approval != nil {
					binding = approval.Issuance
				}
				if err := ValidatePreparedIssuanceProfile(locked, binding); err != nil {
					return err
				}
			}
			// Resolve a prepared deployment against the current target before
			// appending its durable intent. Deletion takes this same row lock.
			// Replay of an existing event follows the reconciliation path.
			if hasSideEffect && !sideEffectCompleted && sideEffectDest == "connector.deploy" {
				lane := ConnectorDeployEffectLane(identityID, outboxPayload)
				if id, bound := strings.CutPrefix(lane, store.ConnectorTargetLanePrefix); bound {
					if err := o.store.LockTargetBindingTx(ctx, tx, tenantID, id); err != nil {
						return fmt.Errorf("orchestrator: confirm deployment target: %w", err)
					}
				}
			}
			if option.selectedRenewal != nil {
				if err := o.store.ValidateSelectedRenewalTx(ctx, tx, tenantID, locked, *option.selectedRenewal); err != nil {
					return err
				}
			}
			if option.verifiedInstallation != "" && State(locked.Status) == from {
				if err := o.validateInstallationProofTx(ctx, tx, tenantID, locked, option.verifiedInstallation); err != nil {
					return err
				}
			}
			if compromise == nil && KeyCompromiseNeedsContainment(locked, to, reason) {
				return ErrKeyCompromiseContainmentRequired
			}
			if expectedVersion != nil && version != *expectedVersion {
				return ErrStaleLifecyclePreview
			}
			if len(reviewed) == 1 && reviewed[0] != nil {
				same, err := sameIdentitySnapshot(locked, *reviewed[0])
				if err != nil {
					return err
				}
				if !same {
					return ErrStaleLifecyclePreview
				}
			}
			if to == StateRenewing {
				// A36 heal: retrying a failed renewal ends the host renewal job
				// that failed and that no agent holds, so one stuck behind a
				// certificate authority result that can never arrive does not
				// block the retry; the next job names it for its agent.
				if State(locked.Status) == StateRenewalFailed {
					if _, err := o.store.SupersedeFailedHostRenewalTx(ctx, tx, tenantID, identityID, commandTime); err != nil {
						return err
					}
				}
				work, err := o.store.IdentityRenewalWorkTx(ctx, tx, tenantID, identityID, time.Now())
				if err != nil {
					return err
				}
				if work.Pending {
					return RenewalWorkPending(work)
				}
				replacement, err := o.store.ActiveEndpointReplacementTx(ctx, tx, tenantID, identityID)
				if err != nil {
					return err
				}
				if replacement != "" {
					return fmt.Errorf("%w: identity has active replacement %s; complete or revoke that replacement before renewing the original", store.ErrIdentityEnrollmentConflict, replacement)
				}
				var binding struct {
					TargetID      string `json:"deployment_target_id"`
					PredecessorID string `json:"endpoint_replaces_identity_id"`
				}
				if len(locked.Attributes) != 0 {
					if err := json.Unmarshal(locked.Attributes, &binding); err != nil {
						return fmt.Errorf("%w: invalid deployment binding: %v", store.ErrIdentityEnrollmentConflict, err)
					}
				}
				if binding.TargetID != "" {
					if err := o.store.LockTargetBindingTx(ctx, tx, tenantID, binding.TargetID); errors.Is(err, pgx.ErrNoRows) {
						return fmt.Errorf("%w: its destination %s no longer exists; bind it to a destination or retire it", store.ErrIdentityEnrollmentConflict, binding.TargetID)
					} else if err != nil {
						return err
					}
					conflicts, err := o.store.ConflictingTargetBindingsTx(ctx, tx, tenantID, binding.TargetID, identityID, binding.PredecessorID, false)
					if err != nil {
						return err
					}
					if len(conflicts) != 0 {
						return fmt.Errorf("%w: deployment target %s has competing active identity %s; retire or move it before renewal", store.ErrIdentityEnrollmentConflict, binding.TargetID, conflicts[0])
					}
				}
			}
			if State(locked.Status) != from {
				if approval != nil {
					return store.ErrApprovalDrifted
				}
				return &TransitionError{IdentityID: identityID, From: State(locked.Status), To: to}
			}
			if !terminal {
				// A revoke or retire claim can commit independently of this
				// transaction. Read its receipt in a fresh snapshot, even if
				// the producer holds the last request connection.
				if _, _, found, err := o.store.IdentityTerminalState(store.WithBookkeepingPool(ctx), tenantID, identityID); err != nil {
					return err
				} else if found {
					return fmt.Errorf("%w: identity has terminal authority", store.ErrIdempotencyConflict)
				}
			}
			if approval != nil {
				if approval.ResourceKind != "identity" || approval.ResourceID != identityID ||
					approval.FromState != string(from) || approval.ToState != string(to) ||
					approval.TargetVersion != version {
					return store.ErrApprovalDrifted
				}
				authority, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, *approval, eventTime)
				if err != nil {
					return err
				}
				if authority.Reason != reason {
					return store.ErrApprovalDrifted
				}
				if approval.EvidenceRefs == nil || approval.Reason != authority.Reason ||
					!sameApprovalEvidence(approval.EvidenceRefs, authority.EvidenceRefs) {
					return store.ErrApprovalDrifted
				}
				if err := projections.ValidateLifecycleApprovalAttemptEvidence(authority.EvidenceRefs, idempotencyKey, subjectCSRPEM); err != nil {
					return err
				}
				if approval.Issuance != nil {
					if to != StateIssued || approval.Action != "issue" {
						return store.ErrApprovalDrifted
					}
					// A244: the destination and issuer the approval was asked for,
					// read from its evidence refs, must still be the identity's.
					if bound, boundErr := store.OperationApprovalUseFromRequest(authority); boundErr == nil && bound.Issuance != nil {
						if err := o.store.ValidateIdentityDestinationApprovalBindingTx(ctx, tx, tenantID, identityID, *bound.Issuance); err != nil {
							if errors.Is(err, store.ErrApprovalDrifted) {
								if statusErr := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, authority,
									store.ApprovalStatusSuperseded, "", eventTime); statusErr != nil {
									return statusErr
								}
								terminalApprovalErr = store.ErrApprovalDrifted
								return nil
							}
							return err
						}
					}
					if approval.Issuance.ProfileID != "" {
						if err := o.store.ValidateActiveProfileApprovalBindingTx(ctx, tx, tenantID, *approval.Issuance); err != nil {
							if errors.Is(err, store.ErrApprovalDrifted) {
								if statusErr := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, authority,
									store.ApprovalStatusSuperseded, "", eventTime); statusErr != nil {
									return statusErr
								}
								terminalApprovalErr = store.ErrApprovalDrifted
								return nil
							}
							return err
						}
					}
				}
			}
			if issuance != nil && issuance.ProfileID != "" {
				if err := o.store.ValidateActiveProfileApprovalBindingTx(ctx, tx, tenantID, *issuance); err != nil {
					return err
				}
			}
			if ownershipReadiness != nil {
				// The first resolution supplied the immutable event bytes. Repeat it
				// under the final identity/owner locks before append: if an owner edit
				// won the gap, refuse without publishing a permanently unprojectable
				// event. The projector validates once more in this same transaction.
				if err := o.store.ValidateOwnershipReadinessEvidenceTx(ctx, tx, tenantID, *ownershipReadiness); err != nil {
					return err
				}
			}
			if from == StateRenewing && to == StateRenewalFailed {
				// Bind routing to the identity under the same lock as its state
				// change. A SQL rollback followed by retry retains this event ID.
				// Caller-supplied diagnostics are never the alert body.
				eventID = renewalFailureEventID(tenantID, identityID, version)
				basePayload.SideEffect.IdempotencyKey = transitionOutboxIdempotencyKey(eventID, idempotencyKey)
				evidence, err := o.store.RenewalFailureContextTx(ctx, tx, locked)
				if err != nil {
					return err
				}
				if option.renewalAttempt != nil {
					execution, err := o.store.RenewalFailureExecutionTx(ctx, tx, locked, *option.renewalAttempt)
					if err != nil {
						return err
					}
					evidence.RotationRunID = execution.RotationRunID
					evidence.RenewalJobID = execution.RenewalJobID
					evidence.RenewalAttempt = execution.RenewalAttempt
					evidence.Cause = execution.Cause
				}
				if option.undelivered {
					if err := o.store.UndeliveredRenewalTx(ctx, tx, tenantID, identityID, &evidence); err != nil {
						return err
					}
				}
				alertBody, err := renewalFailureNotification(locked, eventID, evidence)
				if err != nil {
					return err
				}
				if evidence.RenewalJobID != 0 {
					// Only a failure whose alert names a host job changes shape: its
					// reference is its own envelope version, so an older binary stops
					// on it instead of reading the reference as an outbox row.
					schemaVersion = projections.LifecycleRenewalFailureRefEventSchemaVersion
				}
				basePayload.SideEffect.Payload = alertBody
				basePayload.SideEffect.RequiredAgentRole = ""
				basePayload.SideEffect.RequiredAgentID = ""
				payload, err = json.Marshal(basePayload)
				if err != nil {
					return err
				}
			}
			if compromise != nil {
				var revision, connectorType, name string
				var targetConfig []byte
				if err := tx.QueryRow(ctx,
					`SELECT revision_id, type, name, config FROM deployment_targets
					  WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, compromise.TargetID).
					Scan(&revision, &connectorType, &name, &targetConfig); err != nil {
					return err
				}
				if revision != compromise.TargetRevision || connectorType != compromise.Connector ||
					name != compromise.Target {
					return ErrStaleLifecyclePreview
				}
				agentID, err := connector.TargetHostAgentID(targetConfig)
				if err != nil || agentID != compromise.RequiredAgentID {
					return ErrStaleLifecyclePreview
				}
				owned, err := o.store.IdentityOwnsCertificateFingerprintTx(ctx, tx, tenantID,
					identityID, compromise.ExpectedFingerprint)
				if err != nil {
					return err
				}
				if !owned {
					return ErrStaleLifecyclePreview
				}
				retained, found, err := o.log.EventByID(ctx, eventID)
				if err != nil {
					return err
				}
				var reservedID int64
				if pending, pendingErr := o.store.IdentityTerminalCommandByIdentity(ctx, tenantID, identityID); pendingErr == nil && pending.Status == "pending" {
					if pending.RequestBinding != terminalRequestBinding {
						return store.ErrIdempotencyConflict
					}
					var prior transitionPayload
					if err := json.Unmarshal(pending.Event.Data, &prior); err != nil || prior.CompromiseContainment == nil {
						return store.ErrIdempotencyConflict
					}
					// The pending event may be in either shape (C0543).
					pendingRow, rowOK := prior.CompromiseContainment.outboxRow(tenantID)
					if !rowOK {
						return store.ErrIdempotencyConflict
					}
					reservedID = pendingRow
				} else if pendingErr != nil && !store.IsNotFound(pendingErr) {
					return pendingErr
				}
				if found {
					if retained.TenantID != tenantID || retained.Type != evType ||
						!sameLifecycleSchemaVersion(retained.SchemaVersion, schemaVersion) {
						return store.ErrIdempotencyConflict
					}
					var prior transitionPayload
					if err := json.Unmarshal(retained.Data, &prior); err != nil {
						return err
					}
					if prior.CompromiseContainment == nil {
						return store.ErrIdempotencyConflict
					}
					retainedRow, rowOK := prior.CompromiseContainment.outboxRow(tenantID)
					if !rowOK {
						return store.ErrIdempotencyConflict
					}
					if reservedID != 0 && reservedID != retainedRow {
						return store.ErrIdempotencyConflict
					}
					reservedID = retainedRow
				}
				command, err := json.Marshal(compromise)
				if err != nil {
					return err
				}
				hostKey := keyCompromiseContainmentKey(identityID, idempotencyKey)
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					ReservedID: reservedID, TenantID: tenantID,
					Destination:    DestinationEndpointContainment,
					IdempotencyKey: hostKey, Payload: command,
					EffectLane:        ConnectorTargetEffectLane(compromise.TargetID),
					RequiredAgentRole: "host", RequiredAgentID: compromise.RequiredAgentID,
				})
				if err != nil {
					return err
				}
				if !inserted && !found {
					return store.ErrIdempotencyConflict
				}
				var outboxID int64
				if err := tx.QueryRow(ctx,
					`SELECT id FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2 FOR UPDATE`,
					tenantID, hostKey).Scan(&outboxID); err != nil {
					return err
				}
				if reservedID != 0 && outboxID != reservedID {
					return store.ErrIdempotencyConflict
				}
				requested := newEndpointContainmentRequestedV2(tenantID, *compromise, outboxID,
					endpointContainmentReceiptID(tenantID, compromise.TargetID, idempotencyKey))
				basePayload.CompromiseContainment = &requested
				payload, err = json.Marshal(basePayload)
				if err != nil {
					return err
				}
			}
			if terminal {
				if schemaVersion == 0 {
					schemaVersion = events.DefaultSchemaVersion
				}
				first, err := o.store.ClaimIdentityTerminalCommand(ctx, store.IdentityTerminalCommand{
					IdentityID: identityID, RequestBinding: terminalRequestBinding, TargetState: string(to),
					Event: events.Event{ID: eventID, Type: evType, TenantID: tenantID,
						Time: eventTime, SchemaVersion: schemaVersion, Data: payload},
				})
				if err != nil {
					return err
				}
				eventID, eventTime, schemaVersion, payload = first.Event.ID, first.Event.Time,
					first.Event.SchemaVersion, first.Event.Data
			}
			ev, err := o.log.Append(ctx, events.Event{ID: eventID, Type: evType, TenantID: tenantID, Time: eventTime, SchemaVersion: schemaVersion, Data: payload})
			if err != nil {
				return err
			}
			expectedSchemaVersion := schemaVersion
			if expectedSchemaVersion == 0 {
				expectedSchemaVersion = events.DefaultSchemaVersion
			}
			payloadMatches := bytes.Equal(ev.Data, payload)
			if !payloadMatches && compromise != nil {
				// A retained event an older replica wrote names the containment
				// outbox row by its raw ID (C0543); same event, other shape.
				payloadMatches = projections.SameOutboxEventBytes(tenantID, ev.Data, payload, "compromise_containment.outbox_id")
			}
			if !payloadMatches && from == StateRenewing && to == StateRenewalFailed {
				payloadMatches = sameRenewalFailureWithRetainedAlert(payload, ev.Data, tenantID, identityID, eventID)
			}
			if (eventID != "" && ev.ID != eventID) || ev.Type != evType || ev.TenantID != tenantID ||
				!sameLifecycleSchemaVersion(ev.SchemaVersion, expectedSchemaVersion) || !payloadMatches {
				return fmt.Errorf("%w: canonical lifecycle event differs", store.ErrIdempotencyConflict)
			}
			var canonical transitionPayload
			if err := json.Unmarshal(ev.Data, &canonical); err != nil {
				return fmt.Errorf("orchestrator: decode canonical lifecycle event: %w", err)
			}
			// Project the status change through the projector (the sole read-model
			// writer, AN-2) in the same transaction as the outbox enqueue (AN-6).
			if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
				return err
			}
			if canonical.To == StateRevoked && canonical.Reason == "keyCompromise" {
				if err := o.recordCompromisedSubjectKeysTx(ctx, tx, tenantID, identityID, ev.Time); err != nil {
					return err
				}
			}
			if hasSideEffect && !sideEffectCompleted {
				canonicalKey, canonicalPayload, err := lifecycleOutboxIntentFromEvent(ev, canonical, sideEffectDest)
				if err != nil {
					return err
				}
				// Enqueue the side effect idempotently (SPINE-011): legacy/internal
				// transitions key by event ID, while served lifecycle requests key by
				// their Idempotency-Key so a replay cannot enqueue a second async effect.
				// If a prior attempt already enqueued the effect, EnqueueIfAbsent is a
				// no-op, so the inline path and boot reconciliation cannot both enqueue it.
				if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					TenantID:          tenantID,
					Destination:       sideEffectDest,
					IdempotencyKey:    canonicalKey,
					Payload:           canonicalPayload,
					EffectLane:        lifecycleEffectLane(sideEffectDest, identityID, canonicalPayload),
					RequiredAgentRole: canonical.SideEffect.RequiredAgentRole,
					RequiredAgentID:   canonical.SideEffect.RequiredAgentID,
				}); err != nil {
					return err
				}
			}
			return nil
		})
	}
	profileBound := approval != nil && approval.Issuance != nil && approval.Issuance.ProfileID != ""
	profileBound = profileBound || issuance != nil && issuance.ProfileID != ""
	if profileBound || ownershipReadiness != nil || option.selectedRenewal != nil {
		// Profile writes already use this cross-replica lock. Taking it around
		// validation+append makes event order agree with the active profile or
		// ownership revision we observed. Either the authority update wins and this
		// command drifts, or this lifecycle event commits before the later update.
		err := o.store.WithProjectionLock(ctx, apply)
		if err == nil && terminalApprovalErr != nil {
			return terminalApprovalErr
		}
		return err
	}
	err = apply(ctx)
	if err == nil && terminalApprovalErr != nil {
		return terminalApprovalErr
	}
	return err
}

func sameApprovalEvidence(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func approvalExecutionEventID(tenantID string, approval store.OperationApprovalUse) string {
	return projections.LifecycleApprovalEventID(tenantID, approval)
}

func lifecycleApprovalEventByID(ctx context.Context, log *events.Log, eventID string) (events.Event, bool, error) {
	if log == nil || eventID == "" {
		return events.Event{}, false, errors.New("orchestrator: lifecycle approval event lookup is incomplete")
	}
	found, ok, err := log.EventByID(ctx, eventID)
	if err != nil {
		return events.Event{}, false, err
	}
	return found, ok, nil
}

func validateRetainedLifecycleApprovalEvent(
	event events.Event,
	tenantID, identityID string,
	to State,
	reason, idempotencyKey, subjectCSRPEM string,
	approval store.OperationApprovalUse,
	compromise ...*EndpointContainmentRequest,
) error {
	expectedType, ok := EventTypeFor(State(approval.FromState), State(approval.ToState))
	if !ok || State(approval.ToState) != to || event.ID != approvalExecutionEventID(tenantID, approval) ||
		event.Type != expectedType || event.TenantID != tenantID ||
		(event.SchemaVersion != projections.LifecycleApprovalEventSchemaVersion && event.SchemaVersion != projections.LifecycleSelectedRenewalEventSchemaVersion &&
			!projections.IsKeyCompromiseLifecycleVersion(event.SchemaVersion)) || event.Sequence == 0 {
		return store.ErrApprovalDrifted
	}
	if err := projections.ValidateLifecycleApprovalEvent(event); err != nil {
		return err
	}
	var payload transitionPayload
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		return fmt.Errorf("orchestrator: decode retained lifecycle approval event: %w", err)
	}
	if payload.IdentityID != identityID || payload.From != State(approval.FromState) || payload.To != to ||
		payload.Reason != reason || payload.IdempotencyKey != strings.TrimSpace(idempotencyKey) ||
		payload.SubjectCSRPEM != strings.TrimSpace(subjectCSRPEM) || payload.Approval == nil {
		return store.ErrApprovalDrifted
	}
	wantApproval, err := json.Marshal(approval)
	if err != nil {
		return err
	}
	gotApproval, err := json.Marshal(payload.Approval)
	if err != nil {
		return err
	}
	if !bytes.Equal(gotApproval, wantApproval) {
		return store.ErrApprovalDrifted
	}
	if len(compromise) == 1 && compromise[0] != nil {
		if !projections.IsKeyCompromiseLifecycleVersion(event.SchemaVersion) ||
			payload.CompromiseContainment == nil || payload.CompromiseContainment.request() != *compromise[0] {
			return store.ErrApprovalDrifted
		}
	} else if payload.CompromiseContainment != nil {
		return store.ErrApprovalDrifted
	}
	return nil
}

func transitionOutboxIdempotencyKey(eventID, requestKey string) string {
	requestKey = strings.TrimSpace(requestKey)
	if requestKey == "" {
		return eventID
	}
	return "transition:" + requestKey
}

// rewriteLifecycleOutboxFromCanonicalHistory keeps executable lifecycle commands,
// approval notifications, and CA horizon alerts in the same privacy generation
// as their source events. It first validates and collects the complete tenant history, then
// changes PostgreSQL, so malformed or colliding history cannot produce a partial
// rewrite. The historical name is retained because lifecycle commands were the
// first consumer of this privacy fence.
func (o *Orchestrator) rewriteLifecycleOutboxFromCanonicalHistory(ctx context.Context, tenantID string) error {
	if o.outbox == nil {
		return errors.New("orchestrator: lifecycle outbox rewrite is not configured")
	}
	entries := make(map[string]Entry)
	addEntry := func(key string, candidate Entry) error {
		if prior, exists := entries[key]; exists {
			if prior.Destination != candidate.Destination ||
				effectiveOutboxLane(prior.Destination, prior.EffectLane) != effectiveOutboxLane(candidate.Destination, candidate.EffectLane) ||
				prior.RequiredAgentRole != candidate.RequiredAgentRole || prior.RequiredAgentID != candidate.RequiredAgentID ||
				!bytes.Equal(prior.Payload, candidate.Payload) {
				return fmt.Errorf("%w: rewritten history reuses receiver key %q", store.ErrIdempotencyConflict, key)
			}
			return nil
		}
		entries[key] = candidate
		return nil
	}
	err := o.log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.TenantID != tenantID {
			return nil
		}
		if ev.Type == projections.EventCAAuthorityHorizonAlerted &&
			ev.SchemaVersion == projections.CAAuthorityHorizonAlertEventSchemaVersion {
			entry, err := caHorizonOutboxEntry(ev)
			if err != nil {
				return err
			}
			return addEntry(entry.IdempotencyKey, entry)
		}
		if ev.Type == projections.EventApprovalRequested {
			request, err := operationApprovalRequestFromEvent(ev)
			if err != nil {
				return err
			}
			entry, err := approvalRequestOutboxEntry(tenantID, request)
			if err != nil {
				return err
			}
			return addEntry(entry.IdempotencyKey, entry)
		}
		if !isLifecycleTransition(ev.Type) {
			return nil
		}
		if err := projections.ValidateSchemaVersion(ev); err != nil {
			return err
		}
		if err := projections.ValidateLifecycleApprovalEvent(ev); err != nil {
			return err
		}
		var payload transitionPayload
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("orchestrator: privacy decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
		}
		// A completed side effect records a remote action that already happened.
		// It has no executable outbox command to rewrite or re-create.
		if payload.SideEffect != nil && payload.SideEffect.Completed {
			return nil
		}
		destination, ok := retainedLifecycleSideEffectFor(payload)
		if !ok {
			return nil
		}
		key, command, err := lifecycleOutboxIntentFromEvent(ev, payload, destination)
		if err != nil {
			return err
		}
		requiredAgentRole, requiredAgentID := "", ""
		if payload.SideEffect != nil {
			requiredAgentRole = payload.SideEffect.RequiredAgentRole
			requiredAgentID = payload.SideEffect.RequiredAgentID
		}
		candidate := Entry{
			TenantID: tenantID, Destination: destination, IdempotencyKey: key,
			Payload: command, EffectLane: lifecycleEffectLane(destination, payload.IdentityID, command),
			RequiredAgentRole: requiredAgentRole,
			RequiredAgentID:   requiredAgentID,
		}
		if err := addEntry(key, candidate); err != nil {
			return err
		}
		if payload.CompromiseContainment != nil {
			c := payload.CompromiseContainment
			command, err := json.Marshal(c.request())
			if err != nil {
				return err
			}
			hostKey := keyCompromiseContainmentKey(payload.IdentityID, payload.IdempotencyKey)
			reservedRow, rowOK := c.outboxRow(tenantID)
			if !rowOK {
				return fmt.Errorf("orchestrator: key compromise containment names no outbox row for this tenant")
			}
			return addEntry(hostKey, Entry{
				ReservedID: reservedRow, TenantID: tenantID,
				Destination: DestinationEndpointContainment, IdempotencyKey: hostKey,
				Payload: command, EffectLane: ConnectorTargetEffectLane(c.TargetID),
				RequiredAgentRole: "host", RequiredAgentID: c.RequiredAgentID,
			})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("orchestrator: collect canonical lifecycle outbox: %w", err)
	}

	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, key := range keys {
			if _, err := o.outbox.rewriteCanonicalIfPresent(ctx, tx, entries[key]); err != nil {
				return fmt.Errorf("rewrite lifecycle outbox %q: %w", key, err)
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("orchestrator: rewrite lifecycle outbox transaction: %w", err)
	}
	return nil
}

// ReconcileOutbox heals the narrow crash window between an event append and the
// transaction that projects it and enqueues its side effect (SPINE-011). Transition
// appends the lifecycle event first (durable, the source of truth — AN-2), then in a
// SEPARATE transaction projects the status change and enqueues the outbox effect
// (AN-6). If the process dies in that gap, the event survives but the effect was
// never enqueued — a transition recorded but never acted on.
//
// This pass makes the side effect log-derivable: it resumes from the persisted
// reconciliation checkpoint and, for each lifecycle transition that carries a
// side effect, enqueues that effect idempotently. Legacy v1 events key by event
// ID, v2 served events key by the request Idempotency-Key, and v3 events carry
// the exact replayable side-effect payload plus the event-derived outbox key
// (EnqueueIfAbsent). An effect that already landed (the common case) is left
// untouched; one lost to a crash is re-created exactly once. After each event's
// effect has been checked, the checkpoint advances so later boots scan only the
// unreconciled tail. It is meant to run on boot (after the projection catch-up)
// and is safe to run repeatedly. It returns how many missing effects it healed.
//
// It does not re-drive the projection itself — that is the projector's job (the boot
// catch-up and the tailing worker), and a re-driven transition is in any case
// rejected by the state machine. This pass is strictly about the AN-6 side-effect
// durability edge.
func (o *Orchestrator) ReconcileOutbox(ctx context.Context, log *events.Log) (int, error) {
	healed := 0
	from, err := o.store.OutboxReconciliationCheckpoint(ctx)
	if err != nil {
		return 0, err
	}
	feedBatches := o.newFeedRebuild(log)
	err = log.Replay(ctx, from+1, func(ev events.Event) (reconcileErr error) {
		if events.IsLegacyProviderGlobalAudit(ev) {
			// This retained audit event has no core outbox intent and its old
			// textual partition cannot enter a tenant service fence. Keep the
			// immutable event for Provider activity and advance only our cursor.
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		ctx, releaseTenant, obsolete, err := o.beginTenantOutboxRecovery(ctx, ev)
		if err != nil {
			return err
		}
		defer releaseTenant()
		if obsolete {
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		healedBefore := healed
		defer func() {
			if reconcileErr == nil {
				return
			}
			var conflict *OutboxCommandConflictError
			if !errors.As(reconcileErr, &conflict) {
				return
			}
			// Any inserts attempted for a multi-command event shared the failed
			// tenant transaction and rolled back. Keep the return count honest and
			// quarantine the whole immutable event instead of partly executing it.
			healed = healedBefore
			reconcileErr = o.quarantineOutboxReconciliationConflict(ctx, log, ev, conflict)
		}()
		if ev.Type == EventEndpointContainmentRequested && requestSchemaVersionOK(ev.SchemaVersion, endpointContainmentRequestSchemaVersion, projections.EndpointContainmentRequestedRefSchemaVersion) {
			var requested endpointContainmentRequestedV2
			if err := json.Unmarshal(ev.Data, &requested); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode containment request (seq %d): %w", ev.Sequence, err)
			}
			requestedRow, requestedRowOK := requested.outboxRowAt(ev.TenantID, ev.SchemaVersion)
			if !requestedRowOK || requested.ReceiptID == "" || requested.IdempotencyKey == "" ||
				requested.TargetID == "" || requested.TargetRevision == "" || requested.IdentityID == "" ||
				requested.RequiredAgentID == "" || requested.Connector == "" || requested.Target == "" ||
				endpointContainmentEventID(ev.TenantID, requested.TargetID, requested.IdempotencyKey) != ev.ID ||
				endpointContainmentReceiptID(ev.TenantID, requested.TargetID, requested.IdempotencyKey) != requested.ReceiptID {
				return fmt.Errorf("orchestrator: reconcile containment request (seq %d): retained authority is incomplete", ev.Sequence)
			}
			command, err := json.Marshal(requested.request())
			if err != nil {
				return err
			}
			key := "endpoint-contain:" + requested.TargetID + ":" + requested.IdempotencyKey
			var restored bool
			// WithTenantEvent binds the receipt append (when the retained
			// receipt is missing) to this transaction, so the served log stages
			// its projection here instead of on a second session.
			if err := o.store.WithTenantEvent(ctx, ev.TenantID, func(ctx context.Context, tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					ReservedID: requestedRow, TenantID: ev.TenantID,
					Destination: DestinationEndpointContainment, IdempotencyKey: key,
					Payload: command, EffectLane: ConnectorTargetEffectLane(requested.TargetID),
					RequiredAgentRole: "host", RequiredAgentID: requested.RequiredAgentID,
				})
				if err != nil {
					return err
				}
				restored = inserted
				_, err = o.recordQueuedContainmentReceiptTx(ctx, tx, ev.TenantID, requested, true)
				return err
			}); err != nil {
				return err
			}
			if restored {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventCAAuthorityHorizonAlerted {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			if ev.SchemaVersion <= 1 {
				// Legacy audit-only events followed an already committed SQL
				// stamp/outbox row and carry no replayable receiver command.
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			}
			entry, err := caHorizonOutboxEntry(ev)
			if err != nil {
				return err
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
					return err
				}
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
				if inserted {
					healed++
				}
				return err
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventAuditFeedBatchQueued {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var queued projections.AuditFeedBatchQueued
			if err := json.Unmarshal(ev.Data, &queued); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if queued.StartSequence == 0 || queued.EndSequence < queued.StartSequence ||
				queued.RecordCount < 1 || len(queued.RecordIDs) != queued.RecordCount ||
				queued.ChainHead == "" {
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): queued range authority is incomplete", ev.Type, ev.Sequence)
			}
			records, seed, err := feedBatches.records(ctx, ev.TenantID, queued)
			if err != nil {
				return fmt.Errorf("orchestrator: reconstruct %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if !queuedBatchMatches(queued, records, seed) {
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): reconstructed range changed", ev.Type, ev.Sequence)
			}
			entry, err := auditFeedOutboxEntry(ev.TenantID, queued, records)
			if err != nil {
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
				if inserted {
					healed++
				}
				return err
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventEnrollmentDiagnosticVerificationQueued {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var queued projections.EnrollmentDiagnosticVerificationQueued
			if err := json.Unmarshal(ev.Data, &queued); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			entry, err := enrollmentDiagnosticVerificationOutboxEntry(ev.TenantID, ev.ID, queued)
			if err != nil {
				return err
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
				if inserted {
					healed++
				}
				return err
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventCMDBSweepDispatched || ev.Type == projections.EventCMDBSweepPageObserved {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var intent *ownership.CMDBSyncIntent
			switch ev.Type {
			case projections.EventCMDBSweepDispatched:
				var dispatched projections.CMDBSweepDispatched
				if err := json.Unmarshal(ev.Data, &dispatched); err != nil {
					return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
				}
				intent = &dispatched.Intent
			case projections.EventCMDBSweepPageObserved:
				var page projections.CMDBSweepPageObserved
				if err := json.Unmarshal(ev.Data, &page); err != nil {
					return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
				}
				intent = page.NextIntent
			}
			if intent != nil {
				entry, err := cmdbSweepOutboxEntry(ev.TenantID, *intent)
				if err != nil {
					return fmt.Errorf("orchestrator: reconcile %s (seq %d): %w", ev.Type, ev.Sequence, err)
				}
				if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
					if inserted {
						healed++
					}
					return err
				}); err != nil {
					return err
				}
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventTicketIntakeSweepDispatched || ev.Type == projections.EventTicketIntakeSweepPageObserved {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var intent *ticketintake.SyncIntent
			switch ev.Type {
			case projections.EventTicketIntakeSweepDispatched:
				var dispatched projections.TicketIntakeSweepDispatched
				if err := json.Unmarshal(ev.Data, &dispatched); err != nil {
					return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
				}
				intent = &dispatched.Intent
			case projections.EventTicketIntakeSweepPageObserved:
				var page projections.TicketIntakeSweepPageObserved
				if err := json.Unmarshal(ev.Data, &page); err != nil {
					return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
				}
				intent = page.NextIntent
			}
			if intent != nil {
				entry, err := ticketIntakeOutboxEntry(ev.TenantID, *intent)
				if err != nil {
					return fmt.Errorf("orchestrator: reconcile %s (seq %d): %w", ev.Type, ev.Sequence, err)
				}
				if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
					if inserted {
						healed++
					}
					return err
				}); err != nil {
					return err
				}
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventOwnerReattestationRequested {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var request projections.OwnerReattestationRequested
			if err := json.Unmarshal(ev.Data, &request); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			entry, err := ownershipReattestationOutboxEntry(ev.TenantID, ev.ID, request)
			if err != nil {
				return err
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
				if inserted {
					healed++
				}
				return err
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		// Approval requests notify reviewers. The ordinary command path projects the
		// request and records this intent in one PostgreSQL transaction; this branch
		// heals the earlier append-ACK / transaction-rollback gap from the immutable
		// request event. Migration 0151 rewinds the checkpoint once so events skipped
		// by pre-fix binaries are covered after upgrade too.
		if ev.Type == projections.EventApprovalRequested {
			request, err := operationApprovalRequestFromEvent(ev)
			if err != nil {
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			entry, err := approvalRequestOutboxEntry(ev.TenantID, request)
			if err != nil {
				return err
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
				if inserted {
					healed++
				}
				return err
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		// Lifecycle transitions and queued discovery runs carry outbox side effects;
		// skip everything else (domain CRUD events, tenant events, certificate events).
		if ev.Type == projections.EventComplianceReportRunRecorded {
			// A completed run's announcements (A103) are restored from the
			// retained event; every other transition has no outbox command.
			var pl projections.ComplianceReportRunRecorded
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if pl.Status == "completed" && pl.Dispatch != nil {
				if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
					return o.enqueueComplianceReportDispatchTx(ctx, tx, ev.TenantID, pl)
				}); err != nil {
					return err
				}
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventSSHTrustFleetStarted {
			count, err := o.reconcileSSHTrustFleet(ctx, ev)
			if err != nil {
				return err
			}
			healed += count
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == EventApplicationTicketRequested {
			inserted, err := o.reconcileApplicationTicket(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == cmdbexport.EventRequested {
			inserted, err := o.reconcileCMDBCertificateExport(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventRMMDeviceActionRequested {
			inserted, err := o.reconcileRMMAction(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventPSATicketRequested || ev.Type == projections.EventPSATicketRecorded {
			inserted, err := o.reconcilePSATicket(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventBillingSyncQueued || ev.Type == projections.EventBillingSyncHeld ||
			ev.Type == projections.EventBillingSyncFailed {
			inserted, err := o.reconcileBillingSync(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == EventITSMTicketCloseRequested {
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				var request ServiceNowCloseRequest
				if err := json.Unmarshal(ev.Data, &request); err != nil {
					return err
				}
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					TenantID:       ev.TenantID,
					Destination:    ticketCloseDestination(request.System),
					IdempotencyKey: ticketCloseKey(request.TicketID, ev.ID, ev.TenantID),
					Payload:        ev.Data,
				})
				if err != nil {
					return err
				}
				if inserted {
					healed++
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == EventITSMTicketRequested {
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					TenantID:       ev.TenantID,
					Destination:    DestinationITSMServiceNow,
					IdempotencyKey: ev.ID,
					Payload:        ev.Data,
				})
				if err != nil {
					return err
				}
				if inserted {
					healed++
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventInspectionDiscoveryQueued {
			inserted, err := o.reconcileInspectionRun(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventSSHTrustCollectionQueued {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			command, err := sshcollection.DecodeCommand(ev.Data)
			if err != nil {
				return err
			}
			finished, err := o.discoveryRunFinished(ctx, ev.TenantID, command.ID)
			if err != nil {
				return err
			}
			if !finished {
				if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: ev.TenantID, Destination: sshcollection.Destination, IdempotencyKey: ev.ID, Payload: ev.Data, RequiredAgentRole: command.RequiredAgentRole, RequiredAgentID: command.RequiredAgentID})
					if inserted {
						healed++
					}
					return err
				}); err != nil {
					return err
				}
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventDiscoveryRunQueued {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var pl projections.DiscoveryRunQueued
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			destination := discoveryRunDestination
			switch pl.JobKind {
			case "":
				// Historical network/SSH/control-plane events predate the explicit
				// job-kind discriminator and always used discovery.run.
			case adcsdiscovery.JobKind, adcsdiscovery.NestedGroupsJobKind, adcsdiscovery.EndpointProbeJobKind:
				destination = pl.JobKind
				if pl.JobKind == adcsdiscovery.NestedGroupsJobKind || pl.JobKind == adcsdiscovery.EndpointProbeJobKind {
					if _, err := o.BoundADCSNestedCommand(ctx, ev.TenantID, ev.ID, ev.Data); err != nil {
						return err
					}
				}
			case ExposureProbeJobKind:
				// The probe's relay sweep was enqueued in the event's own
				// transaction; there is no discovery.run job to restore.
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			default:
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): unsupported job_kind %q", ev.Type, ev.Sequence, pl.JobKind)
			}
			// A finished run needs no job. The product records an agent's
			// inventory, a secret scan, the weak-key audit and an endpoint-chain
			// finding as runs that finish in the call that queues them; a job
			// restored for any finished run could only no-op.
			finished, err := o.discoveryRunFinished(ctx, ev.TenantID, pl.ID)
			if err != nil {
				return err
			}
			if finished {
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					TenantID:          ev.TenantID,
					Destination:       destination,
					IdempotencyKey:    ev.ID,
					Payload:           ev.Data,
					RequiredAgentRole: pl.RequiredAgentRole,
					RequiredAgentID:   pl.RequiredAgentID,
				})
				if err != nil {
					return err
				}
				if inserted {
					healed++
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventRevocationProbeQueued {
			inserted, err := o.reconcileRevocationProbe(ctx, ev)
			if err != nil {
				return err
			}
			if inserted {
				healed++
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventEndpointVerified {
			inserted, err := o.reconcileEndpointVerificationAlert(ctx, ev)
			if err != nil {
				return err
			}
			healed += inserted
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventConnectorDeliveryRecorded {
			inserted, err := o.reconcileEndpointContainmentFailureAlert(ctx, ev)
			if err != nil {
				return err
			}
			healed += inserted
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventRevocationHealthObserved {
			inserted, err := o.reconcileRevocationAlerts(ctx, ev)
			if err != nil {
				return err
			}
			healed += inserted
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if isMigrationRunEvent(ev.Type) {
			inserted, err := o.reconcileMigrationRun(ctx, ev)
			if err != nil {
				return err
			}
			healed += inserted
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventIncidentFleetReissuanceRecorded {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var pl projections.IncidentFleetReissuanceRecorded
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			// Paused, halted, rolled-back, and completed snapshots deliberately
			// publish nothing. A running snapshot names its one durable cursor.
			// A snapshot backed by a migration run is a mirror of that run: the
			// migration lane owns its waves, so the legacy batch lane never
			// drives it (its batches carry replacements only once they exist).
			if pl.MigrationRunID == "" && pl.Status == "running" && pl.NextBatchIndex > 0 && pl.NextBatchIndex <= len(pl.Batches) {
				body, err := json.Marshal(FleetReissuanceBatchCommand{RunID: pl.ID, BatchIndex: pl.NextBatchIndex})
				if err != nil {
					return err
				}
				if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
						TenantID: ev.TenantID, Destination: DestinationFleetReissuanceBatch,
						IdempotencyKey: FleetReissuanceBatchIdempotencyKey(pl.ID, pl.NextBatchIndex),
						EffectLane:     DestinationFleetReissuanceBatch + ":" + pl.ID,
						Payload:        body, RequiredAgentRole: "control_plane",
					})
					if inserted {
						healed++
					}
					return err
				}); err != nil {
					return err
				}
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventRemediationPlaybookRunRecorded {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var pl projections.RemediationPlaybookRunRecorded
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if pl.Action == "rotate" && pl.Status == RotateRunRunning {
				// A running credential-rotate snapshot names its one durable
				// verification command; the handler ignores it once terminal.
				entry, err := rotateVerificationEntry(ev.TenantID, pl.ID)
				if err != nil {
					return err
				}
				if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
					if inserted {
						healed++
					}
					return err
				}); err != nil {
					return err
				}
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			}
			if pl.Action != "right_size" {
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			}
			outboxKey := pl.OutboxIdempotencyKey
			if outboxKey == "" {
				outboxKey = ev.ID
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					TenantID:       ev.TenantID,
					Destination:    DestinationConnectorRightSize,
					IdempotencyKey: outboxKey,
					EffectLane:     DestinationConnectorRightSize + ":" + pl.Connector + ":" + pl.Target,
					Payload:        ev.Data,
				})
				if err != nil {
					return err
				}
				if inserted {
					healed++
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventResponseIntegrationDispatched {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var pl ResponseIntegrationDispatch
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				for _, dst := range pl.Destinations {
					outboxDestination, body, err := responseIntegrationOutboxPayload(ev.TenantID, pl, dst)
					if err != nil {
						return err
					}
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
						TenantID:       ev.TenantID,
						Destination:    outboxDestination,
						IdempotencyKey: ev.ID + ":" + dst.ID,
						Payload:        body,
					})
					if err != nil {
						return err
					}
					if inserted {
						healed++
					}
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == ctSubmissionEventQueued {
			var pl ctSubmissionQueuedEvent
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if pl.Capability != "" && pl.Capability != ctSubmissionCapability {
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): invalid capability %q", ev.Type, ev.Sequence, pl.Capability)
			}
			if len(pl.Payloads) == 0 {
				// Legacy ct.submission.queued events were audit-only and the old served
				// path enqueued before appending them. They cannot heal a crash, but
				// they also should not block boot reconciliation for upgraded nodes.
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				for _, raw := range pl.Payloads {
					var p ctSubmissionPayloadEnvelope
					if err := json.Unmarshal(raw, &p); err != nil {
						return fmt.Errorf("orchestrator: reconcile decode CT payload (seq %d): %w", ev.Sequence, err)
					}
					key, err := ctSubmissionOutboxKey(p)
					if err != nil {
						return err
					}
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
						TenantID:       ev.TenantID,
						Destination:    ctSubmissionDestination,
						IdempotencyKey: key,
						Payload:        raw,
					})
					if err != nil {
						return err
					}
					if inserted {
						healed++
					}
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == licensedCryptoMigrationTLSRollbackRequestedEvent {
			var requested licensedCryptoMigrationTLSRollbackRequested
			if err := json.Unmarshal(ev.Data, &requested); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if requested.RunID == "" || len(requested.Intents) == 0 {
				return fmt.Errorf("orchestrator: reconcile %s (seq %d): run_id and intents are required", ev.Type, ev.Sequence)
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				for _, intent := range requested.Intents {
					if intent.TargetID == "" || len(intent.AssetIDs) == 0 || intent.IdempotencyKey == "" || len(intent.Payload) == 0 {
						return fmt.Errorf("orchestrator: reconcile %s (seq %d): complete sealed rollback intent is required", ev.Type, ev.Sequence)
					}
					destination, role, agentID, lane := licensedCryptoMigrationTLSRollbackDestination, "", "", ""
					if intent.RequiredAgentID != "" {
						destination, role, agentID = licensedCryptoHostPostureRollbackDestination, postureAgentRole(intent.RequiredAgentRole), intent.RequiredAgentID
						lane = "pqc-posture:target:" + intent.TargetID
					}
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
						TenantID: ev.TenantID, Destination: destination,
						IdempotencyKey: intent.IdempotencyKey, Payload: append([]byte(nil), intent.Payload...),
						EffectLane: lane, RequiredAgentRole: role, RequiredAgentID: agentID,
					})
					if err != nil {
						return err
					}
					if inserted {
						healed++
					}
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == licensedCryptoMigrationCertificateRollbackRequestedEvent {
			var requested licensedCryptoMigrationHostCertificateRollbackRequested
			if err := json.Unmarshal(ev.Data, &requested); err != nil {
				return err
			}
			if requested.RunID == "" || len(requested.Intents) == 0 {
				return errors.New("orchestrator: PQC certificate rollback event has no run or intents")
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				for _, intent := range requested.Intents {
					if intent.AssetID == "" || intent.TargetID == "" || intent.RequiredAgentID == "" ||
						intent.IdempotencyKey != "licensed-crypto-migration-host-rollback:"+requested.RunID+":"+intent.AssetID || len(intent.Payload) == 0 {
						return errors.New("orchestrator: PQC certificate rollback intent is incomplete")
					}
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
						TenantID: ev.TenantID, Destination: "connector.rollback", IdempotencyKey: intent.IdempotencyKey,
						Payload: append([]byte(nil), intent.Payload...), EffectLane: store.ConnectorTargetLanePrefix + intent.TargetID,
						RequiredAgentRole: "host", RequiredAgentID: intent.RequiredAgentID,
					})
					if err != nil {
						return err
					}
					if inserted {
						healed++
					}
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if ev.Type == projections.EventLicensedCryptoMigrationStarted {
			if err := projections.ValidateSchemaVersion(ev); err != nil {
				return err
			}
			var pl projections.LicensedCryptoMigrationStarted
			if err := json.Unmarshal(ev.Data, &pl); err != nil {
				return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
			}
			if len(pl.Reissues) == 0 && len(pl.TLSPostures) == 0 {
				// Older start events carried only an audit summary; their inline
				// outbox rows were already the only delivery source.
				return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
			}
			if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
				if pl.Approval != nil {
					// N0218: a start whose approval was consumed by a different
					// event lost the race; its retained event must not queue jobs.
					request, err := o.store.GetOperationApprovalTx(ctx, tx, ev.TenantID, pl.Approval.RequestID)
					if err != nil && !errors.Is(err, store.ErrApprovalRequestNotFound) {
						return err
					}
					// Only the event that consumed the approval may queue jobs. One
					// still unconsumed is either mid-request (its own transaction
					// queues the jobs) or was never accepted.
					if err == nil && (request.Status != store.ApprovalStatusConsumed || request.ConsumedEventID != ev.ID) {
						return nil
					}
				}
				for _, reissue := range pl.Reissues {
					if reissue.RunID == "" || reissue.AssetID == "" {
						return fmt.Errorf("orchestrator: reconcile %s (seq %d): reissue requires run_id and asset_id", ev.Type, ev.Sequence)
					}
					var body []byte
					entry := Entry{TenantID: ev.TenantID, Destination: licensedCryptoMigrationReissueDestination,
						IdempotencyKey: "licensed-crypto-migration:" + reissue.RunID + ":" + reissue.AssetID}
					if reissue.HostJobPayload != nil {
						if reissue.IdentityID == "" || reissue.TargetID == "" || reissue.TargetRevision == "" ||
							reissue.RequiredAgentID == "" || reissue.PredecessorFingerprint == "" {
							return fmt.Errorf("orchestrator: PQC host reissue has incomplete immutable execution authority")
						}
						// The start event retains this job for the release worker. Only
						// a recorded quorum release may make it available to the host.
						if reissue.Cutover {
							continue
						}
						var err error
						body, err = json.Marshal(reissue.HostJobPayload)
						if err != nil {
							return err
						}
						entry.Destination = "endpoint.renew"
						entry.EffectLane = store.ConnectorTargetLanePrefix + reissue.TargetID
						entry.RequiredAgentRole = "host"
						entry.RequiredAgentID = reissue.RequiredAgentID
					} else {
						if reissue.Cutover {
							return errors.New("orchestrator: held PQC reissue has no host job")
						}
						var err error
						body, err = json.Marshal(reissue)
						if err != nil {
							return err
						}
					}
					entry.Payload = body
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
					if err != nil {
						return err
					}
					if inserted {
						healed++
					}
				}
				for _, posture := range pl.TLSPostures {
					if posture.RunID == "" || posture.AssetID == "" || posture.TargetID == "" || posture.TargetRevision == "" || posture.Connector == "" {
						return fmt.Errorf("orchestrator: reconcile %s (seq %d): TLS posture requires run_id, asset_id, target_id, revision, and connector", ev.Type, ev.Sequence)
					}
					body := []byte(posture.SealedOutboxPayload)
					if len(body) == 0 {
						return fmt.Errorf("orchestrator: reconcile %s (seq %d): TLS posture is missing sealed outbox payload", ev.Type, ev.Sequence)
					}
					destination, role, agentID, lane := licensedCryptoMigrationTLSPostureDestination, "", "", ""
					if posture.RequiredAgentID != "" {
						destination, role, agentID = licensedCryptoHostPostureDestination, postureAgentRole(posture.RequiredAgentRole), posture.RequiredAgentID
						lane = "pqc-posture:target:" + posture.TargetID
					}
					inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
						TenantID: ev.TenantID, Destination: destination,
						IdempotencyKey: "licensed-crypto-migration-tls:" + posture.RunID + ":" + posture.AssetID,
						Payload:        body,
						EffectLane:     lane, RequiredAgentRole: role, RequiredAgentID: agentID,
					})
					if err != nil {
						return err
					}
					if inserted {
						healed++
					}
				}
				return nil
			}); err != nil {
				return err
			}
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if !isLifecycleTransition(ev.Type) {
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if err := projections.ValidateSchemaVersion(ev); err != nil {
			return err
		}
		if err := projections.ValidateLifecycleApprovalEvent(ev); err != nil {
			return err
		}
		var pl transitionPayload
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			// A malformed transition payload is a producer bug; surface it rather than
			// silently skipping (the same stance the projector takes).
			return fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
		}
		dest, ok := retainedLifecycleSideEffectFor(pl)
		if !ok {
			// A transition with no external effect is still reconciled: after this
			// point the boot pass never needs to inspect it again.
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		if pl.SideEffect != nil && pl.SideEffect.Completed {
			// A v7 event is the durable receipt for work already completed by a
			// trusted remote executor. Validation above proves its exact edge,
			// destination, and event-derived key; advancing the checkpoint is the
			// only safe recovery action because enqueueing would duplicate the work.
			return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
		}
		idempotencyKey, outboxPayload, err := lifecycleOutboxIntentFromEvent(ev, pl, dest)
		if err != nil {
			return err
		}
		restored := 0
		if err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
			// The claim demand is COPIED from the durable side-effect record,
			// never re-derived: a census change between enqueue and replay must
			// not silently relocate work that was already committed (epic A3).
			requiredAgentRole, requiredAgentID := "", ""
			if pl.SideEffect != nil {
				requiredAgentRole = pl.SideEffect.RequiredAgentRole
				requiredAgentID = pl.SideEffect.RequiredAgentID
			}
			inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
				TenantID:          ev.TenantID,
				Destination:       dest,
				IdempotencyKey:    idempotencyKey,
				Payload:           outboxPayload,
				EffectLane:        lifecycleEffectLane(dest, pl.IdentityID, outboxPayload),
				RequiredAgentRole: requiredAgentRole,
				RequiredAgentID:   requiredAgentID,
			})
			if err != nil {
				return err
			}
			if inserted {
				restored++
			}
			if pl.CompromiseContainment != nil {
				c := pl.CompromiseContainment
				command, err := json.Marshal(c.request())
				if err != nil {
					return err
				}
				reservedRow, rowOK := c.outboxRow(ev.TenantID)
				if !rowOK {
					return fmt.Errorf("orchestrator: key compromise containment names no outbox row for this tenant")
				}
				inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
					ReservedID: reservedRow, TenantID: ev.TenantID,
					Destination:    DestinationEndpointContainment,
					IdempotencyKey: keyCompromiseContainmentKey(pl.IdentityID, pl.IdempotencyKey),
					Payload:        command, EffectLane: ConnectorTargetEffectLane(c.TargetID),
					RequiredAgentRole: "host", RequiredAgentID: c.RequiredAgentID,
				})
				if err != nil {
					return err
				}
				if inserted {
					restored++
				}
			}
			return nil
		}); err != nil {
			return err
		}
		healed += restored
		return o.store.AdvanceOutboxReconciliationCheckpoint(ctx, ev.Sequence)
	})
	if err != nil {
		return healed, fmt.Errorf("orchestrator: reconcile outbox: %w", err)
	}
	// Reconciliation can recreate an old issue/renew intent after its terminal
	// identity was already projected. Apply that retained stop authority before
	// startup exposes the recovered queue to dispatchers.
	tenants, err := o.store.TenantsWithStoppedIdentityWork(ctx, time.Now().UTC())
	if err != nil {
		return healed, err
	}
	var failures []error
	for _, tenant := range tenants {
		if _, err := o.proj.ReconcileStoppedIdentityWork(ctx, tenant, time.Now().UTC()); err != nil {
			failures = append(failures, fmt.Errorf("orchestrator: stopped identity work of tenant %s: %w", tenant, err))
		}
	}
	return healed, errors.Join(failures...)
}

func (o *Orchestrator) quarantineOutboxReconciliationConflict(ctx context.Context, log *events.Log, source events.Event, conflict *OutboxCommandConflictError) error {
	if conflict == nil || conflict.TenantID != source.TenantID {
		return fmt.Errorf("orchestrator: quarantine outbox conflict: tenant identity mismatch")
	}
	// C0543: the event names both the outbox row and the source event by the
	// tenant's keyed reference; both counters count every tenant's activity.
	sourceRef := projections.EventSequenceRef(source.TenantID, source.Sequence)
	if sourceRef == 0 {
		return fmt.Errorf("orchestrator: quarantine outbox conflict: source event cannot be referenced")
	}
	want := projections.OutboxReconciliationConflictRecorded{
		SourceEventID: source.ID, SourceEventRef: sourceRef, SourceEventType: source.Type,
		IdempotencyKey:             conflict.IdempotencyKey,
		ExistingOutboxRef:          projections.EventOutboxRef(source.TenantID, conflict.ExistingOutboxID),
		ExistingDestination:        conflict.ExistingDestination,
		ExistingEffectLane:         conflict.ExistingEffectLane,
		ExistingPayloadSHA256:      conflict.ExistingPayloadSHA256,
		ExistingRequiredAgentRole:  conflict.ExistingRequiredAgentRole,
		ExistingRequiredAgentID:    conflict.ExistingRequiredAgentID,
		CandidateDestination:       conflict.CandidateDestination,
		CandidateEffectLane:        conflict.CandidateEffectLane,
		CandidatePayloadSHA256:     conflict.CandidatePayloadSHA256,
		CandidateRequiredAgentRole: conflict.CandidateRequiredAgentRole,
		CandidateRequiredAgentID:   conflict.CandidateRequiredAgentID,
		Reason:                     "receiver idempotency key is already bound to a different immutable command",
		Status:                     "quarantined",
	}
	payload, err := json.Marshal(want)
	if err != nil {
		return fmt.Errorf("orchestrator: encode outbox reconciliation conflict: %w", err)
	}
	conflictID := "outbox-reconciliation-conflict:" + source.ID
	// A conflict an older replica already recorded for this source (raw source
	// sequence) is the same event: keep it rather than append a second shape
	// under one identity.
	recorded, found, err := log.EventByID(ctx, conflictID)
	if err != nil {
		return fmt.Errorf("orchestrator: find outbox reconciliation conflict: %w", err)
	}
	if found {
		var got projections.OutboxReconciliationConflictRecorded
		if recorded.TenantID != source.TenantID || recorded.Type != projections.EventOutboxReconciliationConflictRecorded ||
			json.Unmarshal(recorded.Data, &got) != nil {
			return fmt.Errorf("orchestrator: outbox reconciliation conflict identity belongs to another event")
		}
		retainedSource, sourceOK := projections.SequenceAt(source.TenantID, recorded.Type, recorded.SchemaVersion, got.SourceEventRef)
		retainedRow, rowOK := projections.OutboxRowAt(source.TenantID, recorded.Type, recorded.SchemaVersion, got.ExistingOutboxRef)
		got.SourceEventRef, got.ExistingOutboxRef = want.SourceEventRef, want.ExistingOutboxRef
		if !sourceOK || !rowOK || retainedSource != source.Sequence || retainedRow != conflict.ExistingOutboxID || got != want {
			return fmt.Errorf("orchestrator: outbox reconciliation conflict identity belongs to another event")
		}
	}
	if !found {
		recorded, err = log.Append(ctx, events.Event{
			ID:       conflictID,
			Type:     projections.EventOutboxReconciliationConflictRecorded,
			TenantID: source.TenantID, Time: source.Time, SchemaVersion: projections.OutboxReconciliationConflictStreamRefSchemaVersion, Data: payload,
		})
		if err != nil {
			return fmt.Errorf("orchestrator: append outbox reconciliation conflict: %w", err)
		}
	}
	if err := o.store.WithTenant(ctx, source.TenantID, func(tx pgx.Tx) error {
		return o.proj.ApplyTx(ctx, tx, recorded)
	}); err != nil {
		return fmt.Errorf("orchestrator: project outbox reconciliation conflict: %w", err)
	}
	if err := o.store.AdvanceOutboxReconciliationCheckpoint(ctx, source.Sequence); err != nil {
		return fmt.Errorf("orchestrator: advance quarantined outbox reconciliation checkpoint: %w", err)
	}
	return nil
}

func lifecycleEffectLane(destination, identityID string, payload []byte) string {
	if destination == "connector.deploy" && identityID != "" {
		return ConnectorDeployEffectLane(identityID, payload)
	}
	return destination
}

// ConnectorDeployEffectLane derives the mutex name for a deploy. Modern target
// payloads expose target_id outside the credential seal, so deploy and rollback
// share one target lane. Legacy payloads retain identity ordering rather than
// being silently collapsed into one global connector lane.
func ConnectorDeployEffectLane(identityID string, payload []byte) string {
	var route struct {
		TargetID string `json:"target_id"`
	}
	if json.Unmarshal(payload, &route) == nil && strings.TrimSpace(route.TargetID) != "" {
		return ConnectorTargetEffectLane(route.TargetID)
	}
	return "connector.deploy:identity:" + strings.TrimSpace(identityID)
}

// ConnectorTargetEffectLane is shared by a target deploy and its inverse.
func ConnectorTargetEffectLane(targetID string) string {
	return store.ConnectorTargetLanePrefix + strings.TrimSpace(targetID)
}

func lifecycleOutboxIntentFromEvent(ev events.Event, pl transitionPayload, dest string) (string, []byte, error) {
	expectedKey := transitionOutboxIdempotencyKey(ev.ID, pl.IdempotencyKey)
	if pl.SideEffect == nil {
		if ev.SchemaVersion >= projections.LifecycleSideEffectEventSchemaVersion {
			return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): replayable side_effect is required", ev.Type, ev.Sequence)
		}
		return expectedKey, ev.Data, nil
	}
	if pl.SideEffect.Completed {
		return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): completed side effect is a receipt, not an outbox command", ev.Type, ev.Sequence)
	}
	if pl.SideEffect.Destination != dest {
		return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): side_effect destination %q does not match transition destination %q", ev.Type, ev.Sequence, pl.SideEffect.Destination, dest)
	}
	if pl.SideEffect.IdempotencyKey != expectedKey {
		return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): side_effect idempotency key is not event-derived", ev.Type, ev.Sequence)
	}
	if ev.SchemaVersion == projections.LifecycleApprovalEventSchemaVersion ||
		ev.SchemaVersion == projections.LifecycleIssuanceEventSchemaVersion || ev.SchemaVersion == projections.LifecycleSelectedRenewalEventSchemaVersion {
		if len(pl.SideEffect.Payload) != 0 {
			return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): canonical side_effect must not duplicate the outer payload", ev.Type, ev.Sequence)
		}
		canonical := pl
		canonical.SideEffect = nil
		payload, err := json.Marshal(canonical)
		if err != nil {
			return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): derive canonical outbox payload: %w", ev.Type, ev.Sequence, err)
		}
		return pl.SideEffect.IdempotencyKey, payload, nil
	}
	if projections.IsKeyCompromiseLifecycleVersion(ev.SchemaVersion) {
		if len(pl.SideEffect.Payload) != 0 || pl.CompromiseContainment == nil {
			return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): key compromise has no exact second intent", ev.Type, ev.Sequence)
		}
		canonical := pl
		canonical.SideEffect = nil
		canonical.CompromiseContainment = nil
		payload, err := json.Marshal(canonical)
		if err != nil {
			return "", nil, err
		}
		return pl.SideEffect.IdempotencyKey, payload, nil
	}
	if ev.SchemaVersion == projections.LifecycleOwnershipReadinessEventSchemaVersion {
		// An explicit v6 body has already crossed the caller's storage-boundary
		// transform (connector credentials are tenant-sealed here). It is the only
		// replay authority for those bytes. Ordinary v6 transitions still omit the
		// duplicate and derive their command from the outer lifecycle envelope.
		if len(pl.SideEffect.Payload) != 0 {
			return pl.SideEffect.IdempotencyKey, pl.SideEffect.Payload, nil
		}
		canonical := pl
		canonical.SideEffect = nil
		payload, err := json.Marshal(canonical)
		if err != nil {
			return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): derive canonical outbox payload: %w", ev.Type, ev.Sequence, err)
		}
		return pl.SideEffect.IdempotencyKey, payload, nil
	}
	if len(pl.SideEffect.Payload) == 0 {
		return "", nil, fmt.Errorf("orchestrator: reconcile %s (seq %d): side_effect payload is required", ev.Type, ev.Sequence)
	}
	return pl.SideEffect.IdempotencyKey, pl.SideEffect.Payload, nil
}

type ctSubmissionQueuedEvent struct {
	Capability string            `json:"capability"`
	Payloads   []json.RawMessage `json:"payloads,omitempty"`
}

type ctSubmissionPayloadEnvelope struct {
	SubmissionID   string `json:"submission_id"`
	EntryType      string `json:"entry_type"`
	IdempotencyKey string `json:"idempotency_key"`
}

func ctSubmissionOutboxKey(p ctSubmissionPayloadEnvelope) (string, error) {
	if p.SubmissionID == "" || p.EntryType == "" || p.IdempotencyKey == "" {
		return "", fmt.Errorf("orchestrator: reconcile %s requires submission_id, entry_type, and idempotency_key", ctSubmissionEventQueued)
	}
	return fmt.Sprintf("%s:%s:%s:%s", ctSubmissionDestination, p.IdempotencyKey, p.EntryType, p.SubmissionID), nil
}

// isLifecycleTransition reports whether an event type is an identity lifecycle
// transition (identity.issued, identity.deployed, …). It intentionally checks the
// explicit transition registry rather than every identity.* prefix, so a future
// lifecycle event is not decoded by an older reconciler until its schema is added.
func isLifecycleTransition(eventType string) bool {
	for _, known := range transitionEvents {
		if eventType == known {
			return true
		}
	}
	return false
}

// State returns an identity's current lifecycle state. It reads the last
// projected transition for the identity in its tenant context — a single
// indexed, tenant-scoped query (SPINE-001), not a scan of the cross-tenant event
// log. The transitions are a projection of the log (AN-2), which stays the source
// of truth (a Rebuild re-derives them). An identity with no transitions is
// StateRequested.
func (o *Orchestrator) State(ctx context.Context, tenantID, identityID string) (State, error) {
	hist, err := o.History(ctx, tenantID, identityID)
	if err != nil {
		return "", err
	}
	state := StateRequested
	if n := len(hist); n > 0 {
		state = hist[n-1].To
	}
	return state, nil
}

// History returns an identity's transitions in order, read from the
// identity_transitions projection in the identity's tenant context (SPINE-001).
// The work is bounded by this identity's transition count and confined to its
// tenant by row-level security (AN-1) — it never scans another tenant's events,
// and its cost does not grow with the total log size. The transitions are a
// projection of the event log, which remains the source of truth (AN-2): a
// projection Rebuild re-derives them from the log.
func (o *Orchestrator) History(ctx context.Context, tenantID, identityID string) ([]Transition, error) {
	rows, err := o.store.IdentityTransitions(ctx, tenantID, identityID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: load identity %s history: %w", identityID, err)
	}
	hist := make([]Transition, 0, len(rows))
	for _, r := range rows {
		hist = append(hist, Transition{
			From: State(r.FromState), To: State(r.ToState), Event: r.EventType,
			Reason: r.Reason, Sequence: r.Seq, At: r.OccurredAt,
		})
	}
	return hist, nil
}

// boundDeploymentTargetID returns the deployment target an identity is bound
// to, or "" when it has none. The binding lives in the identity's attributes,
// written by BindIdentityDeploymentTarget.
func boundDeploymentTargetID(ident store.Identity) string {
	if len(ident.Attributes) == 0 {
		return ""
	}
	var attrs map[string]any
	if err := json.Unmarshal(ident.Attributes, &attrs); err != nil {
		return ""
	}
	id, _ := attrs["deployment_target_id"].(string)
	return strings.TrimSpace(id)
}

// sameLifecycleSchemaVersion compares a retained lifecycle envelope version
// with the one a command would stamp. The two key-compromise versions differ
// only in how the containment names its outbox row (C0543), so a retained
// event of one is the same command as a candidate of the other.
func sameLifecycleSchemaVersion(retained, candidate int) bool {
	return retained == candidate ||
		(projections.IsKeyCompromiseLifecycleVersion(retained) && projections.IsKeyCompromiseLifecycleVersion(candidate)) ||
		(projections.IsRenewalFailureLifecycleVersion(retained) && projections.IsRenewalFailureLifecycleVersion(candidate))
}
