// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/approval"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	ephemerallib "trstctl.com/trstctl/internal/ephemeral"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var (
	connectorRightSizeIdentityNamespace = uuid.MustParse("64ad96b4-b750-5e90-b55b-baf67c779a4a")
	// ErrProfileRestoreStale is returned when the active profile changed after
	// an operator reviewed a restore preview. The mutation fails closed instead
	// of copying an old rule over a newer decision.
	ErrProfileRestoreStale = errors.New("orchestrator: certificate profile active version changed after review")
	// ErrProfileRestoreAlreadyActive prevents recovery from manufacturing a new
	// version when the selected source is already the active rule.
	ErrProfileRestoreAlreadyActive = errors.New("orchestrator: certificate profile version is already active")
)

// ConnectorRightSizeIdentity is every stable identity derived from the tenant
// and raw Idempotency-Key. None contains the caller or command in reversible
// form; RequestBinding separately proves which authenticated command owns them.
type ConnectorRightSizeIdentity struct {
	OperationID          string
	DeliveryID           string
	RequestedEventID     string
	OutboxIdempotencyKey string
	TerminalEventID      string
}

// ConnectorRightSizeIdentityFor gives retries, reconciliation, and rebuild the
// same operation/event/outbox/receipt identities without a transient registry.
func ConnectorRightSizeIdentityFor(tenantID, idempotencyKey string) ConnectorRightSizeIdentity {
	derive := func(kind string) string {
		return uuid.NewSHA1(connectorRightSizeIdentityNamespace,
			[]byte(kind+"\x00"+tenantID+"\x00"+idempotencyKey)).String()
	}
	operationID := derive("operation")
	return ConnectorRightSizeIdentity{
		OperationID: operationID, DeliveryID: derive("delivery"),
		RequestedEventID:     derive("requested-event"),
		OutboxIdempotencyKey: "connector-right-size:" + operationID,
		TerminalEventID:      derive("terminal-event"),
	}
}

// PrivacySubjectErasureIdentity is the durable receiver identity for a served
// erasure. It is derived from the tenant and raw Idempotency-Key; the separately
// signed request binding proves which caller/body owns that otherwise opaque ID.
type PrivacySubjectErasureIdentity struct {
	OperationID string
	EventID     string
}

// PrivacySubjectErasureIdentityFor makes a retry address the same immutable
// privacy event without persisting the raw Idempotency-Key in the event log.
// EventID is the raw-key anchor, so changed-body reuse still finds and rejects
// the first command. OperationID also binds the canonical caller/body digest.
func PrivacySubjectErasureIdentityFor(tenantID, idempotencyKey, requestBinding string) PrivacySubjectErasureIdentity {
	derive := func(kind string, fields ...string) string {
		material := []byte("trstctl.privacy-subject-erasure-identity.v1\x00" +
			kind + "\x00" + strings.Join(fields, "\x00"))
		defer secret.Wipe(material)
		return "sha256:" + crypto.SHA256Hex(material)
	}
	return PrivacySubjectErasureIdentity{
		OperationID: derive("operation", tenantID, idempotencyKey, requestBinding),
		EventID:     derive("raw-key-event", tenantID, idempotencyKey),
	}
}

// This file holds the served domain commands (AN-2). Each records the mutation
// as an event (the source of truth), then projects it into the read model
// through the projector — the sole read-model writer. The served API delegates
// to these instead of writing the read tables directly, so a rebuild from the
// log reproduces every change and the audit trail is complete.

const (
	eventProfileEditApprovalRequested = "profile.edit_approval.requested"
	eventProfileEditApprovalApproved  = "profile.edit_approval.approved"
	eventProfileEditApprovalRefused   = "profile.edit_approval.refused"
	EventAuthzDecision                = "authz.decision"
	DestinationConnectorRightSize     = "connector.right_size"
	// DestinationAgentAuditRetry re-appends an agent audit event whose first
	// publish was not acknowledged, under its original ID (A65).
	DestinationAgentAuditRetry = "agent.audit.retry"
	// DestinationFleetReissuanceBatch is an internal, bounded worker command.
	// Exactly one command is published for the durable cursor; later batches do
	// not exist in the outbox until signed canary verification advances it.
	DestinationFleetReissuanceBatch = "incident.fleet_reissuance.batch"
)

// FleetReissuanceBatchCommand names one durable fleet execution unit. The run
// projection owns the identity lists, connector routing, and cursor, so the
// outbox body cannot substitute a different target set.
type FleetReissuanceBatchCommand struct {
	RunID      string `json:"run_id"`
	BatchIndex int    `json:"batch_index"`
}

// FleetReissuanceBatchIdempotencyKey is stable across restart reconciliation.
func FleetReissuanceBatchIdempotencyKey(runID string, batchIndex int) string {
	return fmt.Sprintf("fleet-reissuance:%s:batch:%d", runID, batchIndex)
}

type approvalProfileEditRequest struct {
	Request               approval.Request `json:"request"`
	Name                  string           `json:"name"`
	Spec                  json.RawMessage  `json:"spec"`
	RestoredFromVersion   int              `json:"restored_from_version,omitempty"`
	RestoreReason         string           `json:"restore_reason,omitempty"`
	ExpectedActiveVersion int              `json:"expected_active_version,omitempty"`
}

// ProfileRestorePlan is an effect-free receipt for copying a known-good
// historical certificate-profile spec into one new active version. Empty
// PreviewWrites and PreviewExternalEffects are explicit proof that review did
// not change state or contact another system.
type ProfileRestorePlan struct {
	Capability             string          `json:"capability"`
	Operation              string          `json:"operation"`
	Ready                  bool            `json:"ready"`
	Name                   string          `json:"name"`
	SourceVersion          int             `json:"source_version"`
	ActiveVersion          int             `json:"active_version"`
	NextVersion            int             `json:"next_version"`
	Reason                 string          `json:"reason"`
	SourceSpecDigest       string          `json:"source_spec_digest"`
	RequestFingerprint     string          `json:"request_fingerprint"`
	RequiredPermission     string          `json:"required_permission"`
	Changes                []string        `json:"changes"`
	Risks                  []string        `json:"risks"`
	VerificationSteps      []string        `json:"verification_steps"`
	PreviewWrites          []string        `json:"preview_writes"`
	PreviewExternalEffects []string        `json:"preview_external_effects"`
	SourceSpec             json.RawMessage `json:"source_spec"`
}

type profileVersionOptions struct {
	RestoredFromVersion   int
	RestoreReason         string
	ExpectedActiveVersion int
	// ApprovalRequestID is the parked dual-control request this version closes;
	// the emitted profile event carries it so the projection marks the request
	// issued, and the create is skipped when another replica already did so.
	ApprovalRequestID string
}

// AuthzDecision records the governed authorization decision for a sensitive
// served mutation that has request-body-specific authorization inputs.
type AuthzDecision = eventprivacy.AuthzDecision

// ProfileApprovalRequirement is the profile-bound approval gate for an identity
// issuance transition.
type ProfileApprovalRequirement struct {
	ProfileName         string
	ProfileID           string
	ProfileVersion      int
	ProfileSpecDigest   string
	RequestedTTLSeconds int64
	EffectiveTTLSeconds int64
	// DefaultValiditySet is true when the profile sets default_validity, so EffectiveTTLSeconds
	// is the lifetime that the profile chose and not the 30 days that stand in for none.
	DefaultValiditySet bool
	// LifetimeReason says why EffectiveTTLSeconds is shorter than
	// RequestedTTLSeconds; it is empty when it is not, and no part of an approval.
	LifetimeReason   string
	RequiresApproval bool
	// ProtectedBy says why a rule that protects names asks for a second person; empty otherwise.
	ProtectedBy string
}

// DefaultIdentityIssuanceTTL is the validity the identity lifecycle command asks
// the signer to use when the API has no caller-selected TTL field. Both the
// requested and effective values are pinned into any approval authority.
const DefaultIdentityIssuanceTTL = profile.DefaultLifetime

// IssuanceBinding turns the resolved requirement into the immutable command
// shape that is covered by approval evidence and carried to the dispatcher.
func (r ProfileApprovalRequirement) IssuanceBinding() *store.OperationApprovalIssuanceBinding {
	return &store.OperationApprovalIssuanceBinding{
		ProfileName: r.ProfileName, ProfileID: r.ProfileID,
		ProfileVersion: r.ProfileVersion, ProfileSpecDigest: r.ProfileSpecDigest,
		RequestedTTLSeconds: r.RequestedTTLSeconds,
		EffectiveTTLSeconds: r.EffectiveTTLSeconds,
	}
}

// ProfileEditPendingError reports that a profile create/edit is parked in the
// dual-control approval queue instead of being projected.
type ProfileEditPendingError struct {
	Request approval.Request
}

func (e *ProfileEditPendingError) Error() string {
	return fmt.Sprintf("orchestrator: profile edit %s requires approval request %s", e.Request.Resource, e.Request.ID)
}

// emit appends a domain event to the log and projects it into the read model,
// returning the stored event (with its assigned ID, time, and sequence). The
// append is the source of truth; the projection is the same logic a rebuild
// uses, so live state and a replayed state agree.
func (o *Orchestrator) emit(ctx context.Context, eventType, tenantID string, payload []byte) (events.Event, error) {
	return o.emitVersioned(ctx, eventType, tenantID, 0, payload)
}

func (o *Orchestrator) emitVersioned(ctx context.Context, eventType, tenantID string, schemaVersion int, payload []byte) (events.Event, error) {
	next := events.Event{
		Type: eventType, TenantID: tenantID, SchemaVersion: schemaVersion, Data: payload,
	}
	return o.emitPrepared(ctx, next)
}

// emitPrepared is the narrow form used by durable receivers that must supply a
// stable event ID (and, for self-erasure, an already-sanitized actor).
func (o *Orchestrator) emitPrepared(ctx context.Context, next events.Event) (events.Event, error) {
	if next.Type == projections.EventTenantRegistered {
		return events.Event{}, errors.New("orchestrator: live tenant registration requires ExecuteTenantRegistration")
	}
	if next.Type == projections.EventTenantOffboarded {
		return o.emitTenantOffboard(ctx, next)
	}
	// Authorization decisions are audit-only evidence, including refused access
	// after erasure. They do not grant service or recreate domain state. All
	// ordinary commands retain admission through append and projection.
	if next.Type != EventAuthzDecision {
		fenced, release, err := o.beginTenantCommand(ctx, next.TenantID)
		if err != nil {
			return events.Event{}, err
		}
		defer release()
		ctx = fenced
	}
	if next.Type == projections.EventCertificateRecorded || next.Type == projections.EventEdgeIssuanceReconciled {
		return o.emitCertificateRecording(ctx, next)
	}
	certificateMetadata, err := projections.CertificateMetadataEvent(next)
	if err != nil {
		return events.Event{}, err
	}

	var ev events.Event
	write := func(ctx context.Context, bind bool) error {
		return o.store.WithTenantEvent(ctx, next.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			if bind {
				owned, err := o.store.BindKeyStateOwnerTx(ctx, tx, next.TenantID, store.KeyStateShared)
				if err != nil {
					return err
				}
				ctx = owned
			}
			return o.emitPreparedTx(ctx, tx, next, certificateMetadata, &ev)
		})
	}
	// After a tenant's first completed key rewrap, projection accepts an event
	// only from the transaction that owns the key state (see the projector's
	// requireCurrentCanonicalEventTx). An ordinary command takes the shared
	// admission and binds it to its transaction, as withTenantCommand does, so
	// it still projects once the tenant's key domain has moved. Events that
	// change key state keep their own exclusive path.
	if events.RequiresExclusiveKeyStateAdmission(next.Type) {
		err = write(ctx, false)
	} else {
		err = o.store.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
			return write(admitted, true)
		})
	}
	return ev, err
}

// emitPreparedTx keeps preappend validation and projection on the caller's
// admitted tenant transaction. Callers must hold tenant command admission.
func (o *Orchestrator) emitPreparedTx(ctx context.Context, tx pgx.Tx, next events.Event,
	certificateMetadata bool, ev *events.Event) error {
	// An offboard claim and a bearer/member source append take the same
	// subject transaction lock. A token may have a different authenticated
	// minter, so fence both people in a stable order before the source append.
	if next.Type == projections.EventTenantMemberUpserted || next.Type == projections.EventAPITokenCreated {
		var subject string
		if next.Type == projections.EventTenantMemberUpserted {
			var pl projections.TenantMemberUpserted
			if err := json.Unmarshal(next.Data, &pl); err != nil {
				return err
			}
			subject = pl.Subject
		} else {
			var pl projections.APITokenCreated
			if err := json.Unmarshal(next.Data, &pl); err != nil {
				return err
			}
			subject = pl.Subject
		}
		subjects := []string{subject}
		if next.Type == projections.EventAPITokenCreated {
			actor := next.Actor
			if actor == nil {
				if fromContext, ok := events.ActorFromContext(ctx); ok {
					actor = &fromContext
				}
			}
			if actor != nil {
				if minter := strings.TrimSpace(actor.Subject); minter != "" && minter != subject {
					subjects = append(subjects, minter)
				}
			}
		}
		sort.Strings(subjects)
		for _, locked := range subjects {
			if err := o.store.LockTenantMemberSubjectTx(ctx, tx, next.TenantID, locked); err != nil {
				return err
			}
		}
		if next.Type == projections.EventAPITokenCreated {
			for _, checked := range subjects {
				if err := o.store.CheckTenantMemberBearerAdmissionTx(ctx, tx, next.TenantID, checked); err != nil {
					return err
				}
			}
		} else {
			if err := o.store.CheckTenantMemberUpsertAdmissionTx(ctx, tx, next.TenantID, subject); err != nil {
				return err
			}
			if required, _ := ctx.Value(requireActiveMemberUpsertKey{}).(bool); required {
				if err := o.store.CheckTenantMemberCurrentlyActiveTx(ctx, tx, next.TenantID, subject); err != nil {
					return err
				}
			}
		}
	}
	if certificateMetadata {
		// Admission covers the source append, not just SQL projection. A
		// recording that already owns this fence must finish before we get
		// an event sequence; otherwise it can project a later sequence and
		// make this unapplied revocation/ownership event unsafe to replay.
		if err := o.store.LockCertificateMetadataOrderTx(ctx, tx, next.TenantID); err != nil {
			return err
		}
	}
	if next.Type == projections.EventKeyBackupConfirmed {
		if err := o.store.LockKeyBackupDecisionTx(ctx, tx, next.TenantID); err != nil {
			return err
		}
	}
	// A candidate and its SQL projection use this same transaction. Peers
	// preparing the same event type take one transaction lock to close
	// same-type races over shared read-model identities.
	if _, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock(1953657716, hashtext($1::text))`, next.Type); err != nil {
		return err
	}
	previous := false
	if next.ID != "" {
		_, found, lookupErr := o.log.EventByID(ctx, next.ID)
		if lookupErr != nil {
			return lookupErr
		}
		previous = found
	}
	if !previous && !events.RequiresExclusiveKeyStateAdmission(next.Type) {
		// Protect the owner through append and projection. These checks depend
		// on current assignments, so they never run on replay.
		switch next.Type {
		case projections.EventOwnerDeleted:
			var deletion projections.OwnerDeleted
			if err := json.Unmarshal(next.Data, &deletion); err != nil {
				return err
			}
			if err := o.store.CheckOwnerDeletionTx(ctx, tx, next.TenantID, deletion.ID); err != nil {
				return err
			}
		case projections.EventSecretProjectCreated:
			var project projections.SecretProjectCreated
			if err := json.Unmarshal(next.Data, &project); err != nil {
				return err
			}
			if project.OwnerID != "" {
				if err := o.store.LockOwnerBindingTx(ctx, tx, next.TenantID, project.OwnerID); err != nil {
					return err
				}
			}
		}
		if next.ID == "" {
			// Drawn here, appended below with this context: the append may trust
			// that nothing retains the ID yet (events.MintEventID).
			ctx, next.ID = events.MintEventID(ctx)
		}
		// The served log applies the exact event to this transaction before it
		// publishes it, and refuses one that does not project. Any other log
		// needs that preview here.
		staged := o.log.StagesCoreEvents() && (projections.OrdinaryCoreEvent(next) || projections.ProtectedCoreEvent(next))
		if !staged {
			if err := o.previewEventTx(ctx, tx, next); err != nil {
				return err
			}
		}
	}
	var err error
	*ev, err = o.log.Append(ctx, next)
	if err != nil {
		return err
	}
	return o.proj.ApplyTx(ctx, tx, *ev)
}

// previewEventTx proves that next would project at the log's current position, and
// changes nothing.
func (o *Orchestrator) previewEventTx(ctx context.Context, tx pgx.Tx, candidate events.Event) error {
	if candidate.Time.IsZero() {
		candidate.Time = time.Now().UTC()
	}
	if candidate.SchemaVersion == 0 {
		candidate.SchemaVersion = events.DefaultSchemaVersion
	}
	if candidate.Actor == nil {
		if actor, ok := events.ActorFromContext(ctx); ok {
			candidate.Actor = &actor
		}
	}
	latest, err := o.log.LastSequence(ctx)
	if err != nil {
		return err
	}
	if latest == ^uint64(0) {
		return errors.New("orchestrator: event sequence exhausted")
	}
	candidate.Sequence = latest + 1
	return o.proj.PreviewTx(ctx, tx, candidate)
}

// RecordAuthzDecision appends an immutable authorization decision event. It does
// not project into a read model; the event log is the audit evidence.
func (o *Orchestrator) RecordAuthzDecision(ctx context.Context, tenantID string, decision AuthzDecision) error {
	if o.eventProtectionSourcePolicy != nil {
		next, minimal, err := o.eventProtectionSourcePolicy.MinimalAuthzEvent(ctx, tenantID, decision.Permission, decision.Decision)
		if err != nil {
			return err
		}
		if minimal {
			// Existing audit-only admission remains. SourceAdmission verifies the
			// actual closed state again under its append fence. A race may report
			// audit unavailable; it must never fall back to plaintext details.
			_, err = o.emitPrepared(events.ContextWithoutActor(ctx), next)
			return err
		}
	}
	payload, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, EventAuthzDecision, tenantID, payload)
	return err
}

// CreateProfile records a new certificate-profile version as a full-spec
// profile.created/profile.updated event, then projects that event into the active
// certificate_profiles read model. The event is the source of truth (AN-2): a rebuild
// from the log restores every version and active-state transition.
func (o *Orchestrator) CreateProfile(ctx context.Context, tenantID, name string, spec json.RawMessage) (store.ProfileRecord, error) {
	return o.CreateProfileAtVersion(ctx, tenantID, name, spec, 0)
}

// CreateProfileAtVersion binds an edit to the active version read by its author.
// Zero preserves the existing behavior for new rules and callers without a base.
func (o *Orchestrator) CreateProfileAtVersion(ctx context.Context, tenantID, name string, spec json.RawMessage, expected int) (store.ProfileRecord, error) {
	rule, spec, err := profile.Decode(spec)
	if err != nil {
		return store.ProfileRecord{}, err
	}
	if err := rule.ValidateDefinition(); err != nil {
		return store.ProfileRecord{}, err
	}
	if spec, err = o.scopeNewApproval(ctx, tenantID, name, rule, spec); err != nil {
		return store.ProfileRecord{}, err
	}
	return o.createProfileVersionWithOptions(ctx, tenantID, name, spec, profileVersionOptions{ExpectedActiveVersion: expected})
}

func (o *Orchestrator) createProfileVersionWithOptions(ctx context.Context, tenantID, name string, spec json.RawMessage, opts profileVersionOptions) (store.ProfileRecord, error) {
	actor := ""
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = a.Subject
	}
	var rec store.ProfileRecord
	err := o.store.WithProjectionLock(ctx, func(ctx context.Context) error {
		if opts.ApprovalRequestID == "" {
			// Decide whether this is really a first save under the same lock
			// that appends its version. Only one caller can see an empty base.
			gated, base, err := o.profileEditPolicy(ctx, tenantID, name, spec)
			if err != nil {
				return err
			}
			// The same command run again after the approval: what it asks for is in
			// force, so it answers with that version and asks nobody again.
			if gated && base > 0 {
				applied, found, err := o.appliedProfileEdit(ctx, tenantID, name, actor, spec, opts)
				if err != nil {
					return err
				}
				if found {
					rec = applied
					return nil
				}
			}
			// Compare under the same lock as the review request. Never
			// relabel a draft with a version the author did not select.
			if opts.ExpectedActiveVersion != 0 && opts.ExpectedActiveVersion != base {
				return ErrProfileRestoreStale
			}
			if gated {
				opts.ExpectedActiveVersion = base
				req, err := o.requestProfileEditApproval(ctx, tenantID, name, spec, opts)
				if err != nil {
					return err
				}
				return &ProfileEditPendingError{Request: req}
			}
		} else {
			// Two reviewers reaching quorum at once both arrive here; the lock
			// serializes them and the second finds the request already issued.
			parked, err := o.store.GetProfileEditApproval(ctx, tenantID, opts.ApprovalRequestID)
			if err != nil {
				return err
			}
			if parked.State == "issued" && parked.ProfileID != "" {
				existing, err := o.store.GetProfileVersionByID(ctx, tenantID, parked.ProfileID)
				if err != nil {
					return err
				}
				rec = existing
				return nil
			}
			// A proposal against no active rule is valid only while the name
			// remains unused. Check again here in case another review won
			// after this reviewer's decision was recorded.
			if parked.ActiveVersion != parked.ExpectedActiveVersion {
				return ErrProfileRestoreStale
			}
			if parked.RestoredFromVersion > 0 && parked.ActiveVersion == parked.RestoredFromVersion {
				return ErrProfileRestoreAlreadyActive
			}
			count, err := o.independentProfileEditApprovalCount(ctx, tenantID, parked)
			if err != nil {
				return err
			}
			if count < parked.RequiredApprovals {
				return ErrProfileEditApprovalPending
			}
		}
		version, err := o.store.NextProfileVersion(ctx, tenantID, name)
		if err != nil {
			return err
		}
		rec = store.ProfileRecord{
			ID: uuid.NewString(), TenantID: tenantID, Name: name, Version: version,
			Spec: append(json.RawMessage(nil), spec...), Active: true, CreatedBy: actor,
		}
		evType := projections.EventProfileCreated
		if rec.Version > 1 {
			evType = projections.EventProfileUpdated
		}
		payload, err := json.Marshal(projections.ProfileVersioned{
			ID: rec.ID, Name: rec.Name, Version: rec.Version, Spec: rec.Spec,
			Active: rec.Active, CreatedBy: rec.CreatedBy,
			RestoredFromVersion:   opts.RestoredFromVersion,
			RestoreReason:         opts.RestoreReason,
			ExpectedActiveVersion: opts.ExpectedActiveVersion,
			ApprovalRequestID:     opts.ApprovalRequestID,
		})
		if err != nil {
			return err
		}
		ev, err := o.emitVersioned(ctx, evType, tenantID, projections.ProfileEventSchemaVersion, payload)
		if err != nil {
			return err
		}
		rec.CreatedAt = ev.Time
		// Return the projected PostgreSQL jsonb representation, not the caller's
		// byte ordering. ProfileSpecDigest is intentionally defined over the
		// stored canonical bytes so create, preview, approval, and recovery all
		// show the same digest for the same version.
		projected, err := o.store.GetProfileVersion(ctx, tenantID, name, rec.Version)
		if err != nil {
			return err
		}
		rec = projected
		return nil
	})
	if err != nil {
		return store.ProfileRecord{}, err
	}
	// An explicit RSA floor below the default raises a posture finding and a
	// compliant version resolves it (batch 14). The version is already
	// recorded, so a failure here is left to the lifecycle sweep.
	if _, err := o.ReconcileProfileRSAFloorPosture(ctx, tenantID); err != nil {
		slog.Default().Warn("profile RSA floor posture not reconciled; the lifecycle sweep retries it",
			slog.String("tenant_id", tenantID), slog.String("profile", name), slog.String("error", err.Error()))
	}
	return rec, nil
}

// PlanProfileRestore validates and describes an exact recovery without emitting
// an event or changing a projection. The returned source spec is certificate
// policy metadata, not credential or private-key material.
func (o *Orchestrator) PlanProfileRestore(ctx context.Context, tenantID, name string, sourceVersion, expectedActiveVersion int, reason string) (ProfileRestorePlan, error) {
	name = strings.TrimSpace(name)
	reason = strings.TrimSpace(reason)
	if name == "" || sourceVersion < 1 || expectedActiveVersion < 1 || reason == "" {
		return ProfileRestorePlan{}, fmt.Errorf("orchestrator: profile name, positive source/active versions, and recovery reason are required")
	}
	source, err := o.store.GetProfileVersion(ctx, tenantID, name, sourceVersion)
	if err != nil {
		return ProfileRestorePlan{}, err
	}
	if err := profile.ValidateStoredSpec(source.Spec); err != nil {
		return ProfileRestorePlan{}, fmt.Errorf("orchestrator: historical profile spec is invalid: %w", err)
	}
	active, err := o.store.GetActiveProfile(ctx, tenantID, name)
	if err != nil {
		return ProfileRestorePlan{}, err
	}
	if active.Version != expectedActiveVersion {
		return ProfileRestorePlan{}, ErrProfileRestoreStale
	}
	if active.Version == sourceVersion {
		return ProfileRestorePlan{}, ErrProfileRestoreAlreadyActive
	}
	nextVersion, err := o.store.NextProfileVersion(ctx, tenantID, name)
	if err != nil {
		return ProfileRestorePlan{}, err
	}
	digest := store.ProfileSpecDigest(source.Spec)
	fingerprintInput, err := json.Marshal(struct {
		Capability            string `json:"capability"`
		TenantID              string `json:"tenant_id"`
		Name                  string `json:"name"`
		SourceVersion         int    `json:"source_version"`
		ExpectedActiveVersion int    `json:"expected_active_version"`
		Reason                string `json:"reason"`
		SourceSpecDigest      string `json:"source_spec_digest"`
	}{
		Capability: "certificate_profile_recovery", TenantID: tenantID, Name: name,
		SourceVersion: sourceVersion, ExpectedActiveVersion: expectedActiveVersion,
		Reason: reason, SourceSpecDigest: digest,
	})
	if err != nil {
		return ProfileRestorePlan{}, err
	}
	return ProfileRestorePlan{
		Capability: "certificate_profile_recovery", Operation: "restore_as_new_version", Ready: true,
		Name: name, SourceVersion: sourceVersion, ActiveVersion: active.Version, NextVersion: nextVersion,
		Reason: reason, SourceSpecDigest: digest,
		RequestFingerprint: "sha256:" + crypto.SHA256Hex(fingerprintInput), RequiredPermission: "profiles:write",
		Changes:           []string{fmt.Sprintf("Create profile %s version %d from reviewed historical version %d", name, nextVersion, sourceVersion), fmt.Sprintf("Make version %d active and retain version %d as immutable history", nextVersion, active.Version)},
		Risks:             []string{"New issuance uses the restored rule after confirmation; certificates already issued keep their original profile-version evidence", "A concurrent profile change makes this receipt stale and the mutation fails closed"},
		VerificationSteps: []string{fmt.Sprintf("Confirm version %d is active and its spec digest is %s", nextVersion, digest), "Confirm prior versions remain readable and inactive", "Issue a test certificate and verify it records the restored profile version"},
		PreviewWrites:     []string{}, PreviewExternalEffects: []string{},
		SourceSpec: append(json.RawMessage(nil), source.Spec...),
	}, nil
}

// RestoreProfileVersion copies a reviewed historical spec into one new active
// event-sourced version. It never mutates or reactivates the historical row.
func (o *Orchestrator) RestoreProfileVersion(ctx context.Context, tenantID, name string, sourceVersion, expectedActiveVersion int, reason string) (store.ProfileRecord, error) {
	plan, err := o.PlanProfileRestore(ctx, tenantID, name, sourceVersion, expectedActiveVersion, reason)
	if err != nil {
		return store.ProfileRecord{}, err
	}
	opts := profileVersionOptions{
		RestoredFromVersion: plan.SourceVersion, RestoreReason: plan.Reason,
		ExpectedActiveVersion: plan.ActiveVersion,
	}
	// A restore always replaces an active rule. Preserve the base version
	// the operator previewed, even if the rule changed in the meantime.
	req, err := o.requestProfileEditApproval(ctx, tenantID, plan.Name, plan.SourceSpec, opts)
	if err != nil {
		return store.ProfileRecord{}, err
	}
	return store.ProfileRecord{}, &ProfileEditPendingError{Request: req}
}

// ProfileApprovalRequirement resolves the active certificate profile bound to an
// identity and reports whether it requires dual-control issuance approval.
func (o *Orchestrator) ProfileApprovalRequirement(ctx context.Context, tenantID, identityID string) (ProfileApprovalRequirement, error) {
	identity, err := o.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return ProfileApprovalRequirement{}, err
	}
	profileName, err := o.IdentityProfileName(ctx, tenantID, identity)
	if err != nil {
		return ProfileApprovalRequirement{}, err
	}
	return o.ProfileApprovalRequirementByName(ctx, tenantID, profileName)
}

// IdentityProfileName returns the profile a renewal of the identity uses: the one its
// attributes name, else the one its first issuance recorded. Empty means none.
func (o *Orchestrator) IdentityProfileName(ctx context.Context, tenantID string, identity store.Identity) (string, error) {
	name, err := profileNameFromIdentityAttributes(identity.Attributes)
	if err != nil || name != "" {
		return name, err
	}
	return o.retainedIdentityProfile(ctx, tenantID, identity.ID)
}

// ProfileApprovalRequirementByName resolves a configured/default profile when
// an identity has no explicit profile attribute. This keeps the policy label and
// the issuance semantics on the same exact stored revision.
func (o *Orchestrator) ProfileApprovalRequirementByName(ctx context.Context, tenantID, profileName string) (ProfileApprovalRequirement, error) {
	profileName = strings.TrimSpace(profileName)
	if profileName == "" {
		return defaultProfileApprovalRequirement(""), nil
	}
	rec, err := o.store.GetActiveProfile(ctx, tenantID, profileName)
	if err != nil {
		if store.IsNotFound(err) {
			return ProfileApprovalRequirement{}, &ProfileNotActiveError{Name: profileName}
		}
		return ProfileApprovalRequirement{}, err
	}
	requires, err := profileSpecRequiresApproval(rec.Spec)
	if err != nil {
		return ProfileApprovalRequirement{}, err
	}
	requirement := defaultProfileApprovalRequirement(profileName)
	requirement.ProfileID = rec.ID
	requirement.ProfileVersion = rec.Version
	requirement.ProfileSpecDigest = store.ProfileSpecDigest(rec.Spec)
	requirement.RequiresApproval = requires
	var resolved profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &resolved); err != nil {
		return ProfileApprovalRequirement{}, fmt.Errorf("orchestrator: decode profile issuance policy: %w", err)
	}
	lifetime, err := IdentityIssuanceLifetime(profileName, time.Duration(resolved.DefaultValidity), time.Duration(resolved.MaxValidity))
	if err != nil {
		return ProfileApprovalRequirement{}, err
	}
	requirement.RequestedTTLSeconds = int64(lifetime.Requested / time.Second)
	requirement.EffectiveTTLSeconds = int64(lifetime.Effective / time.Second)
	requirement.LifetimeReason = lifetime.Reason
	requirement.DefaultValiditySet = resolved.DefaultValidity > 0
	return requirement, nil
}

// IdentityIssuanceLifetime is the validity the implicit identity request asks
// for: the profile's default_validity, or 30 days, cut to the exact rule's
// maximum. The approval binding records whole seconds, so preview must round
// down the same way. Explicit protocol TTL requests still undergo validation
// as supplied by their callers.
func IdentityIssuanceLifetime(profileName string, defaultValidity, maxValidity time.Duration) (profile.Lifetime, error) {
	rule := profile.CertificateProfile{Name: profileName, DefaultValidity: profile.Duration(defaultValidity), MaxValidity: profile.Duration(maxValidity)}
	lifetime := rule.LifetimeFor(0)
	if lifetime.Effective < time.Second {
		return profile.Lifetime{}, fmt.Errorf("orchestrator: profile %q max_validity is below one second", profileName)
	}
	lifetime.Requested = lifetime.Requested.Truncate(time.Second)
	lifetime.Effective = lifetime.Effective.Truncate(time.Second)
	return lifetime, nil
}

func defaultProfileApprovalRequirement(profileName string) ProfileApprovalRequirement {
	seconds := int64(DefaultIdentityIssuanceTTL / time.Second)
	return ProfileApprovalRequirement{
		ProfileName: strings.TrimSpace(profileName), RequestedTTLSeconds: seconds,
		EffectiveTTLSeconds: seconds,
	}
}

// ProfileNotActiveError names a certificate profile an identity or the served
// default refers to that has no active revision in the tenant. It used to
// surface as a bare "resource not found" on the issuance, deploy and
// enrollment paths (B6-2 lead), where the resource the caller named was the
// identity or target, not the profile.
type ProfileNotActiveError struct{ Name string }

func (e *ProfileNotActiveError) Error() string {
	return fmt.Sprintf("certificate profile %q has no active revision in this tenant; create or activate the profile, or clear profile_name on the identity; nothing was queued or changed", e.Name)
}

// ValidateIdentityProfile refuses identity attributes that name a certificate
// profile with no active revision, so the gap is reported at creation rather
// than at the first issuance. Attributes without a profile name pass.
func (o *Orchestrator) ValidateIdentityProfile(ctx context.Context, tenantID string, attrs json.RawMessage) error {
	name, err := profileNameFromIdentityAttributes(attrs)
	if err != nil || name == "" {
		return err
	}
	_, err = o.ProfileApprovalRequirementByName(ctx, tenantID, name)
	return err
}

func profileNameFromIdentityAttributes(attrs json.RawMessage) (string, error) {
	if len(attrs) == 0 {
		return "", nil
	}
	var probe struct {
		ProfileName string `json:"profile_name"`
		Profile     string `json:"profile"`
	}
	if err := json.Unmarshal(attrs, &probe); err != nil {
		return "", fmt.Errorf("orchestrator: decode identity profile binding: %w", err)
	}
	if name := strings.TrimSpace(probe.ProfileName); name != "" {
		return name, nil
	}
	return strings.TrimSpace(probe.Profile), nil
}

// ProfileEditRequiresApproval reports whether saving spec as the profile name
// would wait for a second operator's approval rather than take effect.
func (o *Orchestrator) ProfileEditRequiresApproval(ctx context.Context, tenantID, name string, spec json.RawMessage) (bool, error) {
	gated, _, err := o.profileEditPolicy(ctx, tenantID, name, spec)
	return gated, err
}

func (o *Orchestrator) profileEditPolicy(ctx context.Context, tenantID, name string, spec json.RawMessage) (bool, int, error) {
	active, err := o.store.GetActiveProfile(ctx, tenantID, name)
	if store.IsNotFound(err) {
		gated, err := o.newProfileRequiresApproval(ctx, tenantID, spec)
		return gated, 0, err
	}
	if err != nil {
		return false, 0, err
	}
	// Every revision of an active rule can change what will be signed. The
	// requires_approval field controls each certificate request, not whether an
	// administrator may alter the rule without independent review.
	return true, active.Version, nil
}

// newProfileRequiresApproval reports whether a rule under a new name waits for a second
// person. It does when it asks for one per certificate, and where two people decide (the
// installation asks for approval, or a rule does) when it grants more than every rule that
// exists. Otherwise one person could add a rule beside a reviewed one and issue under it
// alone. The first rule has nothing to be compared with.
func (o *Orchestrator) newProfileRequiresApproval(ctx context.Context, tenantID string, spec json.RawMessage) (bool, error) {
	proposed, err := profileSpecRequiresApproval(spec)
	if err != nil || proposed {
		return proposed, err
	}
	records, err := o.store.ListProfiles(ctx, tenantID)
	if err != nil || len(records) == 0 {
		return false, err
	}
	var candidate profile.CertificateProfile
	if err := json.Unmarshal(spec, &candidate); err != nil {
		return false, fmt.Errorf("orchestrator: decode the new rule: %w", err)
	}
	twoPeople, covered, now := o.twoPersonRules, false, time.Now()
	for _, record := range records {
		var existing profile.CertificateProfile
		if err := json.Unmarshal(record.Spec, &existing); err != nil {
			return false, fmt.Errorf("orchestrator: decode rule %s: %w", record.Name, err)
		}
		twoPeople = twoPeople || existing.RequiresApproval
		covered = covered || candidate.GrantsWithin(existing, now)
	}
	return twoPeople && !covered, nil
}

func profileSpecRequiresApproval(spec json.RawMessage) (bool, error) {
	var probe struct {
		RequiresApproval bool `json:"requires_approval"`
	}
	if err := json.Unmarshal(spec, &probe); err != nil {
		return false, fmt.Errorf("orchestrator: decode profile approval policy: %w", err)
	}
	return probe.RequiresApproval, nil
}

func (o *Orchestrator) requestProfileEditApproval(ctx context.Context, tenantID, name string, spec json.RawMessage, opts profileVersionOptions) (approval.Request, error) {
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject == "" {
		return approval.Request{}, fmt.Errorf("orchestrator: profile edit approval requires an authenticated requester")
	}
	now := time.Now().UTC()
	if waiting, err := o.sameWaitingProfileEdit(ctx, tenantID, name, actor.Subject, spec, opts, now); err != nil || waiting != nil {
		if err != nil {
			return approval.Request{}, err
		}
		return *waiting, nil
	}
	req := approval.Request{
		ID: uuid.NewString(), TenantID: tenantID, Kind: approval.KindProfileEdit,
		Resource: "profile:" + name, Requester: actor.Subject, RequiredApprovals: 1,
		State: approval.StateAwaitingApproval, Payload: append(json.RawMessage(nil), spec...),
		CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}
	entry := approvalProfileEditRequest{
		Request: req, Name: name, Spec: append(json.RawMessage(nil), spec...),
		RestoredFromVersion:   opts.RestoredFromVersion,
		RestoreReason:         opts.RestoreReason,
		ExpectedActiveVersion: opts.ExpectedActiveVersion,
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return approval.Request{}, err
	}
	// The event is the record: its inline projection parks the request in
	// profile_edit_approvals, where every replica and every restart finds it.
	if _, err := o.emit(ctx, eventProfileEditApprovalRequested, tenantID, payload); err != nil {
		return approval.Request{}, err
	}
	return req, nil
}

// appliedProfileEdit returns the version in force when it is exactly what this person
// asked for and another person approved.
func (o *Orchestrator) appliedProfileEdit(ctx context.Context, tenantID, name, requester string, spec json.RawMessage, opts profileVersionOptions) (store.ProfileRecord, bool, error) {
	requests, err := o.ListProfileEditApprovals(ctx, tenantID)
	if err != nil {
		return store.ProfileRecord{}, false, err
	}
	active, err := o.store.GetActiveProfile(ctx, tenantID, name)
	if err != nil {
		return store.ProfileRecord{}, false, err
	}
	for _, r := range requests {
		if r.ProfileID != active.ID || r.Requester != requester || r.RestoredFromVersion != opts.RestoredFromVersion || r.RestoreReason != opts.RestoreReason {
			continue
		}
		same, err := sameProfileSpec(spec, r.Spec)
		if err != nil || same {
			return active, same, err
		}
	}
	return store.ProfileRecord{}, false, nil
}

func sameProfileSpec(a, b json.RawMessage) (bool, error) {
	var left, right any
	if err := json.Unmarshal(a, &left); err != nil {
		return false, fmt.Errorf("orchestrator: decode the proposed certificate profile: %w", err)
	}
	if err := json.Unmarshal(b, &right); err != nil {
		return false, fmt.Errorf("orchestrator: decode a certificate profile request: %w", err)
	}
	return reflect.DeepEqual(left, right), nil
}

// sameWaitingProfileEdit returns the request with which this person already asks for exactly
// this change, so that asking again does not put the same decision before the reviewers twice.
func (o *Orchestrator) sameWaitingProfileEdit(ctx context.Context, tenantID, name, requester string, spec json.RawMessage, opts profileVersionOptions, now time.Time) (*approval.Request, error) {
	waiting, err := o.ListProfileEditApprovals(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var asked any
	if err := json.Unmarshal(spec, &asked); err != nil {
		return nil, fmt.Errorf("orchestrator: decode the proposed certificate profile: %w", err)
	}
	for _, r := range waiting {
		if r.Name != name || r.Requester != requester || r.RestoredFromVersion != opts.RestoredFromVersion || r.RestoreReason != opts.RestoreReason ||
			r.ExpectedActiveVersion != opts.ExpectedActiveVersion || ProfileEditApprovalState(r, now) != string(approval.StateAwaitingApproval) {
			continue
		}
		var parked any
		if err := json.Unmarshal(r.Spec, &parked); err != nil {
			return nil, fmt.Errorf("orchestrator: decode the waiting certificate profile %s: %w", r.ID, err)
		}
		if reflect.DeepEqual(asked, parked) {
			return &approval.Request{
				ID: r.ID, TenantID: tenantID, Kind: approval.KindProfileEdit, Resource: "profile:" + name, Requester: requester,
				RequiredApprovals: r.RequiredApprovals, State: approval.StateAwaitingApproval, Payload: r.Spec, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
			}, nil
		}
	}
	return nil, nil
}

// ErrProfileEditApprovalUnknown reports an approval id the tenant does not own.
var ErrProfileEditApprovalUnknown = errors.New("orchestrator: unknown profile edit approval request")

// ErrProfileEditApprovalExpired reports a parked request past its 24-hour window.
var ErrProfileEditApprovalExpired = errors.New("orchestrator: profile edit approval request expired")

// ErrProfileEditApprovalDecided reports a refusal of a request that was already applied.
var ErrProfileEditApprovalDecided = errors.New("orchestrator: the profile edit was already applied")

// ErrProfileEditSelfApproval reports the requester approving their own edit.
var ErrProfileEditSelfApproval = errors.New("orchestrator: requester cannot approve own profile edit (dual control)")

// ErrProfileEditApprovalPending means the recorded decisions do not contain
// enough reviewers independent of the requester and their token minters.
var ErrProfileEditApprovalPending = errors.New("orchestrator: profile edit approval needs independent reviewers")

func (o *Orchestrator) independentProfileEditApprovalCount(ctx context.Context, tenantID string, parked store.ProfileEditApproval) (int, error) {
	count := 0
	for _, decision := range parked.Approvals {
		if decision.Decision == "approve" && decision.SoleOperator {
			// A recorded single-operator approval stands for the whole count.
			return parked.RequiredApprovals, nil
		}
		if decision.Decision != "approve" || authz.SameApprovalPrincipal(decision.Approver, parked.Requester) {
			continue
		}
		minter, err := o.store.DelegatedTokenMinterMatches(ctx, tenantID, parked.Requester, []string{decision.Approver})
		if err != nil {
			return 0, err
		}
		if !minter {
			count++
		}
	}
	return count, nil
}

func (o *Orchestrator) effectiveProfileEditApproval(ctx context.Context, tenantID string, parked store.ProfileEditApproval) (store.ProfileEditApproval, error) {
	if (parked.State == string(approval.StateAwaitingApproval) || parked.State == string(approval.StateApproved)) &&
		parked.ActiveVersion != parked.ExpectedActiveVersion {
		// Keep the original request in history, including a first proposal
		// that lost to another first activation of the same name.
		parked.State = "superseded"
		return parked, nil
	}
	if parked.State != "approved" {
		return parked, nil
	}
	count, err := o.independentProfileEditApprovalCount(ctx, tenantID, parked)
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	if count < parked.RequiredApprovals {
		parked.State = string(approval.StateAwaitingApproval)
	}
	return parked, nil
}

// ProfileEditApprovalState reads the served state of a parked request: the
// projected state, or "expired" when it is still awaiting approval past its
// window.
func ProfileEditApprovalState(r store.ProfileEditApproval, now time.Time) string {
	if r.State == string(approval.StateAwaitingApproval) && !now.Before(r.ExpiresAt) {
		return string(approval.StateExpired)
	}
	return r.State
}

// ListProfileEditApprovals returns the tenant's parked profile create/edit
// approval requests, oldest first, from the projection (DP2-057, OPP-R09).
func (o *Orchestrator) ListProfileEditApprovals(ctx context.Context, tenantID string) ([]store.ProfileEditApproval, error) {
	rows, err := o.store.ListProfileEditApprovals(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		rows[i], err = o.effectiveProfileEditApproval(ctx, tenantID, rows[i])
		if err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// GetProfileEditApproval returns one parked request of the tenant.
func (o *Orchestrator) GetProfileEditApproval(ctx context.Context, tenantID, requestID string) (store.ProfileEditApproval, error) {
	r, err := o.store.GetProfileEditApproval(ctx, tenantID, requestID)
	if errors.Is(err, store.ErrProfileEditApprovalNotFound) {
		return store.ProfileEditApproval{}, ErrProfileEditApprovalUnknown
	}
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	return o.effectiveProfileEditApproval(ctx, tenantID, r)
}

// ApproveProfileEdit records a non-requester approval and applies the queued
// profile spec when quorum is reached. The decision is an event; the projection
// carries the state, so the same call on any replica, or after a restart, sees
// the same request and an identical decision is absorbed rather than doubled.
func (o *Orchestrator) ApproveProfileEdit(ctx context.Context, tenantID, requestID, approver string) (store.ProfileEditApproval, error) {
	return o.ApproveProfileEditAs(ctx, tenantID, requestID, approver, false)
}

// ApproveProfileEditAs is ApproveProfileEdit with the explicit single-operator
// mark. With soleOperator the approver must be the requester and the tenant must
// hold single-operator standing; the approval is recorded with sole_operator and
// stands for the whole required count. Without it, nothing changes.
func (o *Orchestrator) ApproveProfileEditAs(ctx context.Context, tenantID, requestID, approver string, soleOperator bool) (store.ProfileEditApproval, error) {
	if approver == "" {
		if actor, ok := events.ActorFromContext(ctx); ok {
			approver = actor.Subject
		}
	}
	if approver == "" {
		return store.ProfileEditApproval{}, fmt.Errorf("orchestrator: profile edit approval requires an authenticated approver")
	}
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return store.ProfileEditApproval{}, err
	}
	parked, err := o.GetProfileEditApproval(ctx, tenantID, requestID)
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	now := time.Now().UTC()
	switch ProfileEditApprovalState(parked, now) {
	case string(approval.StateIssued), string(approval.StateDenied):
		return parked, nil
	case "superseded":
		return parked, ErrProfileRestoreStale
	case string(approval.StateExpired):
		return parked, ErrProfileEditApprovalExpired
	}
	own, err := o.store.OwnRequest(ctx, tenantID, parked.Requester, approver)
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	if soleOperator {
		if !own {
			return parked, store.ErrApprovalSoleOperatorNotRequester
		}
		standing, err := o.store.SingleOperatorStanding(ctx, tenantID, approver, authz.ApprovalProfiles)
		if err != nil {
			return store.ProfileEditApproval{}, err
		}
		if !standing {
			return parked, store.ErrApprovalSoleOperatorUnavailable
		}
	}
	if !soleOperator && own {
		payload, _ := json.Marshal(map[string]string{"id": parked.ID, "approver": approver, "reason": "self-approval"})
		if _, err := o.emit(ctx, eventProfileEditApprovalRefused, tenantID, payload); err != nil {
			return store.ProfileEditApproval{}, err
		}
		return parked, ErrProfileEditSelfApproval
	}
	alreadyApproved := false
	for _, a := range parked.Approvals {
		if authz.SameApprovalPrincipal(a.Approver, approver) && a.Decision == "approve" {
			alreadyApproved = true
		}
	}
	if !alreadyApproved {
		approvedFields := map[string]any{
			"id": parked.ID, "approver": approver, "requester": parked.Requester, "resource": "profile:" + parked.Name,
		}
		if soleOperator {
			approvedFields["sole_operator"] = true
		}
		approvedPayload, err := json.Marshal(approvedFields)
		if err != nil {
			return store.ProfileEditApproval{}, err
		}
		if _, err := o.emit(ctx, eventProfileEditApprovalApproved, tenantID, approvedPayload); err != nil {
			return store.ProfileEditApproval{}, err
		}
		parked, err = o.GetProfileEditApproval(ctx, tenantID, requestID)
		if err != nil {
			return store.ProfileEditApproval{}, err
		}
	}
	count, err := o.independentProfileEditApprovalCount(ctx, tenantID, parked)
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	if count < parked.RequiredApprovals {
		return parked, nil
	}
	// Quorum: apply the queued spec as the new active version. The version event
	// carries the request id, so the projection closes the request; a replica
	// that lost the race finds it issued under the projection lock and returns
	// the version the winner created.
	if _, err := o.createProfileVersionWithOptions(ctx, tenantID, parked.Name, parked.Spec, profileVersionOptions{
		RestoredFromVersion:   parked.RestoredFromVersion,
		RestoreReason:         parked.RestoreReason,
		ExpectedActiveVersion: parked.ExpectedActiveVersion,
		ApprovalRequestID:     parked.ID,
	}); err != nil {
		return parked, err
	}
	return o.GetProfileEditApproval(ctx, tenantID, requestID)
}

// DenyProfileEdit ends a parked request without applying it. The requester's own denial
// takes the request back. Repeating it, or denying an ended request, changes nothing.
func (o *Orchestrator) DenyProfileEdit(ctx context.Context, tenantID, requestID, subject, reason string) (store.ProfileEditApproval, error) {
	parked, err := o.GetProfileEditApproval(ctx, tenantID, requestID)
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	switch ProfileEditApprovalState(parked, time.Now().UTC()) {
	case string(approval.StateIssued):
		return parked, ErrProfileEditApprovalDecided
	case string(approval.StateDenied):
		return parked, nil
	case string(approval.StateExpired):
		return parked, ErrProfileEditApprovalExpired
	}
	withdrawn, err := o.store.OwnRequest(ctx, tenantID, parked.Requester, subject)
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	// Taking a proposal back is the proposer's own act; refusing it is a decision.
	if !withdrawn {
		if err := authz.MayDecide(ctx, tenantID); err != nil {
			return store.ProfileEditApproval{}, err
		}
	}
	payload, err := json.Marshal(projections.ProfileEditApprovalDenied{
		ID: parked.ID, Approver: subject, Requester: parked.Requester, Resource: "profile:" + parked.Name,
		Reason: reason, Withdrawn: withdrawn,
	})
	if err != nil {
		return store.ProfileEditApproval{}, err
	}
	if _, err := o.emit(ctx, projections.EventProfileEditApprovalDenied, tenantID, payload); err != nil {
		return store.ProfileEditApproval{}, err
	}
	return o.GetProfileEditApproval(ctx, tenantID, requestID)
}

// CreateOwner records an owner.created event and returns the new owner.
func (o *Orchestrator) CreateOwner(ctx context.Context, tenantID, kind, name, email string) (store.Owner, error) {
	id := uuid.NewString()
	payload, err := json.Marshal(projections.OwnerCreated{ID: id, Kind: kind, Name: name, Email: email})
	if err != nil {
		return store.Owner{}, err
	}
	ev, err := o.emit(ctx, projections.EventOwnerCreated, tenantID, payload)
	if err != nil {
		return store.Owner{}, err
	}
	return store.Owner{ID: id, TenantID: tenantID, Kind: store.OwnerKind(kind), Name: name, Email: email, CreatedAt: ev.Time}, nil
}

// EnsureOwner records an owner.created event with a caller-provided stable ID
// only when that owner is absent. It is used by served system-owned identities
// whose graph node must be deterministic across retries and rebuilds.
func (o *Orchestrator) EnsureOwner(ctx context.Context, tenantID, id string, kind store.OwnerKind, name, email string) (store.Owner, error) {
	existing, err := o.store.GetOwner(ctx, tenantID, id)
	if err == nil {
		return existing, nil
	}
	if !store.IsNotFound(err) {
		return store.Owner{}, err
	}
	payload, err := json.Marshal(projections.OwnerCreated{ID: id, Kind: string(kind), Name: name, Email: email})
	if err != nil {
		return store.Owner{}, err
	}
	ev, err := o.emit(ctx, projections.EventOwnerCreated, tenantID, payload)
	if err != nil {
		return store.Owner{}, err
	}
	return store.Owner{ID: id, TenantID: tenantID, Kind: kind, Name: name, Email: email, CreatedAt: ev.Time}, nil
}

// UpdateOwner records an owner.updated event. It returns a not-found error
// (mapped to 404) when the owner does not exist, without emitting an event — so
// a no-op never produces a spurious event.
func (o *Orchestrator) UpdateOwner(ctx context.Context, tenantID, id, kind, name, email string) error {
	return o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		if _, err := o.store.GetOwner(lockCtx, tenantID, id); err != nil {
			return err
		}
		payload, err := json.Marshal(projections.OwnerUpdated{ID: id, Kind: kind, Name: name, Email: email})
		if err != nil {
			return err
		}
		_, err = o.emit(lockCtx, projections.EventOwnerUpdated, tenantID, payload)
		return err
	})
}

// OwnerHasIdentitiesError refuses an owner deletion while identities still name
// the owner: removing the owner would leave them without one. Open counts those
// that are neither revoked nor retired; the others keep the owner for their history.
type OwnerHasIdentitiesError struct{ Identities, Open int }

func (e *OwnerHasIdentitiesError) Error() string {
	return fmt.Sprintf("orchestrator: owner still owns %d identities", e.Identities)
}

// DeleteOwner records an owner.deleted event (404 if absent, no event emitted;
// an *OwnerHasIdentitiesError, also with no event, while identities name it).
func (o *Orchestrator) DeleteOwner(ctx context.Context, tenantID, id string) error {
	return o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		if _, err := o.store.GetOwner(lockCtx, tenantID, id); err != nil {
			return err
		}
		if n, err := o.store.CountIdentitiesBound(lockCtx, tenantID, store.IdentitiesByOwner, id); err != nil {
			return err
		} else if n > 0 {
			open, err := o.store.CountIdentitiesBound(lockCtx, tenantID, store.OpenIdentitiesByOwner, id)
			if err != nil {
				return err
			}
			return &OwnerHasIdentitiesError{Identities: n, Open: open}
		}
		payload, err := json.Marshal(projections.OwnerDeleted{ID: id})
		if err != nil {
			return err
		}
		_, err = o.emit(lockCtx, projections.EventOwnerDeleted, tenantID, payload)
		return err
	})
}

// ErasePrivacySubject is the one-shot internal form retained for callers that do
// not sit behind the served Idempotency-Key wall. The served API uses
// ErasePrivacySubjectBound so retries address one durable event.
func (o *Orchestrator) ErasePrivacySubject(ctx context.Context, tenantID, subject, reason string) (store.PrivacySubjectErasure, error) {
	nonce := events.NewID()
	return o.erasePrivacySubjectBound(
		ctx, tenantID, subject, reason,
		"orchestrator-one-shot:"+nonce,
		PrivacySubjectErasureIdentityFor(tenantID, nonce, "orchestrator-one-shot:"+nonce), nil,
	)
}

// ErasePrivacySubjectBound is a crash-resumable AN-5 receiver. Its immutable
// event ID is derived from tenant + raw Idempotency-Key, while requestBinding
// proves the authenticated caller and canonical body that own that key.
func (o *Orchestrator) ErasePrivacySubjectBound(
	ctx context.Context,
	tenantID, subject, reason, idempotencyKey, requestBinding string,
) (store.PrivacySubjectErasure, error) {
	if idempotencyKey == "" || requestBinding == "" {
		return store.PrivacySubjectErasure{}, errors.New("orchestrator: bound privacy erasure requires idempotency key and request binding")
	}
	return o.erasePrivacySubjectBound(
		ctx, tenantID, subject, reason,
		requestBinding,
		PrivacySubjectErasureIdentityFor(tenantID, idempotencyKey, requestBinding), nil,
	)
}

// ErasePrivacySubjectReviewed is ErasePrivacySubjectBound with an admission
// check (C0116). admit runs after recovery and before any replacement history
// is staged, only when this command starts a new erasure: a command that
// already completed, or was finished by recovery, is returned without it.
func (o *Orchestrator) ErasePrivacySubjectReviewed(
	ctx context.Context,
	tenantID, subject, reason, idempotencyKey, requestBinding string,
	admit func(context.Context) error,
) (store.PrivacySubjectErasure, error) {
	if idempotencyKey == "" || requestBinding == "" || admit == nil {
		return store.PrivacySubjectErasure{}, errors.New("orchestrator: reviewed privacy erasure requires idempotency key, request binding and admission check")
	}
	return o.erasePrivacySubjectBound(
		ctx, tenantID, subject, reason,
		requestBinding,
		PrivacySubjectErasureIdentityFor(tenantID, idempotencyKey, requestBinding), admit,
	)
}

func (o *Orchestrator) erasePrivacySubjectBound(
	ctx context.Context,
	tenantID, subject, reason string,
	requestBinding string,
	identity PrivacySubjectErasureIdentity,
	admit func(context.Context) error,
) (store.PrivacySubjectErasure, error) {
	// An erasure ends a member's access and takes a name out of the history, so it answers
	// for both to whoever may decide who is a member.
	if err := authz.MayWrite(ctx, tenantID, "who is a member"); err != nil {
		return store.PrivacySubjectErasure{}, err
	}
	if err := events.ValidateTenantDataRewriteOptions(o.tenantDataRewrite...); err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf("orchestrator: privacy subject erasure proof preflight: %w", err)
	}
	if err := o.log.HistoryRewriteReady(); err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf("orchestrator: privacy subject erasure log preflight: %w", err)
	}
	// The command knows the name; the events carry only its reference. The unfinished erasure
	// that is ended first can be this one, asked for again.
	ctx = store.WithErasedSubject(ctx, subject)
	if _, err := o.RecoverPrivacySubjectErasurePreparations(ctx); err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf(
			"orchestrator: recover unfinished privacy subject erasure before new command: %w", err,
		)
	}

	if authoritative, found, err := o.recoverPrivacyErasure(
		ctx, tenantID, subject, identity, requestBinding,
	); err != nil {
		return store.PrivacySubjectErasure{}, err
	} else if found {
		return authoritative, nil
	}
	// C0116: admission runs before any replacement history is staged, so a
	// refused command leaves nothing behind for recovery to finish.
	if admit != nil {
		if err := admit(ctx); err != nil {
			return store.PrivacySubjectErasure{}, err
		}
	}

	// Keep the durable-state recheck, selector read, and deterministic append
	// inside the same deployment-wide rewrite-operation lease. A second replica
	// can neither pass the recheck nor race beyond JetStream's finite dedup window
	// before this operation projection commits.
	var (
		authoritative   store.PrivacySubjectErasure
		prepared        store.PrivacySubjectErasurePreparation
		alreadyComplete bool
	)
	err := o.log.PseudonymizeSubjectWithPreparationAndCompletion(
		ctx,
		tenantID,
		subject,
		func(preparationCtx context.Context, report events.TenantDataRewriteReport) error {
			// Another replica can finish while this caller waits for the exclusive
			// history-operation lease. Recheck inside the lease before creating any
			// new preparation; an already-projected operation needs only the no-op
			// completion path below.
			if recovered, found, err := o.recoverPrivacyErasure(
				preparationCtx, tenantID, subject, identity, requestBinding,
			); err != nil {
				return err
			} else if found {
				authoritative = recovered
				alreadyComplete = true
				return nil
			}
			requestedByRef := ""
			if actor, ok := events.ActorFromContext(preparationCtx); ok {
				requestedByRef = privacy.SubjectRef(tenantID, actor.Subject)
			}
			candidate := store.PrivacySubjectErasurePreparation{
				PrivacySubjectErasure: store.PrivacySubjectErasure{
					TenantID: tenantID, SubjectRef: privacy.SubjectRef(tenantID, subject),
					RequestedByRef: requestedByRef,
					Reason:         sanitizePrivacyErasureText(tenantID, subject, reason),
					ErasedAt:       time.Now().UTC(),
				},
				OperationID: identity.OperationID, RequestBinding: requestBinding,
				EventID:            identity.EventID,
				RewriteOperationID: report.OperationID,
				TargetGeneration:   report.TargetGeneration,
				EventActor:         sanitizedPrivacyErasureActor(preparationCtx, tenantID, subject),
			}
			var err error
			prepared, err = o.store.PreparePrivacySubjectErasureWithSchedulerResolver(
				preparationCtx, tenantID, subject, candidate,
				o.durableIdem.ResolveSecretRotationSchedulePrivacyOuter,
				func(receiptCtx context.Context, tx pgx.Tx) error {
					return o.store.RebindCertificateMetadataPrivacyReceiptsTx(receiptCtx, tx, tenantID, subject, o.log.ReplayThrough)
				})
			if err != nil {
				return fmt.Errorf("orchestrator: prepare privacy subject erasure: %w", err)
			}
			return nil
		},
		func(completionCtx context.Context) error {
			if alreadyComplete {
				return nil
			}
			completed, completionErr := o.completePreparedPrivacySubjectErasure(
				completionCtx, prepared,
			)
			authoritative = completed
			return completionErr
		},
		o.tenantDataRewrite...,
	)
	if err != nil {
		return store.PrivacySubjectErasure{}, err
	}
	return authoritative, nil
}

// RecoverPrivacySubjectErasurePreparations autonomously finishes every
// independently durable SQL preparation before snapshot restore or ordinary
// recovery publishers run. Log.Open has already recovered any signed staged
// target; this method proves that exact generation, reconstructs the canonical
// completion event entirely from non-PII preparation data, and retires the row
// atomically with projection.
func (o *Orchestrator) RecoverPrivacySubjectErasurePreparations(
	ctx context.Context,
) (int, error) {
	if o == nil || o.log == nil || o.store == nil {
		return 0, errors.New("orchestrator: privacy preparation recovery is not configured")
	}
	completed := 0
	err := o.log.WithHistoryOperation(ctx, func(operationCtx context.Context) error {
		keys, err := o.store.ListPrivacySubjectErasurePreparationKeysSystem(operationCtx)
		if err != nil {
			return fmt.Errorf("orchestrator: list privacy erasure preparations: %w", err)
		}
		for _, key := range keys {
			prepared, err := o.store.GetPrivacySubjectErasurePreparation(
				operationCtx, key.TenantID, key.OperationID,
			)
			if errors.Is(err, pgx.ErrNoRows) {
				// Another replica completed this exact marker after the system
				// inventory. The operation lock normally prevents that, but the
				// missing row is still an already-safe outcome.
				continue
			}
			if err != nil {
				return fmt.Errorf("orchestrator: load privacy erasure preparation: %w", err)
			}
			if _, err := o.completePreparedPrivacySubjectErasure(operationCtx, prepared); err != nil {
				return fmt.Errorf(
					"orchestrator: complete privacy erasure preparation %s: %w",
					prepared.OperationID, err,
				)
			}
			completed++
		}
		return nil
	})
	return completed, err
}

func (o *Orchestrator) completePreparedPrivacySubjectErasure(
	ctx context.Context,
	prepared store.PrivacySubjectErasurePreparation,
) (store.PrivacySubjectErasure, error) {
	activeGeneration, err := o.log.ActiveGeneration(ctx)
	if err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf("orchestrator: resolve prepared privacy generation: %w", err)
	}
	if activeGeneration != prepared.TargetGeneration {
		return store.PrivacySubjectErasure{}, fmt.Errorf(
			"orchestrator: prepared privacy generation %q is not active (active=%q)",
			prepared.TargetGeneration, activeGeneration,
		)
	}
	if err := o.rewriteLifecycleOutboxFromCanonicalHistory(ctx, prepared.TenantID); err != nil {
		return store.PrivacySubjectErasure{}, err
	}
	completion := projections.PrivacySubjectErased{
		OperationID:           prepared.OperationID,
		RequestBinding:        prepared.RequestBinding,
		SubjectRef:            prepared.SubjectRef,
		RequestedByRef:        prepared.RequestedByRef,
		Reason:                prepared.Reason,
		Selectors:             prepared.Selectors,
		RecoveryFences:        prepared.RecoveryFences,
		SchedulerDispositions: prepared.SchedulerDispositions,
	}
	completion.SetCounts(prepared.Counts)
	expected := events.Event{
		ID:            prepared.EventID,
		Type:          projections.EventPrivacySubjectErased,
		TenantID:      prepared.TenantID,
		Time:          prepared.ErasedAt,
		SchemaVersion: projections.PrivacySubjectErasedEventSchemaVersion,
		Actor:         prepared.EventActor,
	}
	if err := projections.ValidatePrivacySubjectErasedPayload(expected, completion); err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf(
			"orchestrator: invalid durable privacy erasure preparation: %w", err,
		)
	}
	payload, err := json.Marshal(completion)
	if err != nil {
		return store.PrivacySubjectErasure{}, err
	}
	expected.Data = payload
	retained, found, err := o.log.EventByID(ctx, expected.ID)
	if err != nil {
		return store.PrivacySubjectErasure{}, err
	}
	if found {
		if retained.Type != expected.Type || retained.TenantID != expected.TenantID ||
			!retained.Time.Equal(expected.Time) || retained.SchemaVersion != expected.SchemaVersion ||
			!reflect.DeepEqual(retained.Data, expected.Data) || !reflect.DeepEqual(retained.Actor, expected.Actor) {
			return store.PrivacySubjectErasure{}, fmt.Errorf(
				"%w: retained privacy completion differs from its durable preparation",
				store.ErrIdempotencyConflict,
			)
		}
		if err := o.proj.Apply(ctx, retained); err != nil {
			return store.PrivacySubjectErasure{}, err
		}
	} else if _, err := o.emitPrepared(ctx, expected); err != nil {
		return store.PrivacySubjectErasure{}, err
	}
	return prepared.PrivacySubjectErasure, nil
}

func (o *Orchestrator) recoverPrivacyErasure(
	ctx context.Context,
	tenantID, subject string,
	identity PrivacySubjectErasureIdentity,
	requestBinding string,
) (store.PrivacySubjectErasure, bool, error) {
	if authoritative, found, err := o.findPrivacyErasureOperation(
		ctx, tenantID, subject, identity, requestBinding,
	); err != nil || found {
		return authoritative, found, err
	}

	// JetStream's Msg-Id deduplication collapses live races, while indexed
	// source lookup heals
	// the append-ACK/projection-failure gap. Once healed, the independent
	// PostgreSQL operation record is the long-window authority even if retention
	// moves this event from the live stream into the signed archive.
	canonical, found, err := o.findPrivacyErasureEvent(ctx, identity.EventID)
	if err != nil || !found {
		return store.PrivacySubjectErasure{}, false, err
	}
	authoritative, err := privacyErasureFromEvent(
		canonical, tenantID, subject, identity, requestBinding,
	)
	if err != nil {
		return store.PrivacySubjectErasure{}, false, err
	}
	if err := o.proj.Apply(ctx, canonical); err != nil {
		return store.PrivacySubjectErasure{}, false,
			fmt.Errorf("orchestrator: recover canonical privacy erasure projection: %w", err)
	}
	return authoritative, true, nil
}

func (o *Orchestrator) findPrivacyErasureOperation(
	ctx context.Context,
	tenantID, subject string,
	identity PrivacySubjectErasureIdentity,
	requestBinding string,
) (store.PrivacySubjectErasure, bool, error) {
	op, err := o.store.GetPrivacySubjectErasureOperationByEventID(ctx, tenantID, identity.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.PrivacySubjectErasure{}, false, nil
	}
	if err != nil {
		return store.PrivacySubjectErasure{}, false, err
	}
	expectedSubjectRef := privacy.SubjectRef(tenantID, subject)
	if !crypto.ConstantTimeEqual([]byte(op.OperationID), []byte(identity.OperationID)) ||
		!crypto.ConstantTimeEqual([]byte(op.RequestBinding), []byte(requestBinding)) ||
		!crypto.ConstantTimeEqual([]byte(op.EventID), []byte(identity.EventID)) ||
		!crypto.ConstantTimeEqual([]byte(op.SubjectRef), []byte(expectedSubjectRef)) {
		return store.PrivacySubjectErasure{}, false,
			fmt.Errorf("%w: privacy erasure operation belongs to another command", ErrIdempotencyConflict)
	}
	return op.PrivacySubjectErasure, true, nil
}

func (o *Orchestrator) findPrivacyErasureEvent(ctx context.Context, eventID string) (events.Event, bool, error) {
	found, ok, err := o.log.EventByID(ctx, eventID)
	if err != nil {
		return events.Event{}, false, fmt.Errorf("orchestrator: find canonical privacy erasure event: %w", err)
	}
	return found, ok, nil
}

func privacyErasureFromEvent(
	ev events.Event,
	tenantID, subject string,
	identity PrivacySubjectErasureIdentity,
	requestBinding string,
) (store.PrivacySubjectErasure, error) {
	if ev.ID != identity.EventID ||
		ev.Type != projections.EventPrivacySubjectErased ||
		ev.TenantID != tenantID ||
		ev.SchemaVersion < projections.PrivacySubjectErasedOperationEventSchemaVersion ||
		ev.SchemaVersion > projections.PrivacySubjectErasedEventSchemaVersion {
		return store.PrivacySubjectErasure{}, fmt.Errorf("%w: privacy erasure event identity belongs to another command", ErrIdempotencyConflict)
	}
	var payload projections.PrivacySubjectErased
	if err := json.Unmarshal(ev.Data, &payload); err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf("orchestrator: decode canonical privacy erasure event: %w", err)
	}
	if err := projections.ValidatePrivacySubjectErasedPayload(ev, payload); err != nil {
		return store.PrivacySubjectErasure{}, fmt.Errorf("%w: invalid canonical privacy erasure event: %v", ErrIdempotencyConflict, err)
	}
	expectedSubjectRef := privacy.SubjectRef(tenantID, subject)
	if !crypto.ConstantTimeEqual([]byte(payload.OperationID), []byte(identity.OperationID)) ||
		!crypto.ConstantTimeEqual([]byte(payload.RequestBinding), []byte(requestBinding)) ||
		!crypto.ConstantTimeEqual([]byte(payload.SubjectRef), []byte(expectedSubjectRef)) {
		return store.PrivacySubjectErasure{}, fmt.Errorf("%w: privacy erasure key belongs to another command", ErrIdempotencyConflict)
	}
	return store.PrivacySubjectErasure{
		TenantID:       tenantID,
		SubjectRef:     payload.SubjectRef,
		RequestedByRef: payload.RequestedByRef,
		Reason:         payload.Reason,
		Selectors:      payload.Selectors,
		Counts:         payload.AllCounts(),
		ErasedAt:       ev.Time,
	}, nil
}

func sanitizedPrivacyErasureActor(ctx context.Context, tenantID, subject string) *events.Actor {
	actor, ok := events.ActorFromContext(ctx)
	if !ok {
		return nil
	}
	actor.Roles = append([]string(nil), actor.Roles...)
	actor.Subject = sanitizePrivacyErasureText(tenantID, subject, actor.Subject)
	for index := range actor.Roles {
		actor.Roles[index] = sanitizePrivacyErasureText(tenantID, subject, actor.Roles[index])
	}
	return &actor
}

func sanitizePrivacyErasureText(tenantID, subject, value string) string {
	if subject == "" || value == "" {
		return value
	}
	placeholder := privacy.Placeholder(privacy.SubjectRef(tenantID, subject))
	variants := []string{subject, url.QueryEscape(subject), url.PathEscape(subject)}
	if encoded, err := json.Marshal(subject); err == nil && len(encoded) >= 2 {
		variants = append(variants, string(encoded[1:len(encoded)-1]))
	}
	for _, variant := range variants {
		if variant != "" {
			value = strings.ReplaceAll(value, variant, placeholder)
		}
	}
	return value
}

// EnforcePrivacyRetention records one non-audit PII retention pass for a tenant.
// The event carries only cutoffs and aggregate counts; projection logic performs
// the tenant-scoped pseudonymization from those deterministic boundaries.
func (o *Orchestrator) EnforcePrivacyRetention(ctx context.Context, tenantID string, policy privacy.RetentionPolicy, now time.Time) (store.PrivacyRetentionRun, error) {
	runID := uuid.NewString()
	run, err := o.store.SelectPrivacyRetention(ctx, tenantID, runID, policy, now)
	if err != nil {
		return store.PrivacyRetentionRun{}, err
	}
	if actor, ok := events.ActorFromContext(ctx); ok {
		run.RequestedByRef = privacy.SubjectRef(tenantID, actor.Subject)
	}
	payload, err := json.Marshal(projections.PrivacyRetentionEnforced{
		RunID:          run.RunID,
		RequestedByRef: run.RequestedByRef,
		Cutoffs:        run.Cutoffs,
		Counts:         run.Counts,
	})
	if err != nil {
		return store.PrivacyRetentionRun{}, err
	}
	ev, err := o.emit(ctx, projections.EventPrivacyRetentionEnforced, tenantID, payload)
	if err != nil {
		return store.PrivacyRetentionRun{}, err
	}
	run.EnforcedAt = ev.Time
	return run, nil
}

// AttestPrivacyArchiveErasure records operator evidence that a pre-erasure backup
// or signed audit archive was deleted, placed under legal hold, or made
// unrecoverable by cryptographic shredding. The event carries subject_ref, not the
// raw subject, and redacts the raw subject from operator-supplied evidence text.
func (o *Orchestrator) AttestPrivacyArchiveErasure(ctx context.Context, tenantID, subject string, in store.PrivacyArchiveErasureAttestation) (store.PrivacyArchiveErasureAttestation, error) {
	if tenantID == "" {
		return store.PrivacyArchiveErasureAttestation{}, fmt.Errorf("orchestrator: archive erasure attestation requires tenant id (AN-1)")
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return store.PrivacyArchiveErasureAttestation{}, fmt.Errorf("orchestrator: archive erasure attestation requires subject")
	}
	in.ArtifactType = strings.TrimSpace(in.ArtifactType)
	in.Action = strings.TrimSpace(in.Action)
	if in.ArtifactType != "backup" && in.ArtifactType != "signed_audit_archive" {
		return store.PrivacyArchiveErasureAttestation{}, fmt.Errorf("orchestrator: archive erasure artifact_type must be backup or signed_audit_archive")
	}
	if in.Action != "deleted" && in.Action != "legal_hold" && in.Action != "cryptographic_shred" {
		return store.PrivacyArchiveErasureAttestation{}, fmt.Errorf("orchestrator: archive erasure action must be deleted, legal_hold, or cryptographic_shred")
	}
	subjectRef := privacy.SubjectRef(tenantID, subject)
	placeholder := privacy.Placeholder(subjectRef)
	out := store.PrivacyArchiveErasureAttestation{
		TenantID:      tenantID,
		AttestationID: uuid.NewString(),
		SubjectRef:    subjectRef,
		ArtifactType:  in.ArtifactType,
		ArtifactURI:   redactArchiveEvidenceValue(strings.TrimSpace(in.ArtifactURI), subject, placeholder),
		Action:        in.Action,
		Reason:        redactArchiveEvidenceValue(strings.TrimSpace(in.Reason), subject, placeholder),
		EvidenceRefs:  redactArchiveEvidenceRefs(in.EvidenceRefs, subject, placeholder),
		HeldUntil:     in.HeldUntil,
	}
	if actor, ok := events.ActorFromContext(ctx); ok {
		out.RequestedByRef = privacy.SubjectRef(tenantID, actor.Subject)
	}
	payload, err := json.Marshal(projections.PrivacyArchiveErasureAttested{
		AttestationID:  out.AttestationID,
		SubjectRef:     out.SubjectRef,
		RequestedByRef: out.RequestedByRef,
		ArtifactType:   out.ArtifactType,
		ArtifactURI:    out.ArtifactURI,
		Action:         out.Action,
		Reason:         out.Reason,
		EvidenceRefs:   out.EvidenceRefs,
		HeldUntil:      out.HeldUntil,
	})
	if err != nil {
		return store.PrivacyArchiveErasureAttestation{}, err
	}
	ev, err := o.emit(ctx, projections.EventPrivacyArchiveErasureAttested, tenantID, payload)
	if err != nil {
		return store.PrivacyArchiveErasureAttestation{}, err
	}
	out.AttestedAt = ev.Time
	return out, nil
}

func redactArchiveEvidenceRefs(refs []string, subject, placeholder string) []string {
	if len(refs) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = redactArchiveEvidenceValue(strings.TrimSpace(ref), subject, placeholder)
		if ref != "" {
			out = append(out, ref)
		}
	}
	return out
}

func redactArchiveEvidenceValue(value, subject, placeholder string) string {
	if value == "" || subject == "" {
		return value
	}
	return strings.ReplaceAll(value, subject, placeholder)
}

// CreateIssuer records an issuer.created event and returns the new issuer. The
// caller is expected to have validated it (the structural issuer rules).
func (o *Orchestrator) CreateIssuer(ctx context.Context, tenantID string, in store.Issuer) (store.Issuer, error) {
	// A caller that must create the same issuer once however often it asks (a
	// tenant baseline) names its ID; every other caller gets a fresh one.
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = uuid.NewString()
	}
	chain := in.Chain
	if chain == nil {
		chain = []string{}
	}
	payload, err := json.Marshal(projections.IssuerCreated{
		ID: id, Kind: string(in.Kind), Name: in.Name, Chain: chain, PublicKey: in.PublicKey, Internal: in.Internal,
	})
	if err != nil {
		return store.Issuer{}, err
	}
	ev, err := o.emit(ctx, projections.EventIssuerCreated, tenantID, payload)
	if err != nil {
		return store.Issuer{}, err
	}
	out := in
	out.ID, out.TenantID, out.Chain, out.CreatedAt = id, tenantID, chain, ev.Time
	return out, nil
}

// CreateIdentity records an identity.created event and returns the new identity
// in its initial lifecycle status.
func (o *Orchestrator) CreateIdentity(ctx context.Context, tenantID string, in store.Identity) (store.Identity, error) {
	id := uuid.NewString()
	payload, err := json.Marshal(projections.IdentityCreated{
		ID: id, Kind: string(in.Kind), Name: in.Name, OwnerID: in.OwnerID, IssuerID: in.IssuerID, Attributes: in.Attributes,
	})
	if err != nil {
		return store.Identity{}, err
	}
	ev, err := o.emit(ctx, projections.EventIdentityCreated, tenantID, payload)
	if err != nil {
		return store.Identity{}, err
	}
	out := in
	out.ID, out.TenantID, out.Status, out.CreatedAt = id, tenantID, string(StateRequested), ev.Time
	return out, nil
}

// EnsureIdentity creates one identity at a caller-supplied deterministic id, or
// returns the already-projected identity after a worker restart. Only durable
// receivers should use it; public creation continues to use random ids.
func (o *Orchestrator) EnsureIdentity(ctx context.Context, tenantID, id string, in store.Identity) (store.Identity, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return store.Identity{}, errors.New("orchestrator: ensure identity requires id")
	}
	if existing, err := o.store.GetIdentity(ctx, tenantID, id); err == nil {
		if existing.Kind != in.Kind || existing.OwnerID != in.OwnerID || !sameOptionalString(existing.IssuerID, in.IssuerID) {
			return store.Identity{}, fmt.Errorf("orchestrator: deterministic identity %s belongs to another command", id)
		}
		return existing, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return store.Identity{}, err
	}
	payload, err := json.Marshal(projections.IdentityCreated{
		ID: id, Kind: string(in.Kind), Name: in.Name, OwnerID: in.OwnerID, IssuerID: in.IssuerID, Attributes: in.Attributes,
	})
	if err != nil {
		return store.Identity{}, err
	}
	ev, err := o.emitPrepared(ctx, events.Event{
		ID:   uuid.NewSHA1(uuid.NameSpaceOID, []byte("fleet-identity-event\x00"+tenantID+"\x00"+id)).String(),
		Type: projections.EventIdentityCreated, TenantID: tenantID, Data: payload,
	})
	if err != nil {
		return store.Identity{}, err
	}
	out := in
	out.ID, out.TenantID, out.Status, out.CreatedAt = id, tenantID, string(StateRequested), ev.Time
	return out, nil
}

func sameOptionalString(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// UpsertDeploymentTarget records a tenant-owned connector target. The target
// config is metadata and credential references only; secret bytes stay outside
// this read model.
func (o *Orchestrator) UpsertDeploymentTarget(ctx context.Context, tenantID string, in store.DeploymentTarget) (store.DeploymentTarget, error) {
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = uuid.NewString()
	} else if err := o.requireDecidedSettings(ctx, tenantID, store.DeploymentTarget{ID: id, Type: in.Type, Config: in.Config}); err != nil {
		return store.DeploymentTarget{}, err
	}
	enabled := in.Enabled
	if !in.EnabledSet {
		enabled = true
	}
	payload, err := json.Marshal(projections.DeploymentTargetUpserted{
		ID: id, Name: strings.TrimSpace(in.Name), Connector: strings.TrimSpace(in.Type), Config: in.Config, Enabled: &enabled,
	})
	if err != nil {
		return store.DeploymentTarget{}, err
	}
	if _, err := o.emit(ctx, projections.EventDeploymentTargetUpserted, tenantID, payload); err != nil {
		return store.DeploymentTarget{}, err
	}
	return o.store.GetDeploymentTarget(ctx, tenantID, id)
}

// DeleteDeploymentTarget records the removal of a tenant-owned connector target.
func (o *Orchestrator) DeleteDeploymentTarget(ctx context.Context, tenantID, id string) error {
	return o.deleteDeploymentTarget(ctx, tenantID, id, nil)
}

// RemoveClosedSiteDestination repeats only the deletion bound to a site's
// retirement. The target stays locked through cancellation and projection.
func (o *Orchestrator) RemoveClosedSiteDestination(ctx context.Context, tenantID string, site store.SiteDestination) error {
	return o.deleteDeploymentTarget(ctx, tenantID, site.ID, &site)
}

func (o *Orchestrator) deleteDeploymentTarget(ctx context.Context, tenantID, id string, site *store.SiteDestination) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("orchestrator: deployment target id is required")
	}
	payload, err := json.Marshal(projections.DeploymentTargetDeleted{ID: id})
	if err != nil {
		return err
	}
	next := events.Event{Type: projections.EventDeploymentTargetDeleted, TenantID: tenantID, Data: payload}
	metadata, err := projections.CertificateMetadataEvent(next)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if site != nil {
			if err := o.store.LockClosedSiteDestinationTx(ctx, tx, tenantID, *site); err != nil {
				return err
			}
		}
		req := CancelConnectorWorkRequest{TargetID: id, Reason: "deployment target deleted"}
		if err := o.cancelConnectorWorkTx(ctx, tx, tenantID, req, &ConnectorWorkCancelled{}, true); err != nil {
			return err
		}
		var ev events.Event
		return o.emitPreparedTx(ctx, tx, next, metadata, &ev)
	})
}

// BindIdentityDeploymentTarget records the route that lifecycle deployment uses
// to deliver an identity to a connector target.
func (o *Orchestrator) BindIdentityDeploymentTarget(ctx context.Context, tenantID, identityID string, target store.DeploymentTarget) (store.Identity, error) {
	identityID = strings.TrimSpace(identityID)
	if identityID == "" {
		return store.Identity{}, fmt.Errorf("orchestrator: identity id is required")
	}
	if target.ID == "" || target.Type == "" || target.Name == "" {
		return store.Identity{}, fmt.Errorf("orchestrator: deployment target requires id, connector, and name")
	}
	if err := o.requireDecidedBinding(ctx, tenantID, identityID, target); err != nil {
		return store.Identity{}, err
	}
	payload, err := json.Marshal(projections.IdentityConnectorTargetBound{
		IdentityID: identityID, TargetID: target.ID, Connector: target.Type, Target: target.Name, Route: deploymentRoute(target),
	})
	if err != nil {
		return store.Identity{}, err
	}
	if _, err := o.emit(ctx, projections.EventIdentityConnectorTargetBound, tenantID, payload); err != nil {
		return store.Identity{}, err
	}
	return o.store.GetIdentity(ctx, tenantID, identityID)
}

// DeploymentRoute is the exported form, so a rollback derives the remote object
// from the SAME string a deploy did (epic D4).
//
// This matters more than it looks. Three connector families derive the installed
// object's name from the target string they are handed; a deploy is handed the
// routing attribute resolved here, while the rollback route naturally reaches for
// the target row's display Name. Where an operator set a routing key in the
// target config, those differ — and a rollback would then look for an object
// name that was never installed, reporting "the predecessor is not installed"
// for one that is sitting right there.
func DeploymentRoute(target store.DeploymentTarget) string { return deploymentRoute(target) }

func deploymentRoute(target store.DeploymentTarget) string {
	// endpoint selects the management API. It is not the remote object that
	// receives the certificate. Treating it as the deployment route makes HTTP
	// connectors upload an object literally named after their own URL.
	return connector.RouteFromConfig(target.Config)
}

// RecordCertificate records a certificate.recorded event (keyed by fingerprint)
// and returns the canonical inventoried row — whose id and created_at are stable
// across a re-ingest of the same certificate.
func (o *Orchestrator) RecordCertificate(ctx context.Context, tenantID string, in store.Certificate) (store.Certificate, error) {
	return o.recordCertificateCommand(ctx, tenantID, in, nil)
}

// recordCertificateCommand binds one issued result to one immutable event.
// The predecessor is payload data, not identity: changing or removing it
// under the same tenant, fingerprint and key must conflict across both APIs.
// Empty keys remain ordinary observations with a new event on each call.
func (o *Orchestrator) recordCertificateCommand(ctx context.Context, tenantID string, in store.Certificate, replacesID *string) (store.Certificate, error) {
	if len(in.CertificatePEM) != 0 {
		public, err := certinfo.ParsePublicPEMChain(in.CertificatePEM, in.CertificateDER)
		if err != nil {
			return store.Certificate{}, err
		}
		in.CertificatePEM = public
	}
	id := uuid.NewString()
	eventID := ""
	if in.IssuanceIdempotencyKey != "" {
		// Keep the existing identity for lifecycle issuance; renewal, agent CSR
		// and other keyed issuers now use the same retry contract.
		tenantUUID, err := uuid.Parse(tenantID)
		if err != nil {
			return store.Certificate{}, fmt.Errorf("orchestrator: invalid certificate tenant: %w", err)
		}
		command := tenantUUID.String() + "\x00" + in.Fingerprint + "\x00" + in.IssuanceIdempotencyKey
		id = uuid.NewSHA1(uuid.NameSpaceOID, []byte("lifecycle-certificate-row\x00"+command)).String()
		eventID = projections.LifecycleCertificateEventID(tenantUUID.String(), in.Fingerprint, in.IssuanceIdempotencyKey)
	}
	material := certificateRecordedPayload(id, in, nil, nil)
	material.ReplacesID = replacesID
	if earlier, current := store.AgentCSRKeyShape(in.IssuanceIdempotencyKey); eventID != "" && (earlier || current) {
		// A retry of the same signing for a host records the same event: the certificates
		// it retires are the ones the first try named, not whatever is unused now. Only
		// such a signing retires any, so no other issuance pays for the lookup.
		retained, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return store.Certificate{}, err
		}
		if found {
			var prior projections.CertificateRecorded
			if json.Unmarshal(retained.Data, &prior) == nil {
				material.RetiresIDs = prior.RetiresIDs
			}
		}
	}
	payload, err := json.Marshal(material)
	if err != nil {
		return store.Certificate{}, err
	}
	if _, err := o.emitPrepared(ctx, events.Event{ID: eventID, Type: projections.EventCertificateRecorded, SchemaVersion: certificateRecordingSchema(in), TenantID: tenantID, Data: payload}); err != nil {
		return store.Certificate{}, err
	}
	return o.store.GetCertificateByFingerprint(ctx, tenantID, in.Fingerprint)
}

// CertificateCustodyAttestationEventIDRef is the receipt identity derived from
// the tenant's reference for the job (C0543): the tenant reads event IDs and
// knows every other input, so the raw outbox row ID must not feed the hash.
func CertificateCustodyAttestationEventIDRef(tenantID, fingerprint string, jobRow int64, attempt int) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf(
		"certificate-custody-attestation/v2\x00%s\x00%s\x00%d\x00%d",
		tenantID, fingerprint, projections.EventOutboxRef(tenantID, jobRow), attempt))).String()
}

// CertificateCustodyAttestationEventID is the identity an earlier release
// derived from the raw outbox row ID. Readers and the writer look it up first so
// one claim attempt keeps one receipt; nothing new is written under it. It gives
// one installed certificate on one claim attempt a retry-stable immutable
// receipt identity.
func CertificateCustodyAttestationEventID(tenantID, fingerprint string, jobID int64, attempt int) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf(
		"certificate-custody-attestation\x00%s\x00%s\x00%d\x00%d",
		tenantID, fingerprint, jobID, attempt))).String()
}

// AttestCertificateCustody records and projects the exact verified terminal
// receipt. A retry may replay the same bytes; changed custody under the same
// job attempt is an idempotency conflict rather than a mutable correction.
func (o *Orchestrator) AttestCertificateCustody(ctx context.Context, tenantID string,
	in projections.CertificateCustodyAttested) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	jobRow, jobOK := in.Job(tenantID, projections.CertificateCustodyAttestedRefSchemaVersion)
	if !jobOK {
		return errors.New("orchestrator: custody receipt names no outbox row of this tenant")
	}
	// C0543: the ID derives from the job reference. A receipt an older replica
	// retained carries the raw-row ID, so look for it first.
	eventID := CertificateCustodyAttestationEventIDRef(tenantID, in.Fingerprint, jobRow, in.Attempt)
	if _, legacyFound, lerr := o.log.EventByID(ctx, CertificateCustodyAttestationEventID(tenantID, in.Fingerprint, jobRow, in.Attempt)); lerr != nil {
		return lerr
	} else if legacyFound {
		eventID = CertificateCustodyAttestationEventID(tenantID, in.Fingerprint, jobRow, in.Attempt)
	}
	// An agent that recovers a retained terminal report re-signs the same
	// facts at a new signing time. The attestation already recorded for this
	// job attempt stands when every custody fact matches; only changed custody
	// under the same attempt is a conflict.
	if retained, found, err := o.log.EventByID(ctx, eventID); err != nil {
		return err
	} else if found {
		var prior projections.CertificateCustodyAttested
		if retained.Type == projections.EventCertificateCustodyAttested && retained.TenantID == tenantID &&
			json.Unmarshal(retained.Data, &prior) == nil &&
			prior.Fingerprint == in.Fingerprint && prior.KeyOrigin == in.KeyOrigin && prior.KeyStorage == in.KeyStorage &&
			prior.KeyExportable == in.KeyExportable && prior.KeyGeneratedBy == in.KeyGeneratedBy && prior.Agent == in.Agent &&
			sameCustodyJob(tenantID, prior, retained.SchemaVersion, jobRow) && prior.Attempt == in.Attempt && prior.ReceiptSignerFingerprint == in.ReceiptSignerFingerprint {
			return nil
		}
	}
	_, err = o.emitPreparedExact(ctx, events.Event{
		ID:   eventID,
		Type: projections.EventCertificateCustodyAttested, TenantID: tenantID, SchemaVersion: projections.CertificateCustodyAttestedRefSchemaVersion, Data: payload,
	})
	return err
}

// sameCustodyJob reports whether a retained receipt, in either shape, names row.
func sameCustodyJob(tenantID string, prior projections.CertificateCustodyAttested, schemaVersion int, row int64) bool {
	got, ok := prior.Job(tenantID, schemaVersion)
	return ok && got == row
}

// CertificateDeviceCustodyEventID gives one certificate's device-bound custody
// claim a retry-stable identity.
func CertificateDeviceCustodyEventID(tenantID, fingerprint string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(
		"certificate-device-custody\x00"+tenantID+"\x00"+fingerprint)).String()
}

// AttestCertificateDeviceCustody records a certificate's device-bound custody
// claim with the attestation that proves it (A131). A retry with the same
// evidence replays; different evidence for the same certificate is an
// idempotency conflict.
func (o *Orchestrator) AttestCertificateDeviceCustody(ctx context.Context, tenantID string,
	in projections.CertificateCustodyDeviceAttested) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	_, err = o.emitPreparedExact(ctx, events.Event{
		ID:   CertificateDeviceCustodyEventID(tenantID, in.Fingerprint),
		Type: projections.EventCertificateCustodyDeviceAttested, TenantID: tenantID, Data: payload,
	})
	return err
}

// RecordCertificateWithApproval records an approval-gated certificate and
// consumes the exact immutable authority in the same tenant transaction as the
// certificate projection. Its event and inventory IDs are deterministic from
// request ID + digest, so a retry after append or projection returns the one
// canonical certificate instead of consuming the grant twice.
func (o *Orchestrator) RecordCertificateWithApproval(ctx context.Context, tenantID string, in store.Certificate, approval store.OperationApprovalUse, binding ephemerallib.ApprovalBinding, requestBindings ...string) (store.Certificate, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return store.Certificate{}, admissionErr
	}
	defer releaseTenant()

	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(approval.RequestID) == "" ||
		strings.TrimSpace(approval.IntentDigest) == "" {
		return store.Certificate{}, fmt.Errorf("orchestrator: approved certificate requires tenant, request id, and intent digest")
	}
	requestBinding, err := binding.Digest()
	if err != nil {
		return store.Certificate{}, err
	}
	if len(requestBindings) > 0 {
		requestBinding = requestBindings[0]
	}
	eventID := CertificateApprovalEventID(tenantID, approval)
	rowID := projections.CertificateApprovalRowID(tenantID, approval)

	// A claimed fence is the durable first command. Do not manufacture a new
	// event timestamp while it survives: that would make an exact retry differ
	// from the bytes already authorized before the crash. The request-binding and
	// capability checks below keep a caller from using somebody else's fence as
	// a result cache.
	if fence, fenceErr := o.store.GetApprovedTargetFence(ctx, tenantID,
		store.ApprovedTargetEphemeralCertificate, binding.ClientRequestIDSHA256); fenceErr == nil {
		if fence.EventID != eventID || fence.EventType != projections.EventCertificateRecorded ||
			fence.SchemaVersion != projections.CertificateApprovalEventSchemaVersion ||
			!crypto.ConstantTimeEqual([]byte(fence.RequestBinding), []byte(requestBinding)) {
			return store.Certificate{}, fmt.Errorf("%w: approved certificate retry differs from durable command", store.ErrIdempotencyConflict)
		}
		request, err := o.store.GetOperationApproval(ctx, tenantID, approval.RequestID)
		if err != nil {
			return store.Certificate{}, err
		}
		if err := validateApprovedCertificateReplayUse(tenantID, request, approval, eventID); err != nil {
			return store.Certificate{}, err
		}
		attemptActor := approvedCertificateActor(ctx)
		if err := store.ValidateApprovedTargetActorPrivacyRewrite(tenantID,
			attemptActor, request.Requester, fence.Actor, approval.Requester); err != nil {
			return store.Certificate{}, fmt.Errorf("%w: approved certificate retry actor differs", err)
		}
		return o.ProjectApprovedCertificateFence(ctx, tenantID, fence)
	} else if !store.IsNotFound(fenceErr) {
		return store.Certificate{}, fenceErr
	}

	// Search retained source-of-truth history before checking target validity.
	// The approval row is then locked and revalidated. This ordering lets an
	// exact completed retry recover after the certificate has expired, while a
	// supersession that commits during the outside history scan wins before any
	// newly prepared certificate can report a less-authoritative drift error.
	retained, retainedFound, err := o.log.EventByID(ctx, eventID)
	if err != nil {
		return store.Certificate{}, err
	}
	var request store.OperationApprovalRequest
	err = o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var lockErr error
		request, lockErr = o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, approval.RequestID)
		if lockErr != nil {
			return lockErr
		}
		return validateApprovedCertificateReplayUse(tenantID, request, approval, eventID)
	})
	if err != nil {
		return store.Certificate{}, err
	}
	if retainedFound {
		canonical, currentUse, err := validateRetainedApprovedCertificate(ctx, tenantID,
			retained, rowID, in, approval, binding, request)
		if err != nil {
			return store.Certificate{}, err
		}
		if result, getErr := o.store.GetCertificate(ctx, tenantID, rowID); getErr == nil {
			return result, nil
		} else if !store.IsNotFound(getErr) {
			return store.Certificate{}, getErr
		}
		// Restore a lost read projection from the retained source event. Approval
		// text may have been erased after the event was written, so project the
		// exact current capability spelling after the semantic proof above.
		canonical.Approval = &currentUse
		projectData, err := json.Marshal(canonical)
		if err != nil {
			return store.Certificate{}, err
		}
		restored := retained
		restored.Data = projectData
		if err := o.proj.Apply(ctx, restored); err != nil {
			return store.Certificate{}, fmt.Errorf("orchestrator: restore retained approved certificate: %w", err)
		}
		return o.store.GetCertificate(ctx, tenantID, rowID)
	}
	if request.Status == store.ApprovalStatusConsumed {
		return store.Certificate{}, fmt.Errorf("%w: consumed certificate approval has no retained target event", store.ErrIdempotencyConflict)
	}

	candidate := certificateRecordedPayload(rowID, in, &approval, &binding)
	payload, err := json.Marshal(candidate)
	if err != nil {
		return store.Certificate{}, err
	}
	candidateEvent := events.Event{
		ID: eventID, Type: projections.EventCertificateRecorded,
		TenantID: tenantID, Time: approvedCertificateEventTime(time.Now()),
		SchemaVersion: projections.CertificateApprovalEventSchemaVersion,
		Data:          payload,
	}
	candidateEvent.Actor = approvedCertificateActor(ctx)
	if err := projections.ValidateApprovedCertificatePayload(candidateEvent, candidate); err != nil {
		return store.Certificate{}, err
	}
	semanticDigest, err := projections.ApprovedCertificateSemanticDigest(candidateEvent, candidate)
	if err != nil {
		return store.Certificate{}, err
	}
	fence, _, err := o.store.ClaimApprovedTargetFence(ctx, store.ApprovedTargetFence{
		TenantID: tenantID, TargetKind: store.ApprovedTargetEphemeralCertificate,
		CommandKey: binding.ClientRequestIDSHA256, RequestBinding: requestBinding,
		EventID: eventID, EventType: projections.EventCertificateRecorded,
		SchemaVersion: projections.CertificateApprovalEventSchemaVersion,
		EventTime:     candidateEvent.Time, Actor: candidateEvent.Actor, Payload: payload, SemanticDigest: semanticDigest,
	}, approval)
	if err != nil {
		return store.Certificate{}, err
	}
	return o.ProjectApprovedCertificateFence(ctx, tenantID, fence)
}

func approvedCertificateActor(ctx context.Context) *events.Actor {
	actor, ok := events.ActorFromContext(ctx)
	if !ok {
		return nil
	}
	return &actor
}

// approvedCertificateEventTime crosses the SQL fence and the event log as part
// of one semantic digest. PostgreSQL timestamps stop at microseconds, so remove
// sub-microsecond data before hashing; otherwise a valid command can look changed
// after the fence is read back.
func approvedCertificateEventTime(now time.Time) time.Time {
	return now.UTC().Truncate(time.Microsecond)
}

// validateApprovedCertificateReplayUse separates immutable capability identity
// from execution state. A consumed exact event remains replayable after expiry;
// every unconsumed request still honors expiry, quorum, and supersession.
func validateApprovedCertificateReplayUse(
	tenantID string,
	request store.OperationApprovalRequest,
	use store.OperationApprovalUse,
	eventID string,
) error {
	if request.TenantID != tenantID || request.ID != use.RequestID {
		return store.ErrApprovalDrifted
	}
	if err := store.ValidateOperationApprovalUseBinding(request, use); err != nil {
		if request.Status != store.ApprovalStatusConsumed || request.ConsumedEventID != eventID {
			return err
		}
		current, currentErr := store.OperationApprovalUseFromRequest(request)
		if currentErr != nil {
			return currentErr
		}
		if privacyErr := store.ValidateApprovedTargetPrivacyRewrite(tenantID, use, current, use); privacyErr != nil {
			return err
		}
	}
	switch request.Status {
	case store.ApprovalStatusConsumed:
		if request.ConsumedEventID != eventID {
			return store.ErrApprovalConsumed
		}
		return nil
	case store.ApprovalStatusSuperseded:
		return store.ErrApprovalSuperseded
	case store.ApprovalStatusExpired:
		return store.ErrApprovalExpired
	case store.ApprovalStatusApproved:
		if !time.Now().UTC().Before(request.ExpiresAt) {
			return store.ErrApprovalExpired
		}
		if request.ApprovalCount < request.RequiredApprovals {
			return store.ErrApprovalNotReady
		}
		return nil
	default:
		return store.ErrApprovalNotReady
	}
}

func validateRetainedApprovedCertificate(
	ctx context.Context,
	tenantID string,
	retained events.Event,
	rowID string,
	in store.Certificate,
	use store.OperationApprovalUse,
	binding ephemerallib.ApprovalBinding,
	request store.OperationApprovalRequest,
) (projections.CertificateRecorded, store.OperationApprovalUse, error) {
	if retained.ID != CertificateApprovalEventID(tenantID, use) ||
		retained.Type != projections.EventCertificateRecorded || retained.TenantID != tenantID ||
		retained.SchemaVersion != projections.CertificateApprovalEventSchemaVersion {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{},
			fmt.Errorf("%w: retained approved certificate envelope differs", store.ErrIdempotencyConflict)
	}
	var canonical projections.CertificateRecorded
	if err := json.Unmarshal(retained.Data, &canonical); err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{},
			fmt.Errorf("orchestrator: decode retained approved certificate: %w", err)
	}
	if err := projections.ValidateApprovedCertificatePayload(retained, canonical); err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{}, err
	}
	if canonical.Approval == nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{},
			fmt.Errorf("%w: retained approved certificate lacks authority", store.ErrIdempotencyConflict)
	}
	currentUse, err := store.OperationApprovalUseFromRequest(request)
	if err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{}, err
	}
	if err := store.ValidateOperationApprovalUseBinding(request, *canonical.Approval); err != nil {
		if privacyErr := store.ValidateApprovedTargetPrivacyRewrite(tenantID,
			use, currentUse, *canonical.Approval); privacyErr != nil {
			return projections.CertificateRecorded{}, store.OperationApprovalUse{}, err
		}
	}
	attemptActor := approvedCertificateActor(ctx)
	if err := store.ValidateApprovedTargetActorPrivacyRewrite(tenantID,
		attemptActor, currentUse.Requester, retained.Actor, use.Requester); err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{},
			fmt.Errorf("%w: retained approved certificate actor differs", err)
	}
	attempt := certificateRecordedPayload(rowID, in, &use, &binding)
	attemptEvent := retained
	attemptEvent.Actor = attemptActor
	attemptEvent.Data = nil
	if err := projections.ValidateApprovedCertificatePayload(attemptEvent, attempt); err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{}, err
	}
	wantSemantic, err := projections.ApprovedCertificateSemanticDigest(attemptEvent, attempt)
	if err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{}, err
	}
	gotSemantic, err := projections.ApprovedCertificateSemanticDigest(retained, canonical)
	if err != nil {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{}, err
	}
	if !crypto.ConstantTimeEqual([]byte(wantSemantic), []byte(gotSemantic)) {
		return projections.CertificateRecorded{}, store.OperationApprovalUse{},
			fmt.Errorf("%w: retained approved certificate command differs", store.ErrIdempotencyConflict)
	}
	return canonical, currentUse, nil
}

// CertificateApprovalEventID is the stable target-event identity used both by
// the command and by crash recovery to prove a consumed request produced this
// exact certificate issuance.
func CertificateApprovalEventID(tenantID string, approval store.OperationApprovalUse) string {
	return projections.CertificateApprovalEventID(tenantID, approval)
}

// ProjectApprovedCertificateFence reconciles a command that already claimed its
// approval in PostgreSQL. A retry scans retained history before publishing, so it
// does not depend on JetStream still remembering the message ID. If restore lost
// the event, the exact fenced bytes and timestamp are republished.
func (o *Orchestrator) ProjectApprovedCertificateFence(ctx context.Context, tenantID string, fence store.ApprovedTargetFence) (store.Certificate, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return store.Certificate{}, admissionErr
	}
	defer releaseTenant()

	var result store.Certificate
	err := o.store.WithPrivacyRecoveryBarrier(ctx, tenantID,
		"approved-certificate recovery privacy barrier", func(barrierCtx context.Context) error {
			latest, err := o.store.GetApprovedTargetFence(barrierCtx, tenantID,
				store.ApprovedTargetEphemeralCertificate, fence.CommandKey)
			if err != nil {
				return err
			}
			if latest.EventID != fence.EventID || latest.RequestBinding != fence.RequestBinding {
				return fmt.Errorf("%w: approved certificate fence changed across privacy barrier", store.ErrIdempotencyConflict)
			}
			result, err = o.projectApprovedCertificateFenceUnbarriered(barrierCtx, tenantID, latest)
			return err
		})
	return result, err
}

func (o *Orchestrator) projectApprovedCertificateFenceUnbarriered(
	ctx context.Context,
	tenantID string,
	fence store.ApprovedTargetFence,
) (store.Certificate, error) {
	if fence.TenantID != tenantID || fence.TargetKind != store.ApprovedTargetEphemeralCertificate {
		return store.Certificate{}, fmt.Errorf("%w: approved certificate fence scope differs", store.ErrIdempotencyConflict)
	}
	var proposed projections.CertificateRecorded
	if err := json.Unmarshal(fence.Payload, &proposed); err != nil {
		return store.Certificate{}, fmt.Errorf("orchestrator: decode certificate fence before locking: %w", err)
	}
	var canonical projections.CertificateRecorded
	err := o.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Match the inline/tail projector lock order: certificate first, then
		// approval. The public caller already owns the privacy-history barrier.
		start, err := o.store.StartCertificateRecordingTx(ctx, tx, tenantID, proposed.Fingerprint)
		if err != nil {
			return err
		}
		if _, _, _, err := o.catchUpCertificateRecordingTx(ctx, tx, tenantID, start, "", 0); err != nil {
			return err
		}
		locked, use, privacyRewritten, err := o.store.LockApprovedTargetFenceTx(ctx, tx, tenantID,
			store.ApprovedTargetEphemeralCertificate, fence.CommandKey)
		if err != nil {
			return err
		}
		var payload projections.CertificateRecorded
		if err := json.Unmarshal(locked.Payload, &payload); err != nil {
			return fmt.Errorf("orchestrator: decode approved certificate fence: %w", err)
		}
		if payload.Fingerprint != proposed.Fingerprint {
			return fmt.Errorf("%w: approved certificate fingerprint changed across lock", store.ErrIdempotencyConflict)
		}
		originalApproval := payload.Approval
		payload.Approval = &use
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		candidate := events.Event{
			ID: locked.EventID, Type: locked.EventType, TenantID: tenantID,
			Time: locked.EventTime, SchemaVersion: locked.SchemaVersion, Actor: locked.Actor, Data: data,
		}
		wantSemantic, err := projections.ApprovedCertificateSemanticDigest(candidate, payload)
		if err != nil || wantSemantic != locked.SemanticDigest {
			if err == nil {
				err = store.ErrIdempotencyConflict
			}
			return fmt.Errorf("%w: approved certificate fence semantic digest differs", err)
		}
		material, _, err := projections.CertificateRecordingMaterial(candidate)
		if err != nil {
			return err
		}
		if err := o.store.ValidateCertificateIssuanceBindingTx(ctx, tx, tenantID, material); err != nil {
			return err
		}
		// Refresh under the same lock: another process may have appended while
		// this process waited. Never rely on the pre-lock absence observation.
		retained, retainedFound, err := o.log.EventByID(ctx, locked.EventID)
		if err != nil {
			return err
		}
		event := retained
		if !retainedFound {
			if _, err := o.guardCertificateRecordingAppendTx(ctx, tx, tenantID, material); err != nil {
				return err
			}
			event, err = o.log.Append(ctx, candidate)
			if err != nil {
				return err
			}
		}
		if event.ID != locked.EventID || event.Type != locked.EventType || event.TenantID != tenantID ||
			event.SchemaVersion != locked.SchemaVersion || !event.Time.Equal(locked.EventTime) {
			return fmt.Errorf("%w: canonical approved certificate event envelope differs", store.ErrIdempotencyConflict)
		}
		if err := json.Unmarshal(event.Data, &canonical); err != nil {
			return fmt.Errorf("orchestrator: decode canonical approved certificate: %w", err)
		}
		gotSemantic, err := projections.ApprovedCertificateSemanticDigest(event, canonical)
		if err != nil || gotSemantic != locked.SemanticDigest {
			if err == nil {
				err = store.ErrIdempotencyConflict
			}
			return fmt.Errorf("%w: canonical approved certificate command differs", err)
		}
		if canonical.Approval == nil || originalApproval == nil {
			return fmt.Errorf("%w: canonical approved certificate lacks approval", store.ErrIdempotencyConflict)
		}
		if privacyRewritten {
			if err := store.ValidateApprovedTargetActorPrivacyRewrite(tenantID,
				locked.Actor, use.Requester, event.Actor, originalApproval.Requester); err != nil {
				return fmt.Errorf("%w: canonical approved certificate actor privacy rewrite differs", err)
			}
			if retainedFound {
				if err := store.ValidateApprovedTargetPrivacyRewrite(tenantID, *originalApproval, use, *canonical.Approval); err != nil {
					return fmt.Errorf("%w: canonical approved certificate privacy rewrite differs", err)
				}
			}
			canonical.Approval = &use
			projectData, err := json.Marshal(canonical)
			if err != nil {
				return err
			}
			event.Data = projectData
		} else if !reflect.DeepEqual(event.Actor, locked.Actor) || !reflect.DeepEqual(*canonical.Approval, *originalApproval) {
			return fmt.Errorf("%w: canonical approved certificate approval differs", store.ErrIdempotencyConflict)
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
	if err != nil {
		return store.Certificate{}, err
	}
	return o.store.GetCertificateByFingerprint(ctx, tenantID, canonical.Fingerprint)
}

func certificateRecordedPayload(id string, in store.Certificate, approval *store.OperationApprovalUse, approvalBinding *ephemerallib.ApprovalBinding) projections.CertificateRecorded {
	sans := in.SANs
	if sans == nil {
		sans = []string{}
	}
	return projections.CertificateRecorded{
		ID: id, CAID: in.CAID, OwnerID: in.OwnerID, Subject: in.Subject, SANs: sans, Issuer: in.Issuer, Serial: in.Serial,
		Fingerprint: in.Fingerprint, KeyAlgorithm: in.KeyAlgorithm, KeyBits: in.KeyBits, SignatureAlgorithm: in.SignatureAlgorithm,
		NotBefore: in.NotBefore, NotAfter: in.NotAfter,
		ValidityAnchor:     in.ValidityAnchor,
		DeploymentLocation: in.DeploymentLocation, Source: in.Source, ObservationOnly: in.ObservationOnly,
		Imported:               in.Imported,
		CertificateDER:         in.CertificateDER,
		CertificatePEM:         in.CertificatePEM,
		IssuanceIdempotencyKey: in.IssuanceIdempotencyKey,
		IssuanceRequestBinding: in.IssuanceRequestBinding,
		BrokerIssuance:         in.BrokerIssuance,
		RetiresIDs:             in.RetiresIDs,
		KeyOrigin:              in.KeyOrigin,
		KeyStorage:             in.KeyStorage,
		KeyExportable:          in.KeyExportable,
		KeyGeneratedBy:         in.KeyGeneratedBy,
		EnrollmentProtocol:     in.EnrollmentProtocol,
		IssuanceProfile:        in.IssuanceProfile,
		Approval:               approval,
		ApprovalBinding:        approvalBinding,
	}
}

// RevokeCertificate records a certificate.revoked event (keyed by the cert's
// fingerprint) and projects it, so the inventoried certificate's status becomes
// revoked. The status change is driven through the projector (the sole
// read-model writer, AN-2), so it is reconstructed from the log on a Rebuild()
// rather than lost. revokedAt is supplied by the caller so a redelivery (AN-5)
// re-applies the same revocation time deterministically.
func (o *Orchestrator) RevokeCertificate(ctx context.Context, tenantID, fingerprint, serial, reason string, revokedAt time.Time) error {
	return o.RevokeCertificateForCA(ctx, tenantID, fingerprint, serial, "", reason, 0, revokedAt)
}

// RevokeCertificateForCA records a certificate.revoked event for an inventoried
// cert and, when caID is set, also lets the projector update the OCSP/CRL serial
// row from the same event. This keeps certificate inventory and responder state
// rebuildable from one source-of-truth fact (CORRECT-002 / RED-002).
func (o *Orchestrator) RevokeCertificateForCA(ctx context.Context, tenantID, fingerprint, serial, caID, reason string, reasonCode int, revokedAt time.Time) error {
	payload, err := json.Marshal(projections.CertificateRevoked{
		Fingerprint: fingerprint, CAID: caID, Serial: serial, Reason: reason, ReasonCode: reasonCode, RevokedAt: revokedAt.UTC(),
	})
	if err != nil {
		return err
	}
	if caID == "" {
		_, err = o.emit(ctx, projections.EventCertificateRevoked, tenantID, payload)
		return err
	}
	eventID := "certificate-direct:" + crypto.SHA256Hex([]byte(tenantID+"\x00"+string(payload)))
	return o.revokeCertificateForCAWithAuthority(ctx, tenantID, eventID, fingerprint, serial, caID, reason, reasonCode, payload)
}

// RevokeCertificateForCAWithEventID is the durable receiver form used by H3.
// The stable event identity closes the worker crash window: a retry may project
// the same revocation again, but it cannot append a second semantic revocation.
func (o *Orchestrator) RevokeCertificateForCAWithEventID(ctx context.Context, tenantID, eventID, fingerprint, serial, caID, reason string, reasonCode int) error {
	if strings.TrimSpace(eventID) == "" {
		return errors.New("orchestrator: revocation event id is required")
	}
	payload, err := json.Marshal(projections.CertificateRevoked{
		Fingerprint: fingerprint, CAID: caID, Serial: serial, Reason: reason, ReasonCode: reasonCode,
	})
	if err != nil {
		return err
	}
	if caID == "" {
		_, err = o.emitPreparedExact(ctx, events.Event{
			ID: eventID, Type: projections.EventCertificateRevoked, TenantID: tenantID, Data: payload,
		})
		return err
	}
	return o.revokeCertificateForCAWithAuthority(ctx, tenantID, eventID, fingerprint, serial, caID, reason, reasonCode, payload)
}

func (o *Orchestrator) revokeCertificateForCAWithAuthority(ctx context.Context, tenantID, eventID, fingerprint, serial, caID, reason string, reasonCode int, payload []byte) error {
	if !crypto.IsValidRevocationReason(reason) || reason == "removeFromCRL" ||
		crypto.CRLReasonCode(crypto.RevocationReason(reason)) != reasonCode {
		return ErrCertificateRevocationInvalid
	}
	ctx, release, err := o.beginTenantCommand(ctx, tenantID)
	if err != nil {
		return err
	}
	defer release()
	certificate, err := o.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
	if err != nil {
		return err
	}
	if certificate.Serial != serial || (certificate.CAID != "" && certificate.CAID != caID) {
		return fmt.Errorf("%w: direct certificate revocation target differs from inventory", store.ErrIdempotencyConflict)
	}
	if _, found, err := o.store.LookupIssuedCert(ctx, tenantID, caID, serial); err != nil {
		return err
	} else if !found {
		return fmt.Errorf("%w: direct certificate revocation has no issuer record", store.ErrIdempotencyConflict)
	}
	first, err := o.store.ClaimCertificateRevocationAuthority(ctx, store.CertificateRevocationAuthorityCommand{
		Event: events.Event{ID: eventID, Type: projections.EventCertificateRevoked,
			TenantID: tenantID, Time: time.Now().UTC().Truncate(time.Microsecond),
			SchemaVersion: events.DefaultSchemaVersion, Data: payload},
		RequestBinding: crypto.SHA256Hex([]byte(tenantID + "\x00" + string(payload))),
		Targets: []store.CertificateRevocationAuthorityTarget{{
			CAID: caID, Serial: serial, Fingerprint: fingerprint,
		}},
	})
	if err != nil {
		return err
	}
	_, err = o.emitPreparedExact(ctx, first.Event)
	return err
}

// SupersedeCertificate records a certificate.superseded event (keyed by the
// cert's fingerprint) and projects it, so the inventoried certificate's status
// becomes superseded and renewed_at is stamped (CORRECT-002). The status change
// is driven through the projector (the sole read-model writer, AN-2), so it is
// reconstructed from the log on a Rebuild() rather than lost — the same treatment
// as RevokeCertificate. renewedAt is supplied by the caller so a redelivery (AN-5)
// re-applies the same time deterministically; supersededBySerial is the successor
// serial, recorded for the audit trail.
func (o *Orchestrator) SupersedeCertificate(ctx context.Context, tenantID, fingerprint, serial, supersededBySerial string, renewedAt time.Time) error {
	payload, err := json.Marshal(projections.CertificateSuperseded{
		Fingerprint: fingerprint, Serial: serial, SupersededBy: supersededBySerial, RenewedAt: renewedAt.UTC(),
	})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventCertificateSuperseded, tenantID, payload)
	return err
}

// RevokeAgentCertificate commits an independent admission fence before
// publishing and projecting the exact agent.cert.revoked event.
func (o *Orchestrator) RevokeAgentCertificate(ctx context.Context, tenantID, agentID, agentName, serial, fingerprint, reason string, revokedAt time.Time) (projections.AgentCertRevoked, error) {
	agentID = strings.TrimSpace(agentID)
	agentName = strings.TrimSpace(agentName)
	var err error
	serial, err = mtls.CanonicalAgentCertificateSerial(serial)
	if err != nil {
		return projections.AgentCertRevoked{}, err
	}
	fingerprint = normalizeAgentCertFingerprint(fingerprint)
	reason = strings.TrimSpace(reason)
	if agentID == "" {
		return projections.AgentCertRevoked{}, fmt.Errorf("orchestrator: agent certificate revocation requires an agent id")
	}
	if serial == "" && fingerprint == "" {
		return projections.AgentCertRevoked{}, fmt.Errorf("orchestrator: agent certificate revocation requires a serial or fingerprint")
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	revokedAt = revokedAt.UTC().Truncate(time.Microsecond)
	result := projections.AgentCertRevoked{
		ID: agentID, Agent: agentName, Serial: serial, Fingerprint: fingerprint,
		Reason: reason, RevokedAt: revokedAt,
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return projections.AgentCertRevoked{}, err
	}
	var actor *events.Actor
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = &a
	}
	command, created, err := o.store.ClaimAgentRemovalCommand(ctx, store.AgentRemovalCommand{
		TenantID: tenantID, AgentID: agentID, Kind: "cert", Serial: serial, Fingerprint: fingerprint,
		Event: events.Event{ID: uuid.NewString(), Type: projections.EventAgentCertRevoked,
			TenantID: tenantID, SchemaVersion: events.DefaultSchemaVersion,
			Time: revokedAt, Data: payload, Actor: actor},
	})
	if err != nil {
		return projections.AgentCertRevoked{}, err
	}
	if command.Status == "pending" {
		if err := o.reconcileAgentRemovalCommand(ctx, command, created); err != nil {
			return projections.AgentCertRevoked{}, err
		}
		if err := json.Unmarshal(command.Event.Data, &result); err != nil {
			return projections.AgentCertRevoked{}, err
		}
		if _, ended, err := o.store.AgentCertificatesEnded(ctx, tenantID, agentID); err != nil {
			return projections.AgentCertRevoked{}, err
		} else if ended {
			if err := o.endLeftAgentWork(ctx, tenantID, agentID, true); err != nil {
				return projections.AgentCertRevoked{}, err
			}
		}
	} else {
		// Completion discards the SQL copy of the reason and actor. Read the
		// indexed immutable source event for the exact first-writer receipt;
		// a later key may not claim that its different reason took effect.
		retained, found, err := o.log.EventByID(ctx, command.Event.ID)
		if err != nil {
			return projections.AgentCertRevoked{}, err
		}
		if !found || retained.Sequence == 0 || retained.TenantID != tenantID ||
			retained.Type != projections.EventAgentCertRevoked ||
			!retained.Time.Equal(command.Event.Time) {
			return projections.AgentCertRevoked{}, errors.New("orchestrator: completed agent certificate removal has no matching retained event")
		}
		if err := json.Unmarshal(retained.Data, &result); err != nil {
			return projections.AgentCertRevoked{}, err
		}
		retainedSerial, err := mtls.CanonicalAgentCertificateSerial(result.Serial)
		commandSerial, commandErr := mtls.CanonicalAgentCertificateSerial(command.Serial)
		if err != nil || commandErr != nil || result.ID != agentID || retainedSerial != commandSerial ||
			normalizeAgentCertFingerprint(result.Fingerprint) != command.Fingerprint {
			return projections.AgentCertRevoked{}, errors.New("orchestrator: retained agent certificate removal differs from durable selector")
		}
	}
	return result, nil
}

// OffboardAgent records an agent.offboarded event and projects the agents read
// model to a terminal tombstone. The served mTLS channel rejects that tenant-scoped
// agent id before any future heartbeat, renewal, or inventory RPC can append work.
func (o *Orchestrator) OffboardAgent(ctx context.Context, tenantID, agentID, reason string) (store.Agent, error) {
	agentID = strings.TrimSpace(agentID)
	reason = strings.TrimSpace(reason)
	if agentID == "" {
		return store.Agent{}, fmt.Errorf("orchestrator: agent offboarding requires an agent id")
	}
	existing, err := o.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return store.Agent{}, err
	}
	actor := ""
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = a.Subject
	}
	payload, err := json.Marshal(projections.AgentOffboarded{
		ID: agentID, Agent: existing.Name, Reason: reason, OffboardedBy: actor,
	})
	if err != nil {
		return store.Agent{}, err
	}
	var eventActor *events.Actor
	if a, ok := events.ActorFromContext(ctx); ok {
		eventActor = &a
	}
	command, created, err := o.store.ClaimAgentRemovalCommand(ctx, store.AgentRemovalCommand{
		TenantID: tenantID, AgentID: agentID, Kind: "offboard",
		Event: events.Event{ID: uuid.NewString(), Type: projections.EventAgentOffboarded,
			TenantID: tenantID, SchemaVersion: events.DefaultSchemaVersion,
			Time: time.Now().UTC().Truncate(time.Microsecond), Data: payload, Actor: eventActor},
	})
	if err != nil {
		return store.Agent{}, err
	}
	if command.Status == "pending" {
		if err := o.reconcileAgentRemovalCommand(ctx, command, created); err != nil {
			return store.Agent{}, err
		}
	}
	if err := o.endLeftAgentWork(ctx, tenantID, agentID, false); err != nil {
		return store.Agent{}, err
	}
	return o.store.GetAgent(ctx, tenantID, agentID)
}

func normalizeAgentCertFingerprint(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "sha256:")
	return strings.ReplaceAll(v, ":", "")
}

// UpsertTenantMember records a governed tenant principal. The member row is a
// projection of tenant.member.upserted, so a rebuild restores the same admin
// inventory operators used to create RA approvers.
func (o *Orchestrator) UpsertTenantMember(ctx context.Context, tenantID string, member store.TenantMember) (store.TenantMember, error) {
	return o.upsertTenantMember(ctx, tenantID, member, false, nil)
}

// ErrReservedMemberSubject refuses a member whose subject is in the control
// plane's own system-actor namespace.
var ErrReservedMemberSubject = fmt.Errorf("orchestrator: member subjects starting with %q are reserved for the control plane", auth.ReservedSubjectPrefix)

// UpsertTenantMemberWithAdmission checks tenant API authority in the durable
// command claim, where the target member cannot change between read and claim.
func (o *Orchestrator) UpsertTenantMemberWithAdmission(ctx context.Context, tenantID string, member store.TenantMember, admit store.TenantMemberAdmission) (store.TenantMember, error) {
	if admit == nil {
		return store.TenantMember{}, errors.New("orchestrator: member admission is required")
	}
	return o.upsertTenantMember(ctx, tenantID, member, false, admit)
}

// UpsertSCIMTenantMember admits a new SCIM subject only when no local member or
// bearer-token owner already holds it. The store repeats this check under the
// durable subject lock immediately before the event command is committed.
func (o *Orchestrator) UpsertSCIMTenantMember(ctx context.Context, tenantID string, member store.TenantMember) (store.TenantMember, error) {
	return o.upsertTenantMember(ctx, tenantID, member, true, nil)
}

// BindMemberLoginSource records that a member record is bound to the browser
// login source of a sign-in (C0065). previous is the source it moves from when
// that method is no longer enabled, else empty. The person signing in is the
// event's actor.
func (o *Orchestrator) BindMemberLoginSource(ctx context.Context, tenantID, subject, source, previous string) error {
	if subject == "" || !store.ValidMemberLoginSource(source) || (previous != "" && !store.ValidMemberLoginSource(previous)) {
		return errors.New("orchestrator: invalid member login source")
	}
	payload, err := json.Marshal(projections.TenantMemberLoginSourceBound{Subject: subject, Source: source, Previous: previous})
	if err != nil {
		return err
	}
	_, err = o.emit(events.ContextWithActor(ctx, events.Actor{Subject: subject}),
		projections.EventTenantMemberLoginSourceBound, tenantID, payload)
	return err
}

func (o *Orchestrator) upsertTenantMember(ctx context.Context, tenantID string, member store.TenantMember, scimOnly bool, admit store.TenantMemberAdmission) (store.TenantMember, error) {
	if err := authz.MayWrite(ctx, tenantID, "who is a member"); err != nil {
		return store.TenantMember{}, err
	}
	// C0448: no member record, whichever path writes it (manual, SCIM, a
	// baseline or a change set), may carry the control plane's own namespace.
	if auth.ReservedSubject(member.Subject) {
		return store.TenantMember{}, ErrReservedMemberSubject
	}
	if member.Source == "" {
		member.Source = "manual"
	}
	payload, err := json.Marshal(projections.TenantMemberUpserted{
		Subject: member.Subject, DisplayName: member.DisplayName, Email: member.Email,
		Roles: member.Roles, Source: member.Source, SCIM: member.SCIM,
	})
	if err != nil {
		return store.TenantMember{}, err
	}
	version := 1
	if member.SCIM != nil {
		version = projections.TenantMemberSCIMSchemaVersion
	}
	var actor *events.Actor
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = &a
	}
	event := events.Event{ID: uuid.NewString(), Type: projections.EventTenantMemberUpserted,
		TenantID: tenantID, SchemaVersion: version, Time: time.Now().UTC().Truncate(time.Microsecond),
		Data: payload, Actor: actor}
	if err := o.log.PreflightAppendCapacity(event); err != nil {
		return store.TenantMember{}, err
	}
	requireActive, _ := ctx.Value(requireActiveMemberUpsertKey{}).(bool)
	var command store.TenantMemberUpsertCommand
	if scimOnly {
		command, _, err = o.store.ClaimSCIMTenantMemberUpsertCommand(ctx, tenantID, member.Subject, event, requireActive, o.decidedMember(nil, member.Roles, false))
	} else if admit = o.decidedMember(admit, member.Roles, true); admit != nil {
		command, _, err = o.store.ClaimAuthorizedTenantMemberUpsertCommand(ctx, tenantID, member.Subject, event, requireActive, admit)
	} else {
		command, _, err = o.store.ClaimTenantMemberUpsertCommand(ctx, tenantID, member.Subject, event, requireActive)
	}
	if err != nil {
		return store.TenantMember{}, err
	}
	if command.Status == "pending" {
		err = o.reconcileTenantMemberUpsertCommand(ctx, command)
	}
	if err != nil {
		return store.TenantMember{}, err
	}
	// Projection preserves the original creation time on updates. Return the
	// committed member so this response agrees with subsequent reads and retries.
	return o.store.GetTenantMember(ctx, tenantID, member.Subject)
}

type requireActiveMemberUpsertKey struct{}

// UpsertActiveTenantMember applies a SCIM group delta only while the member is
// still active at source append. A stale group read must not rehire a principal.
func (o *Orchestrator) UpsertActiveTenantMember(ctx context.Context, tenantID string, member store.TenantMember) (store.TenantMember, error) {
	return o.upsertTenantMember(context.WithValue(ctx, requireActiveMemberUpsertKey{}, true), tenantID, member, true, nil)
}

// OffboardTenantMember records member retirement and lets the projector revoke
// every active API token for that subject. revokedCount is evidence captured
// before the event is applied; replay is still deterministic because the event
// carries the subject and the projection revokes by subject.
func (o *Orchestrator) OffboardTenantMember(ctx context.Context, tenantID, subject, reason string) (store.TenantMember, int, error) {
	return o.offboardTenantMember(ctx, tenantID, subject, reason, nil, nil)
}

// OffboardTenantMemberWithAdmission checks tenant API authority under the
// durable member command lock before a retirement event can be claimed.
func (o *Orchestrator) OffboardTenantMemberWithAdmission(ctx context.Context, tenantID, subject, reason string, admit store.TenantMemberAdmission) (store.TenantMember, int, error) {
	if admit == nil {
		return store.TenantMember{}, 0, errors.New("orchestrator: member admission is required")
	}
	return o.offboardTenantMember(ctx, tenantID, subject, reason, nil, admit)
}

// OffboardSCIMTenantMember records identifiers and access removal in one event;
// inactive-first provisioning must never briefly activate the principal.
func (o *Orchestrator) OffboardSCIMTenantMember(ctx context.Context, tenantID, subject, reason string, identity *store.SCIMIdentity) (store.TenantMember, int, error) {
	return o.offboardTenantMember(ctx, tenantID, subject, reason, identity, nil)
}

func (o *Orchestrator) offboardTenantMember(ctx context.Context, tenantID, subject, reason string, identity *store.SCIMIdentity, admit store.TenantMemberAdmission) (store.TenantMember, int, error) {
	if err := authz.MayWrite(ctx, tenantID, "who is a member"); err != nil {
		return store.TenantMember{}, 0, err
	}
	actor := ""
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = a.Subject
	}
	version := 1
	if identity != nil {
		version = projections.TenantMemberSCIMSchemaVersion
	}
	var eventActor *events.Actor
	if a, ok := events.ActorFromContext(ctx); ok {
		eventActor = &a
	}
	makeEvent := func(count int) (events.Event, error) {
		payload, err := json.Marshal(projections.TenantMemberOffboarded{
			Subject: subject, Reason: reason, OffboardedBy: actor, RevokedTokenCount: count, SCIM: identity,
		})
		if err != nil {
			return events.Event{}, err
		}
		event := events.Event{ID: uuid.NewString(), Type: projections.EventTenantMemberOffboarded,
			TenantID: tenantID, SchemaVersion: version, Time: time.Now().UTC().Truncate(time.Microsecond),
			Data: payload, Actor: eventActor}
		if err := o.log.PreflightAppendCapacity(event); err != nil {
			return events.Event{}, err
		}
		return event, nil
	}
	var command store.TenantMemberOffboardCommand
	var revokedCount int
	var created bool
	var err error
	if identity != nil {
		command, revokedCount, created, err = o.store.ClaimSCIMTenantMemberOffboardCommand(ctx, tenantID, subject, makeEvent)
	} else if admit != nil {
		command, revokedCount, created, err = o.store.ClaimAuthorizedTenantMemberOffboardCommand(ctx, tenantID, subject, makeEvent, admit)
	} else {
		command, revokedCount, created, err = o.store.ClaimTenantMemberOffboardCommand(ctx, tenantID, subject, makeEvent)
	}
	if err != nil {
		return store.TenantMember{}, 0, err
	}
	if !created && command.Status == "pending" {
		var first projections.TenantMemberOffboarded
		if err := json.Unmarshal(command.Event.Data, &first); err != nil {
			return store.TenantMember{}, 0, err
		}
		revokedCount = first.RevokedTokenCount
	}
	if command.Status == "pending" {
		if err := o.reconcileTenantMemberOffboardCommand(ctx, command, created); err != nil {
			return store.TenantMember{}, 0, err
		}
	}
	member, err := o.store.GetTenantMember(ctx, tenantID, subject)
	if err != nil {
		return store.TenantMember{}, 0, err
	}
	return member, revokedCount, nil
}

type mintingCredentialKey struct{}

// WithMintingCredential names the API token or machine session a mint request
// authenticated with, so revoking it also revokes what it minted (M0021).
func WithMintingCredential(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mintingCredentialKey{}, id)
}

type hostMinterKey struct{}

// WithHostMinter names the operating-system user and the host of the host command that mints a
// token. CreateAPIToken records both in the token's event.
func WithHostMinter(ctx context.Context, user, host string) context.Context {
	user, host = strings.TrimSpace(user), strings.TrimSpace(host)
	if user == "" && host == "" {
		return ctx
	}
	return context.WithValue(ctx, hostMinterKey{}, [2]string{user, host})
}

// CreateAPIToken records a served API-token mint. The event carries only the
// hash; raw is returned exactly once to the caller and is never persisted in the
// token table or event log.
func (o *Orchestrator) CreateAPIToken(ctx context.Context, tenantID, subject string, scopes []string, expiresAt *time.Time) (store.APITokenRecord, []byte, error) {
	return o.createAPIToken(ctx, tenantID, subject, scopes, expiresAt, apiTokenShape{})
}

// CreateAssistantKey records a key for an assistant. The subject starts with
// auth.AssistantSubjectPrefix, the key has an end, and ownerID may name the owner record
// of the team or person that answers for it.
func (o *Orchestrator) CreateAssistantKey(ctx context.Context, tenantID, subject string, scopes []string, expiresAt *time.Time, ownerID string) (store.APITokenRecord, []byte, error) {
	if subject != auth.AssistantSubject(subject) || subject == "" || expiresAt == nil {
		return store.APITokenRecord{}, nil, errors.New("orchestrator: an assistant key needs a name and an end")
	}
	return o.createAPIToken(ctx, tenantID, subject, scopes, expiresAt, apiTokenShape{assistant: true, ownerID: ownerID})
}

// apiTokenShape is what tells one new token from an ordinary access key.
type apiTokenShape struct {
	limit     APITokenLimit
	assistant bool
	ownerID   string
}

func (o *Orchestrator) createAPIToken(ctx context.Context, tenantID, subject string, scopes []string, expiresAt *time.Time, shape apiTokenShape) (store.APITokenRecord, []byte, error) {
	limit := shape.limit
	minter := ""
	if actor, ok := events.ActorFromContext(ctx); ok {
		minter = strings.TrimSpace(actor.Subject)
	}
	generate := auth.GenerateAPIToken
	if shape.assistant {
		generate = auth.GenerateAssistantKey
	}
	raw, hash, err := generate()
	if err != nil {
		return store.APITokenRecord{}, nil, err
	}
	id := uuid.NewString()
	via, _ := ctx.Value(mintingCredentialKey{}).(string)
	hostMinter, _ := ctx.Value(hostMinterKey{}).([2]string)
	origin, claimed, err := o.apiTokenOrigin(ctx, tenantID, minter, via)
	if err != nil {
		secret.Wipe(raw)
		return store.APITokenRecord{}, nil, err
	}
	payload, err := json.Marshal(projections.APITokenCreated{
		ID: id, TokenHash: hash, Subject: subject, Scopes: scopes, ExpiresAt: expiresAt, MintedVia: via,
		Origin: origin, TenantClaimed: claimed, MadeOnHostBy: hostMinter[0], MadeOnHost: hostMinter[1],
		AuthorityID: limit.AuthorityID, ProfileName: limit.ProfileName, OwnerID: shape.ownerID,
	})
	if err != nil {
		secret.Wipe(raw)
		return store.APITokenRecord{}, nil, err
	}
	ev, err := o.emit(ctx, projections.EventAPITokenCreated, tenantID, payload)
	if err != nil {
		secret.Wipe(raw)
		return store.APITokenRecord{}, nil, err
	}
	return store.APITokenRecord{
		ID: id, TenantID: tenantID, TokenHash: hash, Subject: subject, MintedBy: minter, MintedVia: via, Origin: origin,
		MadeOnHostBy: hostMinter[0], MadeOnHost: hostMinter[1],
		LimitAuthorityID: limit.AuthorityID, LimitProfileName: limit.ProfileName,
		Scopes: scopes, ExpiresAt: expiresAt, CreatedAt: ev.Time, OwnerID: shape.ownerID,
	}, raw, nil
}

// apiTokenOrigin decides where a new token counts as minted from. The fixed
// host-command actor is host_cli. A token minted with a host-origin credential
// is host_cli too, so a host token cannot launder its origin by minting a
// child through the API. claimed reports, for a host-origin token, whether the
// tenant already had an active member: no member is the bootstrap case (the
// first token of a tenant), a member means the token is a recovery or an
// intrusion, and the tenant's history says which.
func (o *Orchestrator) apiTokenOrigin(ctx context.Context, tenantID, minter, via string) (origin string, claimed bool, err error) {
	origin = store.APITokenOriginAPI
	switch {
	case minter == eventspec.LocalTokenCreateActor:
		origin = store.APITokenOriginHostCLI
	case via != "" && o.store != nil:
		parent, perr := o.store.GetAPIToken(ctx, tenantID, via)
		switch {
		case perr == nil:
			if parent.EffectiveOrigin() == store.APITokenOriginHostCLI {
				origin = store.APITokenOriginHostCLI
			}
		case store.IsNotFound(perr):
			// A machine session or browser session id: not a token.
		default:
			return "", false, perr
		}
	}
	if origin == store.APITokenOriginHostCLI && o.store != nil {
		claimed, err = o.store.TenantClaimed(ctx, tenantID)
		if err != nil {
			return "", false, err
		}
	}
	return origin, claimed, nil
}

// RevokeAPIToken records explicit token retirement. An already-revoked token is
// a safe no-op so retries and duplicate offboard/manual paths do not create
// noisy events.
func (o *Orchestrator) RevokeAPIToken(ctx context.Context, tenantID, tokenID, reason string) error {
	rec, err := o.store.GetAPIToken(ctx, tenantID, tokenID)
	if err != nil {
		return err
	}
	if rec.RevokedAt != nil {
		return nil
	}
	actor := ""
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = a.Subject
	}
	payload, err := json.Marshal(projections.APITokenRevoked{ID: tokenID, Reason: reason, RevokedBy: actor})
	if err != nil {
		return err
	}
	var eventActor *events.Actor
	if a, ok := events.ActorFromContext(ctx); ok {
		eventActor = &a
	}
	candidate := store.APITokenRevocationCommand{
		TenantID: tenantID, TokenID: tokenID,
		Event: events.Event{
			ID: uuid.NewString(), Type: projections.EventAPITokenRevoked,
			TenantID: tenantID, SchemaVersion: events.DefaultSchemaVersion,
			Time: time.Now().UTC().Truncate(time.Microsecond),
			Data: payload, Actor: eventActor,
		},
	}
	canonical, created, err := o.store.ClaimAPITokenRevocationCommand(ctx, candidate)
	if err != nil {
		return err
	}
	return o.reconcileAPITokenRevocation(ctx, canonical, created)
}

// ExpireAPITokens is the leaseworker entry point for short-lived API keys. It
// finds due rows with a bounded system sweep, then revokes each through the same
// tenant-scoped event command as an explicit admin revoke.
func (o *Orchestrator) ExpireAPITokens(ctx context.Context, now time.Time, limit int) (int, error) {
	expired, err := o.store.ListExpiredAPITokens(ctx, now, limit)
	if err != nil {
		return 0, err
	}
	count := 0
	// One token that cannot be revoked must not keep the tokens after it, of
	// this tenant or another, from expiring.
	var failures []error
	for _, rec := range expired {
		if err := o.RevokeAPIToken(ctx, rec.TenantID, rec.ID, "expired"); err != nil {
			failures = append(failures, err)
			continue
		}
		count++
	}
	return count, errors.Join(failures...)
}

// RecordConnectorDelivery records a connector delivery receipt as event-sourced
// evidence. It is used by served orchestration paths that need to attest to a
// queued connector intent before an external connector worker produces a later
// delivered or failed receipt. A queued intent has zero attempts because no
// receiver I/O has happened yet.
func (o *Orchestrator) RecordConnectorDelivery(ctx context.Context, tenantID string, r store.ConnectorDeliveryReceipt) (store.ConnectorDeliveryReceipt, error) {
	return o.recordConnectorDelivery(ctx, tenantID, "", r)
}

// RecordConnectorDeliveryWithEventID is the durable-receiver form used when an
// enrolled agent reports the result of an outbox claim. The event ID is derived
// from the server-owned job binding, so a response loss can submit the same
// signed result again without appending a second immutable delivery fact. A
// changed body under the same ID fails closed.
func (o *Orchestrator) RecordConnectorDeliveryWithEventID(
	ctx context.Context,
	tenantID, eventID string,
	r store.ConnectorDeliveryReceipt,
) (store.ConnectorDeliveryReceipt, error) {
	if strings.TrimSpace(eventID) == "" {
		return store.ConnectorDeliveryReceipt{}, errors.New("orchestrator: connector delivery event id is required")
	}
	return o.recordConnectorDelivery(ctx, tenantID, eventID, r)
}

func (o *Orchestrator) recordConnectorDelivery(
	ctx context.Context,
	tenantID, eventID string,
	r store.ConnectorDeliveryReceipt,
) (store.ConnectorDeliveryReceipt, error) {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if r.Attempts == 0 && r.Status != "queued" {
		r.Attempts = 1
	}
	receipt := projections.ConnectorDeliveryRecorded{
		ID: r.ID, OutboxRef: projections.EventOutboxRefOf(tenantID, r.OutboxID), IdentityID: r.IdentityID, Destination: r.Destination,
		Connector: r.Connector, Target: r.Target, Fingerprint: r.Fingerprint,
		Status: r.Status, Attempts: r.Attempts, Reason: r.Reason, Detail: r.Detail,
		RollbackRef: r.RollbackRef, IdempotencyKey: r.IdempotencyKey,
		AdoptedPredecessorFingerprint: r.AdoptedPredecessor,
	}
	version, record := receipt.AtTarget(r.BoundTargetID, r.CommandQueuedAt)
	if eventID != "" && version == projections.ConnectorDeliveryTargetSchemaVersion {
		// A rolling upgrade can retry a signed report already accepted by
		// an older replica. Compare all fields that replica recorded.
		old, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return store.ConnectorDeliveryReceipt{}, err
		}
		if found && old.SchemaVersion < version {
			version, record = projections.ConnectorDeliveryRefSchemaVersion, receipt
		}
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return store.ConnectorDeliveryReceipt{}, err
	}
	var ev events.Event
	if eventID == "" {
		ev, err = o.emitVersioned(ctx, projections.EventConnectorDeliveryRecorded, tenantID, version, payload)
	} else {
		ev, err = o.emitPreparedExact(ctx, events.Event{
			ID: eventID, Type: projections.EventConnectorDeliveryRecorded,
			TenantID: tenantID, SchemaVersion: version, Data: payload,
		})
	}
	if err != nil {
		return store.ConnectorDeliveryReceipt{}, err
	}
	r.TenantID = tenantID
	r.CreatedAt = ev.Time
	r.UpdatedAt = ev.Time
	// A confirmed installation of a certificate that was taken back puts it into service again.
	// A failure goes back to the reporter, whose repeated report records it.
	if r.Destination == "connector.deploy" && r.Status == "verified" && r.Fingerprint != "" && r.IdentityID != nil {
		if err := o.recordRestoredByRedelivery(ctx, tenantID, *r.IdentityID, r.Fingerprint); err != nil {
			return store.ConnectorDeliveryReceipt{}, err
		}
	}
	return r, nil
}

// RecordIncidentExecution records the final served incident execution evidence
// pack. The row is a projection of this event, so rebuild/snapshot/offboarding
// all treat the incident result as event-sourced state (AN-2).
func (o *Orchestrator) RecordIncidentExecution(ctx context.Context, tenantID string, r store.IncidentExecution) (store.IncidentExecution, error) {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	payload, err := json.Marshal(projections.IncidentExecutionRecorded{
		ID: r.ID, CompromisedIdentityID: r.CompromisedIdentityID,
		ReplacementIdentityID: r.ReplacementIdentityID, ConnectorDeliveryID: r.ConnectorDeliveryID,
		Status: r.Status, Phase: r.Phase, Reason: r.Reason, BlastRadius: r.BlastRadius,
		RevocationStatus: r.RevocationStatus, EvidenceBundleFormat: r.EvidenceBundleFormat,
		EvidenceBundle: r.EvidenceBundle, FailedTargets: r.FailedTargets, RollbackRefs: r.RollbackRefs,
		IdempotencyKey: r.IdempotencyKey, CreatedBy: r.CreatedBy,
	})
	if err != nil {
		return store.IncidentExecution{}, err
	}
	ev, err := o.emit(ctx, projections.EventIncidentExecutionRecorded, tenantID, payload)
	if err != nil {
		return store.IncidentExecution{}, err
	}
	r.TenantID = tenantID
	r.CreatedAt = ev.Time
	r.UpdatedAt = ev.Time
	return r, nil
}

// RecordRemediationPlaybookRun records the final served playbook evidence pack.
// When outboxDestination is non-empty, the same event payload is also enqueued as
// the durable external-effect intent in the projection transaction (AN-6), keyed
// by the event id so boot reconciliation can recreate a lost right-size intent
// exactly once.
func (o *Orchestrator) RecordRemediationPlaybookRun(ctx context.Context, tenantID string, r store.RemediationPlaybookRun, outboxDestination string) (store.RemediationPlaybookRun, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return store.RemediationPlaybookRun{}, admissionErr
	}
	defer releaseTenant()

	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	payload, err := json.Marshal(projections.RemediationPlaybookRunRecorded{
		ID: r.ID, PlaybookID: r.PlaybookID, TargetIdentityID: r.TargetIdentityID,
		InventoryID: r.InventoryID, Status: r.Status, Phase: r.Phase, Action: r.Action,
		Reason: r.Reason, Connector: r.Connector, Target: r.Target,
		OutboxRef:           projections.EventOutboxRefOf(tenantID, r.OutboxID),
		ConnectorDeliveryID: r.ConnectorDeliveryID, ScopeDelta: r.ScopeDelta,
		EvidenceRefs: r.EvidenceRefs, RollbackRefs: r.RollbackRefs,
		IdempotencyKey: r.IdempotencyKey, RequestBinding: r.RequestBinding,
		InitialHTTPStatus: r.InitialHTTPStatus, InitialResponse: r.InitialResponse,
		TerminalReason: r.TerminalReason, CreatedBy: r.CreatedBy,
	})
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	var ev events.Event
	if err := o.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = o.log.Append(ctx, events.Event{Type: projections.EventRemediationPlaybookRunRecorded, TenantID: tenantID, SchemaVersion: projections.RemediationPlaybookRunRefSchemaVersion, Data: payload})
		if err != nil {
			return err
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if outboxDestination == "" {
			return nil
		}
		if o.outbox == nil {
			return fmt.Errorf("orchestrator: remediation playbook outbox is not configured")
		}
		_, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
			TenantID:       tenantID,
			Destination:    outboxDestination,
			IdempotencyKey: ev.ID,
			Payload:        payload,
		})
		return err
	}); err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	r.TenantID = tenantID
	r.CreatedAt = ev.Time
	r.UpdatedAt = ev.Time
	return r, nil
}

// RecordConnectorRightSizeOperation appends and projects the deterministic
// durable command. The event projector atomically creates the queued run,
// receipt, and outbox intent. After projection this method reloads the row that
// won the key and compares it with the caller's command, so concurrent changed
// callers get a conflict and never inherit another caller's response.
func (o *Orchestrator) RecordConnectorRightSizeOperation(ctx context.Context, tenantID string, r store.RemediationPlaybookRun) (store.RemediationPlaybookRun, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return store.RemediationPlaybookRun{}, admissionErr
	}
	defer releaseTenant()

	identity := ConnectorRightSizeIdentityFor(tenantID, r.IdempotencyKey)
	if tenantID == "" || r.IdempotencyKey == "" || r.RequestBinding == "" ||
		r.ID != identity.OperationID || r.ConnectorDeliveryID == nil ||
		*r.ConnectorDeliveryID != identity.DeliveryID || r.Action != "right_size" ||
		r.InitialHTTPStatus == 0 || len(r.InitialResponse) == 0 {
		return store.RemediationPlaybookRun{}, fmt.Errorf("orchestrator: connector right-size operation is incomplete")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	r.UpdatedAt = r.CreatedAt
	payload, err := json.Marshal(projections.RemediationPlaybookRunRecorded{
		ID: r.ID, PlaybookID: r.PlaybookID, TargetIdentityID: r.TargetIdentityID,
		InventoryID: r.InventoryID, Status: r.Status, Phase: r.Phase, Action: r.Action,
		Reason: r.Reason, Connector: r.Connector, Target: r.Target,
		ConnectorDeliveryID: r.ConnectorDeliveryID, ScopeDelta: r.ScopeDelta,
		EvidenceRefs: r.EvidenceRefs, RollbackRefs: r.RollbackRefs,
		IdempotencyKey: r.IdempotencyKey, RequestBinding: r.RequestBinding,
		InitialHTTPStatus: r.InitialHTTPStatus, InitialResponse: r.InitialResponse,
		OutboxIdempotencyKey: identity.OutboxIdempotencyKey, CreatedBy: r.CreatedBy,
	})
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	ev, err := o.log.Append(ctx, events.Event{
		ID: identity.RequestedEventID, Type: projections.EventRemediationPlaybookRunRecorded,
		TenantID: tenantID, Time: r.CreatedAt, SchemaVersion: projections.RemediationPlaybookRunRefSchemaVersion, Data: payload,
	})
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return o.proj.ApplyTx(ctx, tx, ev)
	}); err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) {
			return store.RemediationPlaybookRun{}, ErrIdempotencyConflict
		}
		return store.RemediationPlaybookRun{}, err
	}
	authoritative, err := o.store.GetRemediationPlaybookRunByIdempotencyKey(ctx, tenantID, r.IdempotencyKey)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if authoritative.ID != identity.OperationID ||
		!crypto.ConstantTimeEqual([]byte(authoritative.RequestBinding), []byte(r.RequestBinding)) {
		return store.RemediationPlaybookRun{}, ErrIdempotencyConflict
	}
	return authoritative, nil
}

// RecordIncidentFleetReissuance records a compromised-issuer fleet reissuance
// evidence snapshot. The row is a projection of this event, so pause/resume,
// rollback evidence, rebuild, and snapshot restore all replay from the immutable
// log instead of mutating read state directly (AN-2).
func (o *Orchestrator) RecordIncidentFleetReissuance(ctx context.Context, tenantID string, r store.IncidentFleetReissuanceRun) (store.IncidentFleetReissuanceRun, error) {
	return o.recordIncidentFleetReissuance(ctx, tenantID, "", r)
}

// RecordIncidentFleetReissuanceWithEventID records a retry-stable H3 mirror of
// one H2 transition. Duplicate suppression is accepted only when the retained
// event has the exact same payload, so a crashed receiver cannot silently bind
// one transition identity to different incident evidence.
func (o *Orchestrator) RecordIncidentFleetReissuanceWithEventID(
	ctx context.Context,
	tenantID, eventID string,
	r store.IncidentFleetReissuanceRun,
) (store.IncidentFleetReissuanceRun, error) {
	if strings.TrimSpace(eventID) == "" {
		return store.IncidentFleetReissuanceRun{}, errors.New("orchestrator: incident fleet evidence event id is required")
	}
	return o.recordIncidentFleetReissuance(ctx, tenantID, eventID, r)
}

func (o *Orchestrator) recordIncidentFleetReissuance(
	ctx context.Context,
	tenantID, eventID string,
	r store.IncidentFleetReissuanceRun,
) (store.IncidentFleetReissuanceRun, error) {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	batches := make([]projections.FleetReissuanceBatch, 0, len(r.Batches))
	for _, b := range r.Batches {
		batches = append(batches, projections.FleetReissuanceBatch{
			Index: b.Index, Status: b.Status, IdentityIDs: b.IdentityIDs,
			ReplacementIdentityIDs: b.ReplacementIdentityIDs, HealthGate: b.HealthGate,
		})
	}
	healthGates := make([]projections.FleetReissuanceHealthGate, 0, len(r.HealthGates))
	for _, g := range r.HealthGates {
		healthGates = append(healthGates, projections.FleetReissuanceHealthGate{Name: g.Name, Status: g.Status})
	}
	payload, err := json.Marshal(projections.IncidentFleetReissuanceRecorded{
		ID: r.ID, IssuerID: r.IssuerID, Status: r.Status, Phase: r.Phase,
		MigrationRunID: r.MigrationRunID, ReplacementAuthorityID: r.ReplacementAuthorityID,
		Mode: r.Mode, PlanDigest: r.PlanDigest, ExactTrustStoreIDs: r.ExactTrustStoreIDs,
		ExactTrustHosts: r.ExactTrustHosts, CandidateTrustStoreIDs: r.CandidateTrustStoreIDs,
		CandidateTrustHosts: r.CandidateTrustHosts,
		Reason:              r.Reason, BatchSize: r.BatchSize, NextBatchIndex: r.NextBatchIndex,
		HaltedReason: r.HaltedReason, Connector: r.Connector, Target: r.Target,
		GraphImpact: r.GraphImpact, AffectedIdentityIDs: r.AffectedIdentityIDs,
		ReplacementIdentityIDs: r.ReplacementIdentityIDs, RevokedIdentityIDs: r.RevokedIdentityIDs,
		ConnectorDeliveryIDs: r.ConnectorDeliveryIDs, Batches: batches, HealthGates: healthGates,
		FailedTargets: r.FailedTargets, RollbackRefs: r.RollbackRefs,
		EvidenceBundleFormat: r.EvidenceBundleFormat, EvidenceBundle: r.EvidenceBundle,
		IdempotencyKey: r.IdempotencyKey, CreatedBy: r.CreatedBy,
	})
	if err != nil {
		return store.IncidentFleetReissuanceRun{}, err
	}
	var ev events.Event
	if eventID == "" {
		ev, err = o.emit(ctx, projections.EventIncidentFleetReissuanceRecorded, tenantID, payload)
	} else {
		expected := events.Event{
			ID: eventID, Type: projections.EventIncidentFleetReissuanceRecorded,
			TenantID: tenantID, Data: payload,
		}
		ev, err = o.emitPrepared(ctx, expected)
		if err == nil && (ev.ID != expected.ID || ev.Type != expected.Type ||
			ev.TenantID != expected.TenantID || !bytes.Equal(ev.Data, expected.Data)) {
			err = fmt.Errorf("%w: canonical incident fleet evidence differs", store.ErrIdempotencyConflict)
		}
	}
	if err != nil {
		return store.IncidentFleetReissuanceRun{}, err
	}
	r.TenantID = tenantID
	if r.CreatedAt.IsZero() {
		r.CreatedAt = ev.Time
	}
	r.UpdatedAt = ev.Time
	return r, nil
}

// RecordIncidentFleetReissuanceAndEnqueueBatch projects the cursor update and
// publishes that exact batch in one PostgreSQL transaction. The immutable event
// is also sufficient for ReconcileOutbox to heal the narrow event/SQL crash gap.
func (o *Orchestrator) RecordIncidentFleetReissuanceAndEnqueueBatch(
	ctx context.Context, tenantID string, r store.IncidentFleetReissuanceRun, batchIndex int,
) (store.IncidentFleetReissuanceRun, error) {
	if batchIndex <= 0 {
		return store.IncidentFleetReissuanceRun{}, errors.New("orchestrator: fleet batch index must be positive")
	}
	if r.MigrationRunID != "" {
		return store.IncidentFleetReissuanceRun{}, fmt.Errorf(
			"orchestrator: incident run %s is driven by migration run %s; the legacy fleet batch lane does not apply", r.ID, r.MigrationRunID)
	}
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	batches := make([]projections.FleetReissuanceBatch, 0, len(r.Batches))
	for _, b := range r.Batches {
		batches = append(batches, projections.FleetReissuanceBatch{
			Index: b.Index, Status: b.Status, IdentityIDs: b.IdentityIDs,
			ReplacementIdentityIDs: b.ReplacementIdentityIDs, HealthGate: b.HealthGate,
		})
	}
	healthGates := make([]projections.FleetReissuanceHealthGate, 0, len(r.HealthGates))
	for _, g := range r.HealthGates {
		healthGates = append(healthGates, projections.FleetReissuanceHealthGate{Name: g.Name, Status: g.Status})
	}
	payload, err := json.Marshal(projections.IncidentFleetReissuanceRecorded{
		ID: r.ID, IssuerID: r.IssuerID, Status: r.Status, Phase: r.Phase,
		MigrationRunID: r.MigrationRunID, ReplacementAuthorityID: r.ReplacementAuthorityID,
		Mode: r.Mode, PlanDigest: r.PlanDigest, ExactTrustStoreIDs: r.ExactTrustStoreIDs,
		ExactTrustHosts: r.ExactTrustHosts, CandidateTrustStoreIDs: r.CandidateTrustStoreIDs,
		CandidateTrustHosts: r.CandidateTrustHosts,
		Reason:              r.Reason, BatchSize: r.BatchSize, NextBatchIndex: r.NextBatchIndex,
		HaltedReason: r.HaltedReason, Connector: r.Connector, Target: r.Target,
		GraphImpact: r.GraphImpact, AffectedIdentityIDs: r.AffectedIdentityIDs,
		ReplacementIdentityIDs: r.ReplacementIdentityIDs, RevokedIdentityIDs: r.RevokedIdentityIDs,
		ConnectorDeliveryIDs: r.ConnectorDeliveryIDs, Batches: batches, HealthGates: healthGates,
		FailedTargets: r.FailedTargets, RollbackRefs: r.RollbackRefs,
		EvidenceBundleFormat: r.EvidenceBundleFormat, EvidenceBundle: r.EvidenceBundle,
		IdempotencyKey: r.IdempotencyKey, CreatedBy: r.CreatedBy,
	})
	if err != nil {
		return store.IncidentFleetReissuanceRun{}, err
	}
	commandPayload, err := json.Marshal(FleetReissuanceBatchCommand{RunID: r.ID, BatchIndex: batchIndex})
	if err != nil {
		return store.IncidentFleetReissuanceRun{}, err
	}
	var ev events.Event
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		ev, err = o.log.Append(ctx, events.Event{
			Type: projections.EventIncidentFleetReissuanceRecorded, TenantID: tenantID, Data: payload,
		})
		if err != nil {
			return err
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		_, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
			TenantID: tenantID, Destination: DestinationFleetReissuanceBatch,
			IdempotencyKey: FleetReissuanceBatchIdempotencyKey(r.ID, batchIndex),
			EffectLane:     DestinationFleetReissuanceBatch + ":" + r.ID,
			Payload:        commandPayload, RequiredAgentRole: "control_plane",
		})
		return err
	})
	if err != nil {
		return store.IncidentFleetReissuanceRun{}, err
	}
	r.TenantID = tenantID
	if r.CreatedAt.IsZero() {
		r.CreatedAt = ev.Time
	}
	r.UpdatedAt = ev.Time
	return r, nil
}

// RecordSuccessorCertificate records a certificate.recorded event for the
// successor produced by a renewal/rotation, carrying its predecessor link
// (replaces_id) in the event so the link survives a Rebuild() (CORRECT-002).
// The projector treats replaces_id as the rotation domain fact: it inserts the
// successor and supersedes the predecessor in one transaction, so a partial
// failure cannot leave both certificates active. It returns the canonical
// inventoried row. This is the event-sourced replacement for the former direct
// successor-insert write into the read table.
func (o *Orchestrator) RecordSuccessorCertificate(ctx context.Context, tenantID string, in store.Certificate, replacesID string) (store.Certificate, error) {
	if in.IssuanceIdempotencyKey != "" {
		return o.recordCertificateCommand(ctx, tenantID, in, &replacesID)
	}
	// Preserve the existing unkeyed observation contract. Keyed issuance
	// uses the canonical public payload and exact retained event above.
	id := uuid.NewString()
	sans := in.SANs
	if sans == nil {
		sans = []string{}
	}
	rep := replacesID
	payload, err := json.Marshal(projections.CertificateRecorded{
		ID: id, CAID: in.CAID, OwnerID: in.OwnerID, Subject: in.Subject, SANs: sans, Issuer: in.Issuer, Serial: in.Serial,
		Fingerprint: in.Fingerprint, KeyAlgorithm: in.KeyAlgorithm, NotBefore: in.NotBefore, NotAfter: in.NotAfter,
		ValidityAnchor:     in.ValidityAnchor,
		DeploymentLocation: in.DeploymentLocation, Source: in.Source, ObservationOnly: in.ObservationOnly, ReplacesID: &rep,
		CertificateDER:         in.CertificateDER,
		CertificatePEM:         in.CertificatePEM,
		IssuanceIdempotencyKey: in.IssuanceIdempotencyKey,
		KeyOrigin:              in.KeyOrigin,
		KeyStorage:             in.KeyStorage,
		KeyExportable:          in.KeyExportable,
		KeyGeneratedBy:         in.KeyGeneratedBy,
		EnrollmentProtocol:     in.EnrollmentProtocol,
		IssuanceProfile:        in.IssuanceProfile,
	})
	if err != nil {
		return store.Certificate{}, err
	}
	if _, err := o.emitPrepared(ctx, events.Event{Type: projections.EventCertificateRecorded, SchemaVersion: certificateRecordingSchema(in), TenantID: tenantID, Data: payload}); err != nil {
		return store.Certificate{}, err
	}
	return o.store.GetCertificateByFingerprint(ctx, tenantID, in.Fingerprint)
}

func certificateRecordingSchema(in store.Certificate) int {
	if in.ObservationOnly {
		return projections.CertificateObservationEventSchemaVersion
	}
	base := events.DefaultSchemaVersion
	if in.ValidityAnchor != nil {
		base = projections.CertificateValidityEventSchemaVersion
	}
	// A host CSR key that names its job by the tenant's reference records at
	// the reference version (C0543).
	return projections.CertificateRecordingSchema(base, in.IssuanceIdempotencyKey)
}
