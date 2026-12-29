// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var migrationEventNamespace = uuid.MustParse("c6bf2f04-3314-5ed8-926d-64fc97f0aa40")

// DestinationIncidentMigrationRevoke is H3's bounded control-plane effect. It
// is released only by H2 after every member in the cohort has a signed live
// listener verdict.
const DestinationIncidentMigrationRevoke = "incident.fleet_reissuance.revoke"

// DestinationMigrationApplianceIssue is the control-plane half of an appliance
// member's successor (A33): the control plane issues the leaf under the run's
// authority and queues its sealed deploy for the exact network relay the member
// binds. The relay's signed verified receipt then closes the live gate. A
// cloud-store member's successor (A166) is issued by the same row; its deploy is
// queued for the control plane's own client, whose readback of the store closes
// the gate.
const DestinationMigrationApplianceIssue = "migration.appliance_issue"

// MigrationApplianceIssueIntent names the member whose successor the control
// plane issues. It carries public identity only; the worker re-reads the
// immutable member binding from the run before it mints anything.
type MigrationApplianceIssueIntent struct {
	RunID                    string `json:"run_id"`
	WaveID                   string `json:"wave_id"`
	IdentityID               string `json:"identity_id"`
	TargetID                 string `json:"target_id"`
	RequiredAgentID          string `json:"required_agent_id"`
	PredecessorCertificateID string `json:"predecessor_certificate_id"`
}

// MigrationEventID gives API commands and signed receipts a retry-stable event
// identity without retaining a raw Idempotency-Key in the event stream.
func MigrationEventID(tenantID, runID, purpose string) string {
	return projections.MigrationEventID(tenantID, runID, purpose)
}

// MigrationRunID derives the same run UUID after an API crash and retry.
func MigrationRunID(tenantID, idempotencyKey string) string {
	return uuid.NewSHA1(migrationEventNamespace,
		[]byte("run\x00"+tenantID+"\x00"+idempotencyKey)).String()
}

// A run that a person leads is recorded under names of its own: a release without its holds
// and take-backs would drive it wrongly from the shared record, and skips a name that it does
// not know.
func migrationStartEventType(run migration.Run) string {
	if migration.Led(run) {
		return projections.EventMigrationLedRunStarted
	}
	return projections.EventMigrationRunRecorded
}

func migrationAdvanceEventType(run migration.Run) string {
	if migration.Led(run) {
		return projections.EventMigrationLedRunAdvanced
	}
	return projections.EventMigrationRunRecorded
}

func isMigrationRunEvent(eventType string) bool {
	return eventType == projections.EventMigrationRunRecorded ||
		eventType == projections.EventMigrationLedRunStarted || eventType == projections.EventMigrationLedRunAdvanced
}

// RecordMigrationRun appends one complete aggregate snapshot, projects it, and
// publishes only the effects this transition newly licensed in one tenant SQL
// transaction. The append may win before SQL; ReconcileOutbox replays Actions.
func (o *Orchestrator) RecordMigrationRun(
	ctx context.Context,
	tenantID, eventID string,
	run migration.Run,
	actions []migration.Action,
) (store.MigrationRun, error) {
	if o == nil || o.store == nil || o.log == nil || o.proj == nil || o.outbox == nil {
		return store.MigrationRun{}, errors.New("orchestrator: migration run spine is not configured")
	}
	if strings.TrimSpace(eventID) == "" {
		return store.MigrationRun{}, errors.New("orchestrator: migration event id is required")
	}
	if err := migration.ValidateExecutableRun(run); err != nil {
		return store.MigrationRun{}, err
	}
	if err := migration.ValidateActions(run, actions); err != nil {
		return store.MigrationRun{}, err
	}
	for _, action := range actions {
		if _, err := migrationActionEntry(tenantID, run, action); err != nil {
			return store.MigrationRun{}, err
		}
	}
	payload, err := json.Marshal(projections.MigrationRunRecorded{Run: run, Actions: actions})
	if err != nil {
		return store.MigrationRun{}, err
	}
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Reuse the retained time after an append-won/SQL-lost crash. The
		// approval is checked against the same time the projector will see.
		eventTime := time.Now().UTC().Truncate(time.Microsecond)
		retained, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		if found {
			if retained.ID != eventID || retained.Type != migrationStartEventType(run) ||
				retained.TenantID != tenantID || !bytes.Equal(retained.Data, payload) {
				return fmt.Errorf("%w: canonical migration run differs", store.ErrIdempotencyConflict)
			}
			eventTime = retained.Time
		}
		if run.Approval != nil && eventID == MigrationEventID(tenantID, run.ID, "start") {
			use := projections.MigrationApprovalUse(*run.Approval)
			if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, use, eventTime); err != nil {
				if !errors.Is(err, store.ErrApprovalConsumed) {
					return err
				}
				approved, lookupErr := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, use.RequestID)
				if lookupErr != nil {
					return lookupErr
				}
				if !found || approved.ConsumedEventID != eventID {
					return store.ErrApprovalConsumed
				}
				// The original start and its outbox effects committed in the same
				// SQL transaction as this consumption. It is an exact retry.
				return nil
			}
		}
		ev, err := o.log.Append(ctx, events.Event{
			ID: eventID, Type: migrationStartEventType(run),
			TenantID: tenantID, Time: eventTime, Data: payload,
		})
		if err != nil {
			return err
		}
		if ev.ID != eventID || ev.Type != migrationStartEventType(run) ||
			ev.TenantID != tenantID || !bytes.Equal(ev.Data, payload) {
			return fmt.Errorf("%w: canonical migration run differs", store.ErrIdempotencyConflict)
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		for _, action := range actions {
			entry, err := migrationActionEntry(tenantID, run, action)
			if err != nil {
				return err
			}
			if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return store.MigrationRun{}, err
	}
	return o.store.GetMigrationRun(ctx, tenantID, run.ID)
}

// UpdateMigrationRun serializes one state transition under the tenant row lock.
// A retained event with the same identity is replayed into SQL/outbox first,
// closing the append-won/transaction-lost retry window without re-running fn.
func (o *Orchestrator) UpdateMigrationRun(
	ctx context.Context,
	tenantID, runID, eventID string,
	fn func(migration.Run) (migration.Run, []migration.Action, error),
) (store.MigrationRun, error) {
	if o == nil || o.store == nil || o.log == nil || o.proj == nil || o.outbox == nil || fn == nil {
		return store.MigrationRun{}, errors.New("orchestrator: migration run spine is not configured")
	}
	if canonical, found, err := o.log.EventByID(ctx, eventID); err != nil {
		return store.MigrationRun{}, err
	} else if found {
		if err := validateMigrationEventBinding(canonical, tenantID, runID); err != nil {
			return store.MigrationRun{}, fmt.Errorf("%w: migration event identity is already bound", store.ErrIdempotencyConflict)
		}
		if err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			if err := o.store.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
				return err
			}
			current, err := o.store.MigrationRunForUpdateTx(ctx, tx, tenantID, runID)
			if err != nil {
				return err
			}
			return o.catchUpMigrationRunTx(ctx, tx, tenantID, runID, current.LastEventSequence)
		}); err != nil {
			return store.MigrationRun{}, err
		}
		return o.store.GetMigrationRun(ctx, tenantID, runID)
	}

	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Cover catch-up and rollback decisions before the aggregate row lock;
		// projection may read successor state before its first certificate write.
		if err := o.store.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
			return err
		}
		current, err := o.store.MigrationRunForUpdateTx(ctx, tx, tenantID, runID)
		if err != nil {
			return err
		}
		if err := o.catchUpMigrationRunTx(ctx, tx, tenantID, runID, current.LastEventSequence); err != nil {
			return err
		}
		current, err = o.store.MigrationRunForUpdateTx(ctx, tx, tenantID, runID)
		if err != nil {
			return err
		}
		// Another writer may have appended this exact receipt while this writer
		// waited for the row lock. Catch-up projected it, so return without
		// executing fn against its already-advanced state.
		if canonical, found, err := o.log.EventByID(ctx, eventID); err != nil {
			return err
		} else if found {
			return validateMigrationEventBinding(canonical, tenantID, runID)
		}
		next, actions, err := fn(current.Run)
		if err != nil {
			return err
		}
		if next.ID != runID {
			return errors.New("orchestrator: migration mutation changed the aggregate identity")
		}
		if err := migration.ValidateExecutableRun(next); err != nil {
			return err
		}
		if err := migration.ValidateActions(next, actions); err != nil {
			return err
		}
		if err := o.store.ValidateMigrationRestoreTx(ctx, tx, tenantID, next); err != nil {
			return err
		}
		for _, action := range actions {
			if _, err := migrationActionEntry(tenantID, next, action); err != nil {
				return err
			}
		}
		payload, err := json.Marshal(projections.MigrationRunRecorded{Run: next, Actions: actions})
		if err != nil {
			return err
		}
		ev, err := o.log.Append(ctx, events.Event{
			ID: eventID, Type: migrationAdvanceEventType(next),
			TenantID: tenantID, Data: payload,
		})
		if err != nil {
			return err
		}
		if ev.ID != eventID || ev.TenantID != tenantID || ev.Type != migrationAdvanceEventType(next) ||
			!bytes.Equal(ev.Data, payload) {
			return fmt.Errorf("%w: canonical migration mutation differs", store.ErrIdempotencyConflict)
		}
		return o.applyMigrationEventTx(ctx, tx, ev)
	})
	if err != nil {
		return store.MigrationRun{}, err
	}
	return o.store.GetMigrationRun(ctx, tenantID, runID)
}

// catchUpMigrationRunTx repairs every retained transition for one aggregate
// after the locked SQL snapshot. The row lock spans replay, projection, and
// outbox reconstruction. A different receipt therefore cannot append from an
// older snapshot after a previous append won but its SQL transaction lost.
func (o *Orchestrator) catchUpMigrationRunTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, runID string,
	after uint64,
) error {
	from := after + 1
	if from == 0 {
		return errors.New("orchestrator: migration event sequence overflow")
	}
	return o.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := o.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		return o.log.ReplayTenantTailThrough(readCtx, tenantID, from, head,
			[]string{projections.EventMigrationRunRecorded, projections.EventMigrationLedRunStarted,
				projections.EventMigrationLedRunAdvanced}, func(ev events.Event) error {
				var recorded projections.MigrationRunRecorded
				if err := json.Unmarshal(ev.Data, &recorded); err != nil {
					return fmt.Errorf("orchestrator: decode retained migration run: %w", err)
				}
				if recorded.Run.ID != runID {
					return nil
				}
				return o.applyMigrationEventTx(readCtx, tx, ev)
			})
	})
}

func validateMigrationEventBinding(ev events.Event, tenantID, runID string) error {
	if !isMigrationRunEvent(ev.Type) || ev.TenantID != tenantID {
		return errors.New("orchestrator: retained migration event has a different envelope binding")
	}
	var recorded projections.MigrationRunRecorded
	if err := json.Unmarshal(ev.Data, &recorded); err != nil {
		return fmt.Errorf("orchestrator: decode retained migration event: %w", err)
	}
	if recorded.Run.ID != runID {
		return errors.New("orchestrator: retained migration event has a different aggregate binding")
	}
	return nil
}

func (o *Orchestrator) applyMigrationEventTx(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	var recorded projections.MigrationRunRecorded
	if err := json.Unmarshal(ev.Data, &recorded); err != nil {
		return err
	}
	if err := migration.ValidateExecutableRun(recorded.Run); err != nil {
		return err
	}
	if err := migration.ValidateActions(recorded.Run, recorded.Actions); err != nil {
		return err
	}
	if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
		return err
	}
	for _, action := range recorded.Actions {
		entry, err := migrationActionEntry(ev.TenantID, recorded.Run, action)
		if err != nil {
			return err
		}
		if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry); err != nil {
			return err
		}
		// A planned switch retries a member's failed gate as the same job
		// (P3): the host agent kept that job's key and certificate, so the
		// retry reuses them rather than signing a second successor.
		if member, ok := migration.Member(recorded.Run, action.WaveID, action.IdentityID); ok && member.Attempt > 0 &&
			(action.Kind == migration.ActionIssueSuccessor || action.Kind == migration.ActionDistributeTrust) {
			if _, err := o.store.RearmOutboxCommandTx(ctx, tx, ev.TenantID, entry.Destination, entry.IdempotencyKey); err != nil {
				return err
			}
		}
	}
	return nil
}

type migrationEndpointRenewIntent struct {
	IssuingAuthorityID string `json:"issuing_authority_id"`
	// IssuingAuthoritySource is "external" when a vendor CA signs the
	// successor (P3-L2); empty for a trstctl authority.
	IssuingAuthoritySource   string                     `json:"issuing_authority_source,omitempty"`
	Issuance                 *migration.IssuanceBinding `json:"issuance,omitempty"`
	Connector                string                     `json:"connector"`
	Target                   string                     `json:"target"`
	TargetID                 string                     `json:"target_id"`
	Revision                 string                     `json:"target_revision"`
	IdentityID               string                     `json:"identity_id"`
	TargetConfig             json.RawMessage            `json:"target_config"`
	VerifyAddress            string                     `json:"verify_address"`
	VerifyServerName         string                     `json:"verify_server_name,omitempty"`
	SubjectCommonName        string                     `json:"subject_common_name"`
	SubjectDNSNames          []string                   `json:"subject_dns_names"`
	SubjectIPAddresses       []string                   `json:"subject_ip_addresses,omitempty"`
	SubjectEmailAddresses    []string                   `json:"subject_email_addresses,omitempty"`
	SubjectURIs              []string                   `json:"subject_uris,omitempty"`
	PredecessorCertificateID string                     `json:"predecessor_certificate_id"`
	MigrationRunID           string                     `json:"migration_run_id"`
	MigrationWaveID          string                     `json:"migration_wave_id"`
	RequiredAgentID          string                     `json:"required_agent_id"`
}

// IncidentPredecessorRevocationIntent contains only immutable public identity.
// The worker re-loads the certificate row and refuses any mismatch before it
// appends the stable revocation event.
type IncidentPredecessorRevocationIntent struct {
	RunID                    string `json:"run_id"`
	WaveID                   string `json:"wave_id"`
	IdentityID               string `json:"identity_id"`
	PredecessorCertificateID string `json:"predecessor_certificate_id"`
	PredecessorFingerprint   string `json:"predecessor_fingerprint"`
	PredecessorCAID          string `json:"predecessor_ca_id"`
	// PredecessorExternalCAID names the vendor CA that revokes the
	// predecessor when no trstctl CA issued it (P3-L2); PredecessorCAID is
	// then empty.
	PredecessorExternalCAID string `json:"predecessor_external_ca_id,omitempty"`
	// Reason is the RFC 5280 reason: superseded for a planned switch (P3);
	// empty means keyCompromise, an incident's reason.
	Reason string `json:"reason,omitempty"`
}

// LedRunControlPlaneID marks the control plane's work of a run that a person leads. A
// release before these runs never takes a row that demands one agent, so it cannot claim
// the revocation of a run that it does not know.
const LedRunControlPlaneID = "00000000-0000-4000-8000-0000000000ed"

func migrationActionEntry(tenantID string, run migration.Run, action migration.Action) (Entry, error) {
	entry, err := plainMigrationActionEntry(tenantID, run, action)
	if err != nil || !migration.Led(run) {
		return entry, err
	}
	switch entry.RequiredAgentRole {
	case mtls.AgentRoleHost:
		// A role that only this release gives to its host agents' claims.
		entry.RequiredAgentRole = store.LedHostAgentRole
	case "control_plane":
		entry.RequiredAgentID = LedRunControlPlaneID
	default:
		return Entry{}, errors.New("orchestrator: a compromise run moves certificates on enrolled hosts only")
	}
	return entry, nil
}

// anchorRemovalEntry is the host job that takes one trust file of a compromised CA away.
func anchorRemovalEntry(tenantID string, run migration.Run, action migration.Action) (Entry, error) {
	removal, found := migration.AnchorRemovalAt(run, action.IdentityID)
	if !found {
		return Entry{}, errors.New("orchestrator: migration action names no anchor removal")
	}
	payload, err := json.Marshal(relay.TrustDistributionIntent{
		RunID: run.ID, WaveID: action.WaveID, IdentityID: action.IdentityID, Operation: relay.TrustRemove,
		AnchorPath: removal.Path, AnchorPEM: removal.AnchorPEM, AnchorFingerprint: removal.Fingerprint,
		RequiredAgentID: removal.AgentID,
	})
	if err != nil {
		return Entry{}, err
	}
	return Entry{TenantID: tenantID, Destination: relay.KindTrustDistribute,
		IdempotencyKey: migrationActionKey(run, action), Payload: payload,
		EffectLane:        TrustAnchorEffectLane(removal.AgentID, removal.Path),
		RequiredAgentRole: mtls.AgentRoleHost, RequiredAgentID: removal.AgentID}, nil
}

func plainMigrationActionEntry(tenantID string, run migration.Run, action migration.Action) (Entry, error) {
	if action.Kind == migration.ActionRemoveOldAnchor {
		return anchorRemovalEntry(tenantID, run, action)
	}
	member, ok := migration.Member(run, action.WaveID, action.IdentityID)
	if !ok {
		return Entry{}, errors.New("orchestrator: migration action does not name a run member")
	}
	b := member.Binding
	var (
		destination string
		payload     []byte
		err         error
	)
	switch action.Kind {
	case migration.ActionDistributeTrust, migration.ActionRemoveTrust:
		if !b.HasTrustStage() {
			return Entry{}, errors.New("orchestrator: an appliance or cloud-store member has no trust anchor to distribute or remove")
		}
		operation := relay.TrustInstall
		anchor := append([]byte(nil), b.TrustAnchorPEM...)
		if action.Kind == migration.ActionRemoveTrust {
			operation = relay.TrustRemove
		}
		destination = relay.KindTrustDistribute
		payload, err = json.Marshal(relay.TrustDistributionIntent{
			RunID: run.ID, WaveID: action.WaveID, IdentityID: action.IdentityID,
			Operation: operation, AnchorPath: b.TrustAnchorPath, AnchorPEM: anchor,
			AnchorFingerprint: b.TrustAnchorFingerprint, RequiredAgentID: b.RequiredAgentID,
		})
	case migration.ActionIssueSuccessor:
		if b.OnAppliance() || b.OnControlPlane() {
			destination = DestinationMigrationApplianceIssue
			payload, err = json.Marshal(MigrationApplianceIssueIntent{
				RunID: run.ID, WaveID: action.WaveID, IdentityID: action.IdentityID,
				TargetID: b.TargetID, RequiredAgentID: b.RequiredAgentID,
				PredecessorCertificateID: b.PredecessorCertificateID,
			})
			break
		}
		destination = relay.KindEndpointRenew
		payload, err = json.Marshal(migrationEndpointRenewIntent{
			IssuingAuthorityID: b.IssuingAuthorityID, IssuingAuthoritySource: b.IssuingAuthoritySource,
			Issuance:  b.Issuance,
			Connector: b.Connector, Target: b.Target, TargetID: b.TargetID,
			Revision: b.TargetRevision, IdentityID: action.IdentityID, TargetConfig: b.TargetConfig,
			VerifyAddress: b.VerifyAddress, VerifyServerName: b.VerifyServerName,
			SubjectCommonName: b.SubjectCommonName, SubjectDNSNames: b.SubjectDNSNames,
			SubjectIPAddresses:    b.SubjectIPAddresses,
			SubjectEmailAddresses: b.SubjectEmailAddresses, SubjectURIs: b.SubjectURIs,
			PredecessorCertificateID: b.PredecessorCertificateID,
			MigrationRunID:           run.ID, MigrationWaveID: action.WaveID,
			RequiredAgentID: b.RequiredAgentID,
		})
	case migration.ActionRevokePredecessor:
		if run.Incident == nil && !run.RevokePredecessors {
			return Entry{}, errors.New("orchestrator: predecessor revocation requires an incident plan or a planned switch")
		}
		reason := ""
		if run.Incident == nil {
			reason = "superseded"
		}
		destination = DestinationIncidentMigrationRevoke
		payload, err = json.Marshal(IncidentPredecessorRevocationIntent{
			RunID: run.ID, WaveID: action.WaveID, IdentityID: action.IdentityID,
			PredecessorCertificateID: b.PredecessorCertificateID,
			PredecessorFingerprint:   b.PredecessorFingerprint, PredecessorCAID: b.PredecessorCAID,
			PredecessorExternalCAID: b.PredecessorExternalCAID, Reason: reason,
		})
	case migration.ActionRollbackSuccessor:
		destination = relay.KindConnectorRollback
		payload, err = json.Marshal(relay.RollbackIntent{
			Connector: b.Connector, Target: b.Target, TargetID: b.TargetID,
			IdentityID: action.IdentityID, TargetConfig: b.TargetConfig,
			PredecessorFingerprint: b.PredecessorFingerprint,
			SuccessorFingerprint:   b.SuccessorFingerprint,
			VerifyAddress:          b.VerifyAddress, VerifyServerName: b.VerifyServerName,
			Reason:         "migration rollback: restore verified predecessor before removing successor trust",
			MigrationRunID: run.ID, MigrationWaveID: action.WaveID,
			RequiredAgentID: b.RequiredAgentID,
		})
	default:
		return Entry{}, fmt.Errorf("orchestrator: unsupported migration action %q", action.Kind)
	}
	if err != nil {
		return Entry{}, err
	}
	effectLane := "migration:identity:" + action.IdentityID
	if action.Kind == migration.ActionDistributeTrust || action.Kind == migration.ActionRemoveTrust {
		effectLane = TrustAnchorEffectLane(b.RequiredAgentID, b.TrustAnchorPath)
	}
	entry := Entry{
		TenantID: tenantID, Destination: destination,
		IdempotencyKey: migrationActionKey(run, action), Payload: payload,
		EffectLane:        effectLane,
		RequiredAgentRole: mtls.AgentRoleHost, RequiredAgentID: b.RequiredAgentID,
	}
	if action.Kind == migration.ActionRevokePredecessor ||
		(action.Kind == migration.ActionIssueSuccessor && (b.OnAppliance() || b.OnControlPlane())) {
		entry.RequiredAgentRole = "control_plane"
		entry.RequiredAgentID = ""
	}
	if action.Kind == migration.ActionRollbackSuccessor && b.OnAppliance() {
		// The network relay that installed the successor re-binds the
		// predecessor object it kept on the appliance (A46), under the same
		// exact-agent binding.
		entry.RequiredAgentRole = mtls.AgentRoleNetwork
	}
	if action.Kind == migration.ActionRollbackSuccessor && b.OnControlPlane() {
		// The control plane's own client re-binds the predecessor object the
		// store kept (A58); no agent can claim the row (A166).
		entry.RequiredAgentRole = "control_plane"
		entry.RequiredAgentID = ""
	}
	return entry, nil
}

// TrustAnchorEffectLane serializes every host trust-anchor change at one path
// on one agent: a migration's install or rollback and a distrusted-root
// removal (eMudhra, Part 4) never race each other there.
func TrustAnchorEffectLane(agentID, anchorPath string) string {
	return "migration:trust:" + uuid.NewSHA1(migrationEventNamespace, []byte(agentID+"\x00"+anchorPath)).String()
}

// MigrationActionKey is the outbox key of one action of a run.
func MigrationActionKey(run migration.Run, action migration.Action) string {
	return migrationActionKey(run, action)
}

func migrationActionKey(run migration.Run, action migration.Action) string {
	key := "migration:" + run.ID + ":" + action.WaveID + ":" + action.IdentityID + ":" + string(action.Kind)
	if action.Kind == migration.ActionRollbackSuccessor || action.Kind == migration.ActionRemoveTrust {
		key += fmt.Sprintf(":attempt:%d", run.RollbackAttempt)
	}
	if action.Kind == migration.ActionIssueSuccessor {
		if member, ok := migration.Member(run, action.WaveID, action.IdentityID); ok && member.Generation > 0 {
			key += fmt.Sprintf(":again:%d", member.Generation)
		}
	}
	return key
}

func (o *Orchestrator) reconcileMigrationRun(ctx context.Context, ev events.Event) (int, error) {
	if err := projections.ValidateSchemaVersion(ev); err != nil {
		return 0, err
	}
	var recorded projections.MigrationRunRecorded
	if err := json.Unmarshal(ev.Data, &recorded); err != nil {
		return 0, fmt.Errorf("orchestrator: reconcile decode %s (seq %d): %w", ev.Type, ev.Sequence, err)
	}
	if err := migration.ValidateExecutableRun(recorded.Run); err != nil {
		return 0, err
	}
	if err := migration.ValidateActions(recorded.Run, recorded.Actions); err != nil {
		return 0, err
	}
	inserted := 0
	// Only ReconcileOutbox calls this helper, after retained-registration and
	// lifetime admission. Restoring the exact queue intent grants no execution
	// permission and must remain possible while ordinary service is suspended.
	err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		if recorded.Run.Approval != nil && ev.ID == MigrationEventID(ev.TenantID, recorded.Run.ID, "start") {
			approval, err := o.store.GetOperationApprovalTx(ctx, tx, ev.TenantID, recorded.Run.Approval.RequestID)
			if err != nil {
				return err
			}
			if approval.Status == store.ApprovalStatusConsumed && approval.ConsumedEventID != ev.ID {
				// A historical loser never projected a run, so it must not
				// reconstruct external work from its immutable append.
				return nil
			}
			if approval.Status != store.ApprovalStatusConsumed || approval.ConsumedEventID != ev.ID {
				return store.ErrApprovalNotReady
			}
		}
		for _, action := range recorded.Actions {
			entry, err := migrationActionEntry(ev.TenantID, recorded.Run, action)
			if err != nil {
				return err
			}
			created, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
			if err != nil {
				return err
			}
			if created {
				inserted++
			}
		}
		return nil
	})
	return inserted, err
}
