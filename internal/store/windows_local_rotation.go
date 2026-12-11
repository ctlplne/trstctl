// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"time"
	"trstctl.com/trstctl/internal/hostaccounts"
)

var ErrWindowsLocalRotationNotFound = errors.New("store: native local account rotation not found")

type WindowsLocalRotationObservation struct {
	JobID             int64                       `json:"job_id"`
	Attempt           int                         `json:"attempt"`
	Report            hostaccounts.RotationReport `json:"report"`
	EvidenceDigest    string                      `json:"evidence_digest"`
	ReceiptStatement  string                      `json:"receipt_statement"`
	ReceiptSignature  string                      `json:"receipt_signature_base64"`
	SignerFingerprint string                      `json:"signer_fingerprint"`
	At                time.Time                   `json:"at"`
}
type WindowsLocalRotation struct {
	Intent          hostaccounts.RotationIntent      `json:"intent"`
	PreparedEventID string                           `json:"prepared_event_id"`
	PreparedAt      time.Time                        `json:"prepared_at"`
	OutboxID        *int64                           `json:"outbox_id,omitempty"`
	ObservedEventID string                           `json:"observed_event_id"`
	Observation     *WindowsLocalRotationObservation `json:"observation,omitempty"`
}

const windowsLocalRotationColumns = `intent,prepared_event_id,prepared_at,outbox_id,observed_event_id,observation`

func scanWindowsLocalRotation(row pgx.Row) (WindowsLocalRotation, error) {
	var v WindowsLocalRotation
	var intent, observation []byte
	e := row.Scan(&intent, &v.PreparedEventID, &v.PreparedAt, &v.OutboxID, &v.ObservedEventID, &observation)
	if errors.Is(e, pgx.ErrNoRows) {
		return v, ErrWindowsLocalRotationNotFound
	}
	if e != nil {
		return v, e
	}
	if e = json.Unmarshal(intent, &v.Intent); e != nil {
		return v, e
	}
	if e = v.Intent.Validate(); e != nil {
		return v, e
	}
	if len(observation) > 0 {
		v.Observation = new(WindowsLocalRotationObservation)
		if e = json.Unmarshal(observation, v.Observation); e != nil {
			return v, e
		}
		if e = v.Observation.Report.Validate(v.Intent); e != nil {
			return v, e
		}
	}
	return v, nil
}
func (s *Store) GetWindowsLocalRotation(ctx context.Context, tenantID, id string) (WindowsLocalRotation, error) {
	var v WindowsLocalRotation
	e := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var e error
		v, e = scanWindowsLocalRotation(tx.QueryRow(ctx, "SELECT "+windowsLocalRotationColumns+" FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2", tenantID, id))
		return e
	})
	return v, e
}
func (s *Store) LatestWindowsLocalRotation(ctx context.Context, tenantID, agentID, sid string) (WindowsLocalRotation, error) {
	var v WindowsLocalRotation
	e := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var e error
		v, e = scanWindowsLocalRotation(tx.QueryRow(ctx, "SELECT "+windowsLocalRotationColumns+" FROM windows_local_account_rotations WHERE tenant_id=$1 AND agent_id=$2 AND account_sid=$3 ORDER BY prepared_at DESC,id DESC LIMIT 1", tenantID, agentID, sid))
		return e
	})
	return v, e
}
func (s *Store) LatestCompleteWindowsLocalAccountScan(ctx context.Context, tenantID, agentID string) (WindowsLocalAccountScan, error) {
	var v WindowsLocalAccountScan
	e := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var e error
		v, e = scanWindowsLocalAccountScan(tx.QueryRow(ctx, "SELECT "+windowsLocalScanColumns+" FROM windows_local_account_scans WHERE tenant_id=$1 AND agent_id=$2 AND status='complete' ORDER BY queued_at DESC,id DESC LIMIT 1", tenantID, agentID))
		return e
	})
	return v, e
}
func WindowsLocalRotationOutboxKey(epoch, id string) string {
	return hostaccounts.RotationDestination + ":" + epoch + ":" + id
}

// WindowsLocalRotationRecoveryOutboxKey is the one re-delivery of a
// generation whose outcome a host reported uncertain (A268-O1).
func WindowsLocalRotationRecoveryOutboxKey(epoch, id string) string {
	return hostaccounts.RotationDestination + ":recover:" + epoch + ":" + id
}

// A restoration belongs to the original command and may wait on its host
// before or after the forward value was published.
func WindowsLocalGenerationPending(i hostaccounts.RotationIntent, phase string) bool {
	if i.ForwardReceiptID != "" {
		return phase == SecretStaticRotationPrepared || phase == SecretStaticRotationStaged || phase == SecretStaticRotationCutover
	}
	return phase == SecretStaticRotationPrepared
}

func windowsLocalGenerationApplied(i hostaccounts.RotationIntent, phase string) bool {
	if i.ForwardReceiptID != "" {
		return phase == SecretStaticRotationRolledBack
	}
	return phase == SecretStaticRotationCompleted
}

// ApplyWindowsLocalRotationPreparedTx is called in the prepared phase's exact
// transaction. The sealed values remain on the static command; the host queue
// contains only public authority and is pinned to its one host role/identity.
func (s *Store) ApplyWindowsLocalRotationPreparedTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, i hostaccounts.RotationIntent, at time.Time) error {
	if i.ForwardReceiptID != "" {
		return ErrIdempotencyConflict
	}
	return s.recordWindowsLocalGenerationTx(ctx, tx, tenantID, eventID, "", i, at)
}

// ApplyWindowsLocalRestoreQueuedTx records inverse authority and its outbox
// delivery in the same transaction. Only the latest proven forward change
// on this SID can authorize such a delivery.
func (s *Store) ApplyWindowsLocalRestoreQueuedTx(ctx context.Context, tx pgx.Tx, tenantID, eventID, epoch string, i hostaccounts.RotationIntent, at time.Time) error {
	if epoch == "" || i.ForwardReceiptID == "" || eventID != i.RotationID {
		return ErrIdempotencyConflict
	}
	return s.recordWindowsLocalGenerationTx(ctx, tx, tenantID, eventID, epoch, i, at)
}

func (s *Store) recordWindowsLocalGenerationTx(ctx context.Context, tx pgx.Tx, tenantID, eventID, epoch string, i hostaccounts.RotationIntent, at time.Time) error {
	if i.Validate() != nil || i.TenantID != tenantID || eventID == "" || at.IsZero() {
		return ErrIdempotencyConflict
	}
	cmd, e := scanSecretStaticRotationCommand(tx.QueryRow(ctx, "SELECT "+secretStaticRotationColumns+" FROM secret_static_rotation_commands WHERE tenant_id=$1 AND id=$2 FOR UPDATE", tenantID, i.CommandID()))
	if e != nil {
		return e
	}
	if epoch != "" && cmd.TenantEpoch != epoch {
		return ErrIdempotencyConflict
	}
	if len(cmd.SealedPreparation) == 0 || len(cmd.SealedOld) == 0 || len(cmd.ProviderBinding) != 64 || !cmd.SinglePhaseAcknowledged || cmd.DependentChangeID != "" || cmd.CloudChangeID != "" {
		return errors.New("store: native local rotation has no sealed prepared authority")
	}
	// Serialize authority for the SID across provider aliases and secret roles.
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "native-local-account:"+tenantID+":"+i.AgentID+":"+i.Native.Account.SID); e != nil {
		return e
	}
	previous, e := scanWindowsLocalRotation(tx.QueryRow(ctx, "SELECT "+windowsLocalRotationColumns+" FROM windows_local_account_rotations WHERE tenant_id=$1 AND agent_id=$2 AND account_sid=$3 ORDER BY prepared_at DESC,id DESC LIMIT 1 FOR UPDATE", tenantID, i.AgentID, i.Native.Account.SID))
	if i.ForwardReceiptID != "" {
		parent, err := scanWindowsLocalRotation(tx.QueryRow(ctx, "SELECT "+windowsLocalRotationColumns+" FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2 FOR UPDATE", tenantID, i.PredecessorGenerationID))
		if err != nil {
			return err
		}
		expected, err := hostaccounts.NewRestoreIntent(parent.Intent, parent.ObservedEventID)
		if err != nil || expected != i || parent.Observation == nil || parent.Observation.Report.Status != "succeeded" || parent.Observation.Report.Proof == nil ||
			e != nil || (previous.Intent.RotationID != i.RotationID && previous.Intent.RotationID != parent.Intent.RotationID) {
			return ErrIdempotencyConflict
		}
	} else if e == nil && previous.Intent.RotationID != i.RotationID {
		var phase string
		if e = tx.QueryRow(ctx, `SELECT phase FROM secret_static_rotation_commands WHERE tenant_id=$1 AND id=$2`, tenantID, previous.Intent.CommandID()).Scan(&phase); e != nil {
			return e
		}
		applied := previous.Observation != nil && previous.Observation.Report.Status == "succeeded" && windowsLocalGenerationApplied(previous.Intent, phase) && i.PredecessorGenerationID == previous.Intent.RotationID
		// A268-O1: a generation the host proved it never applied ended with its
		// predecessor still current, so the next generation follows that one.
		neverApplied := previous.Intent.ForwardReceiptID == "" && previous.Observation != nil && previous.Observation.Report.Status == "not_applied" && SecretStaticRotationPhaseTerminal(phase) && i.PredecessorGenerationID == previous.Intent.PredecessorGenerationID
		if !applied && !neverApplied {
			return errors.New("store: another native local generation is unresolved or its predecessor differs")
		}
	} else if errors.Is(e, ErrWindowsLocalRotationNotFound) {
		if i.PredecessorGenerationID != "" {
			return errors.New("store: native local predecessor is absent")
		}
	} else if e != nil {
		return e
	}
	raw, e := json.Marshal(i)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO windows_local_account_rotations(tenant_id,id,agent_id,account_sid,intent,prepared_event_id,prepared_at) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7) ON CONFLICT(tenant_id,id) DO NOTHING`, tenantID, i.RotationID, i.AgentID, i.Native.Account.SID, raw, eventID, at)
	if e != nil {
		return e
	}
	saved, e := scanWindowsLocalRotation(tx.QueryRow(ctx, "SELECT "+windowsLocalRotationColumns+" FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2", tenantID, i.RotationID))
	if e != nil {
		return e
	}
	if saved.Intent != i || saved.PreparedEventID != eventID || !saved.PreparedAt.Equal(at.UTC().Truncate(time.Microsecond)) {
		return ErrIdempotencyConflict
	}
	// The first uncertain restore receipt owns its single read-only
	// recovery delivery. Replaying the original intent after any receipt
	// must never recreate an exhausted recovery or overwrite a refusal.
	if i.ForwardReceiptID != "" && saved.Observation != nil {
		return nil
	}
	if saved.Observation != nil && (saved.Observation.Report.Status == "succeeded" || saved.Observation.Report.Status == "not_applied") || !WindowsLocalGenerationPending(i, cmd.Phase) {
		return nil
	}
	// A268-O1: an uncertain generation's delivery is its one recovery
	// delivery. Recreating deliveries recreates that one, never the original.
	if saved.Observation != nil && saved.Observation.Report.Status == "uncertain" {
		return s.queueWindowsLocalRotationRecoveryTx(ctx, tx, tenantID, saved)
	}
	id, e := ensureSecretIntegrationOutboxTx(ctx, tx, tenantID, i.Destination(), "windows-local-host:"+i.AgentID, WindowsLocalRotationOutboxKey(cmd.TenantEpoch, i.RotationID), raw)
	if e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, `UPDATE outbox SET required_agent_role='host',required_agent_id=$3 WHERE tenant_id=$1 AND id=$2 AND (required_agent_role IS NULL OR required_agent_role='' OR required_agent_role='host') AND (required_agent_id IS NULL OR required_agent_id=$3)`, tenantID, id, i.AgentID)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return ErrIdempotencyConflict
	}
	_, e = tx.Exec(ctx, `UPDATE windows_local_account_rotations SET outbox_id=$3 WHERE tenant_id=$1 AND id=$2`, tenantID, i.RotationID, id)
	return e
}

// queueWindowsLocalRotationRecoveryTx queues the one re-delivery of a
// generation whose outcome was uncertain and points the generation at it, so
// its claim, credential redemption and report bind to that delivery.
func (s *Store) queueWindowsLocalRotationRecoveryTx(ctx context.Context, tx pgx.Tx, tenantID string, v WindowsLocalRotation) error {
	var epoch, phase string
	if e := tx.QueryRow(ctx, `SELECT tenant_epoch, phase FROM secret_static_rotation_commands WHERE tenant_id=$1 AND id=$2`, tenantID, v.Intent.CommandID()).Scan(&epoch, &phase); e != nil {
		return e
	}
	if !WindowsLocalGenerationPending(v.Intent, phase) {
		return nil
	}
	raw, e := json.Marshal(v.Intent)
	if e != nil {
		return e
	}
	id, e := ensureSecretIntegrationOutboxTx(ctx, tx, tenantID, v.Intent.Destination(), "windows-local-host:"+v.Intent.AgentID, WindowsLocalRotationRecoveryOutboxKey(epoch, v.Intent.RotationID), raw)
	if e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, `UPDATE outbox SET required_agent_role='host',required_agent_id=$3 WHERE tenant_id=$1 AND id=$2 AND (required_agent_role IS NULL OR required_agent_role='' OR required_agent_role='host') AND (required_agent_id IS NULL OR required_agent_id=$3)`, tenantID, id, v.Intent.AgentID)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return ErrIdempotencyConflict
	}
	_, e = tx.Exec(ctx, `UPDATE windows_local_account_rotations SET outbox_id=$3 WHERE tenant_id=$1 AND id=$2`, tenantID, v.Intent.RotationID, id)
	return e
}

func (s *Store) ApplyWindowsLocalRotationObservedTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, o WindowsLocalRotationObservation) error {
	v, e := scanWindowsLocalRotation(tx.QueryRow(ctx, "SELECT "+windowsLocalRotationColumns+" FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2 FOR UPDATE", tenantID, o.Report.RotationID))
	if e != nil {
		return e
	}
	if o.Report.Validate(v.Intent) != nil || o.JobID <= 0 || o.Attempt <= 0 || o.At.IsZero() {
		return ErrIdempotencyConflict
	}
	if v.ObservedEventID == eventID {
		return nil
	}
	// A later refusal proves no new effect in that attempt. It cannot erase an
	// earlier unknown effect or a completed generation's authentication proof.
	if v.Observation != nil && (v.Observation.Report.Status == "succeeded" || v.Observation.Report.Status == "uncertain" && o.Report.Status == "refused") {
		return nil
	}
	// Receipt job IDs are historical signed facts. Rebuilding the projection
	// may allocate a new operational delivery ID; the live ingestion gate
	// already checked exact holdership before this immutable event was appended.
	raw, e := json.Marshal(o)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `UPDATE windows_local_account_rotations SET observed_event_id=$3,observation=$4::jsonb WHERE tenant_id=$1 AND id=$2`, tenantID, o.Report.RotationID, eventID, raw)
	if e != nil {
		return e
	}
	if v.OutboxID != nil {
		// A recreated, unclaimed operational row needs no new native execution.
		// Never steal a live host lease while applying retained receipt evidence.
		if _, e = tx.Exec(ctx, `UPDATE outbox SET status='receipt_observed' WHERE tenant_id=$1 AND id=$2 AND status='pending' AND delivered_at IS NULL AND claimed_by_agent_id IS NULL AND worker_id IS NULL`, tenantID, *v.OutboxID); e != nil {
			return e
		}
	}
	// A268-O1: the first uncertain outcome gets one re-delivery of the same
	// generation. A current host settles it by sign-in alone (applied, with
	// proof, or not applied); an earlier one reports uncertain again.
	if o.Report.Status == "uncertain" && (v.Observation == nil || v.Observation.Report.Status != "uncertain") {
		if e = s.queueWindowsLocalRotationRecoveryTx(ctx, tx, tenantID, v); e != nil {
			return e
		}
	}
	detail := ""
	switch o.Report.Status {
	case "succeeded":
	case "not_applied":
		detail = "native host proved the generation was never applied: the predecessor still signs in; the account keeps its current password"
	default:
		detail = "native host " + o.Report.Status + ": " + o.Report.Failure + "; sealed generation retained; recovery required"
	}
	_, e = tx.Exec(ctx, `UPDATE secret_static_rotation_commands SET error=$3 WHERE tenant_id=$1 AND id=$2 AND phase IN ('prepared','staged','cutover')`, tenantID, v.Intent.CommandID(), detail)
	if e != nil || o.Report.Status != "succeeded" && o.Report.Status != "not_applied" {
		return e
	}
	// The existing static worker resumes promptly from its budget-neutral wait.
	_, e = tx.Exec(ctx, `UPDATE outbox o SET next_attempt_at=LEAST(o.next_attempt_at,$3) FROM secret_static_rotation_commands c WHERE c.tenant_id=$1 AND c.id=$2 AND o.tenant_id=$1 AND o.id=c.outbox_id AND o.destination='secret.static-rotation' AND o.status='pending'`, tenantID, v.Intent.CommandID(), o.At)
	return e
}

// Require the signed result of the exact inverse before either publishing the
// old vault value or recording the static command as rolled back. Replaying a
// forward receipt never grants rollback.
func requireWindowsLocalRollbackTx(ctx context.Context, tx pgx.Tx, tenantID, commandID string) error {
	query := "SELECT " + windowsLocalRotationColumns + " FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2 FOR SHARE"
	forward, err := scanWindowsLocalRotation(tx.QueryRow(ctx, query, tenantID, commandID))
	if errors.Is(err, ErrWindowsLocalRotationNotFound) {
		return nil
	} // other static providers
	if err != nil {
		return err
	}
	if forward.Observation == nil || forward.Observation.Report.Status != "succeeded" || forward.Observation.Report.Proof == nil {
		return errors.New("store: local host password change lacks an authenticated forward result")
	}
	intent, err := hostaccounts.NewRestoreIntent(forward.Intent, forward.ObservedEventID)
	if err != nil {
		return err
	}
	restore, err := scanWindowsLocalRotation(tx.QueryRow(ctx, query, tenantID, intent.RotationID))
	if err != nil {
		return err
	}
	if restore.Intent != intent || restore.Observation == nil || restore.Observation.Report.Status != "succeeded" || restore.Observation.Report.Proof == nil {
		return errors.New("store: native password restoration has no matching signed result")
	}
	return nil
}
