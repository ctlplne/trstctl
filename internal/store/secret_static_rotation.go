// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/cloudentitlements/change"
	"trstctl.com/trstctl/internal/crypto"

	"github.com/jackc/pgx/v5"
)

// Static-provider rotation commands (A14/A15).
//
// A static rotation mints a long-lived credential at a configured provider,
// publishes it as the next version of an application secret, proves it works,
// and only then retires the predecessor. Each phase is an immutable event whose
// projection is one row here; the secret-integrations outbox drives the worker
// that performs provider calls, so a crash between two phases resumes from the
// persisted phase instead of repeating an external effect blindly (AN-5/AN-6).

const (
	SecretStaticRotationQueued         = "queued"
	SecretStaticRotationPrepared       = "prepared"
	SecretStaticRotationStaged         = "staged"
	SecretStaticRotationCutover        = "cutover"
	SecretStaticRotationVerified       = "verified"
	SecretStaticRotationCompleted      = "completed"
	SecretStaticRotationRolledBack     = "rolled_back"
	SecretStaticRotationRollbackFailed = "rollback_failed"
	SecretStaticRotationFailed         = "failed"
	SecretStaticRotationRetirePending  = "retire_pending"

	// SecretStaticRotationDestination is the outbox destination the worker
	// consumes; one row per command, keyed by the command's identity.
	SecretStaticRotationDestination = "secret.static-rotation"
)

var ErrSecretStaticRotationCommandNotFound = errors.New("store: static rotation command not found")

// SecretStaticRotationCommand is the projected state of one durable command.
type SecretStaticRotationCommand struct {
	ProviderBinding      string
	SealedPreparation    []byte
	DependentChangeID    string
	CloudChangeID        string
	TenantID             string
	ID                   string
	TenantEpoch          string
	Provider             string
	ProviderType         string
	Key                  string
	OldRef               string
	NewRef               string
	Phase                string
	ExpectedVersion      int
	ResultVersion        int
	RestoredVersion      int
	SealedNew            []byte
	SealedOld            []byte
	VerifyMode           string
	Error                string
	IdempotencyKeyDigest string
	RequestBinding       string
	ScheduleID           string
	OutboxID             int64
	// TTLSeconds is the requested lifetime of a dynamic-lease rotation's new
	// lease (A201); zero for a static rotation.
	TTLSeconds int
	// NewExpiresAt is when a dynamic-lease rotation's new lease expires.
	NewExpiresAt *time.Time
	// Consumers, RetireAfterSeconds and RetireApprovedBy are the retirement
	// gate (A240): the predecessor retires once every named consumer reports
	// the result version verified (A238 delivery reports), or at the approved
	// deadline, RetireNotBefore (verification + RetireAfterSeconds).
	Consumers          []string
	RetireAfterSeconds int
	RetireApprovedBy   string
	RetireNotBefore    *time.Time
	// SinglePhaseAcknowledged records that the request accepted a provider
	// that invalidates the current credential when it issues the next (A240).
	SinglePhaseAcknowledged bool
	// RetireAttempt counts how often the retirement was asked for again after it
	// ended as retire_pending.
	RetireAttempt int
	CreatedAt     time.Time
	UpdatedAt     time.Time
	TerminalAt    *time.Time
}

// Terminal reports whether the worker has nothing left to do for the command.
func (c SecretStaticRotationCommand) Terminal() bool {
	return SecretStaticRotationPhaseTerminal(c.Phase)
}

// SecretStaticRotationPhaseTerminal reports whether a phase ends the command.
func SecretStaticRotationPhaseTerminal(phase string) bool {
	switch phase {
	case SecretStaticRotationCompleted, SecretStaticRotationRolledBack, SecretStaticRotationRollbackFailed,
		SecretStaticRotationFailed, SecretStaticRotationRetirePending:
		return true
	}
	return false
}

// OutboxKey is the outbox identity of the command's current work: the rotation
// itself, or one later try of its retirement.
func (c SecretStaticRotationCommand) OutboxKey() string {
	key := SecretStaticRotationOutboxIdempotencyKey(c.TenantEpoch, c.ID)
	if c.RetireAttempt > 0 {
		key += ":retire:" + strconv.Itoa(c.RetireAttempt)
	}
	return key
}

// SecretStaticRotationAdvance is one projected phase transition. Sealed values
// are set only by the phase that produced them; nil leaves the column alone.
type SecretStaticRotationAdvance struct {
	SealedPreparation []byte
	TenantID          string
	ID                string
	TenantEpoch       string
	FromPhase         string
	Phase             string
	ProviderType      string
	NewRef            string
	SealedNew         []byte
	SealedOld         []byte
	ResultVersion     int
	RestoredVersion   int
	VerifyMode        string
	Error             string
	NewExpiresAt      *time.Time
	RetireNotBefore   *time.Time
	// RetireAttempt is the try of the retirement that the transition belongs to.
	RetireAttempt int
	At            time.Time
}

// SecretStaticRotationOutboxIdempotencyKey is the outbox identity of a command's
// rotation.
func SecretStaticRotationOutboxIdempotencyKey(tenantEpoch, id string) string {
	return SecretStaticRotationDestination + ":" + tenantEpoch + ":" + id
}

// SecretStaticRotationDispatch is the command identity carried by the
// outbox. The worker loads the authenticated command and its reference.
type SecretStaticRotationDispatch struct {
	ID              string `json:"id"`
	TenantEpoch     string `json:"tenant_epoch"`
	DispatchVersion int    `json:"dispatch_version"`
}

// ApplySecretStaticRotationQueuedTx projects the queued event: the command row
// and its single outbox intent commit together. Replaying the event finds the
// same row and the same outbox identity and changes nothing.
func (s *Store) ApplySecretStaticRotationQueuedTx(ctx context.Context, tx pgx.Tx, cmd SecretStaticRotationCommand, outboxPayload []byte) error {
	if cmd.TenantID == "" || cmd.ID == "" || cmd.TenantEpoch == "" || cmd.Provider == "" || cmd.Key == "" ||
		cmd.OldRef == "" || len(cmd.IdempotencyKeyDigest) != 64 || len(cmd.RequestBinding) != 64 || cmd.CreatedAt.IsZero() ||
		cmd.TTLSeconds < 0 || cmd.RetireAfterSeconds < 0 {
		return errors.New("store: static rotation command is incomplete")
	}
	// Serialize identical source replays before PostgreSQL arbitrates between
	// the primary identity and the parent-authority unique indexes.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "secret-static-rotation-command:"+cmd.TenantID+":"+cmd.ID); err != nil {
		return err
	}
	if err := s.ValidateApplicationSecretTenantEpochTx(ctx, tx, cmd.TenantID, cmd.TenantEpoch); err != nil {
		return err
	}
	var cloudChangeID any
	if cmd.CloudChangeID != "" {
		parent, err := s.GetCloudMachineChangeTx(ctx, tx, cmd.TenantID, cmd.CloudChangeID)
		if err != nil {
			return err
		}
		if parent.Intent.Action != change.ReplaceKey || change.PublicationBinding(parent) != cmd.RequestBinding || crypto.SHA256Hex([]byte("cloud-replacement:"+parent.ID)) != cmd.IdempotencyKeyDigest || cmd.Provider != "dynamic-lease:"+parent.Intent.ReplacementProviderID || cmd.Key != parent.Intent.ReplacementRole || cmd.ExpectedVersion != parent.Intent.ReplacementExpectedVersion || cmd.TTLSeconds != parent.Intent.ReplacementTTLSeconds {
			return errors.New("store: cloud replacement child differs from its consumed exact intent")
		}
		existing, readErr := scanSecretStaticRotationCommand(tx.QueryRow(ctx, `SELECT `+secretStaticRotationColumns+` FROM secret_static_rotation_commands WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, cmd.TenantID, cmd.ID))
		if readErr == nil {
			if existing.CloudChangeID != cmd.CloudChangeID || existing.RequestBinding != cmd.RequestBinding || existing.Provider != cmd.Provider || existing.Key != cmd.Key || existing.OldRef != cmd.OldRef || existing.ExpectedVersion != cmd.ExpectedVersion || existing.IdempotencyKeyDigest != cmd.IdempotencyKeyDigest || existing.TTLSeconds != cmd.TTLSeconds {
				return errors.New("store: retained cloud publication child differs from its source command")
			}
		} else if !errors.Is(readErr, ErrSecretStaticRotationCommandNotFound) {
			return readErr
		} else if parent.State != change.Queued && parent.State != change.Preparing {
			return errors.New("store: new cloud publication child has no active consumed parent")
		}
		cloudChangeID = cmd.CloudChangeID
	}
	var dependentChangeID any
	if cmd.DependentChangeID != "" {
		if cmd.CloudChangeID != "" {
			return errors.New("store: rotation has competing parent authorities")
		}
		parent, err := s.GetServiceDependentRotationTx(ctx, tx, cmd.TenantID, cmd.DependentChangeID)
		if err != nil {
			return err
		}
		if parent.CommandID != cmd.ID || parent.TenantEpoch != cmd.TenantEpoch || parent.IntentDigest != cmd.RequestBinding || crypto.SHA256Hex([]byte("service-dependent-rotation:"+parent.ID)) != cmd.IdempotencyKeyDigest || parent.Intent.Plan.Account.ProviderID != cmd.Provider || parent.Intent.Plan.SecretName != cmd.Key || parent.Intent.Plan.Account.DN != cmd.OldRef || parent.Intent.ExpectedVersion != cmd.ExpectedVersion || parent.Intent.ProviderBinding != cmd.ProviderBinding || !cmd.SinglePhaseAcknowledged || cmd.TTLSeconds != 0 || cmd.ScheduleID != "" || len(cmd.Consumers) != 0 || cmd.RetireAfterSeconds != 0 {
			return errors.New("store: dependent rotation child differs from its exact parent")
		}
		dependentChangeID = cmd.DependentChangeID
	}
	var scheduleID any
	if cmd.ScheduleID != "" {
		scheduleID = cmd.ScheduleID
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO secret_static_rotation_commands
		        (tenant_id, id, tenant_epoch, provider, secret_key, old_ref, phase, expected_version,
		         idempotency_key_digest, request_binding, schedule_id, ttl_seconds, created_at, updated_at,
		         consumers, retire_after_seconds, retire_approved_by, single_phase_acknowledged,cloud_change_id,provider_binding,dependent_change_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13, $14, $15, $16, $17,$18,$19,$20)
		 ON CONFLICT (tenant_id, id) DO NOTHING`,
		cmd.TenantID, cmd.ID, cmd.TenantEpoch, cmd.Provider, cmd.Key, cmd.OldRef, SecretStaticRotationQueued,
		cmd.ExpectedVersion, cmd.IdempotencyKeyDigest, cmd.RequestBinding, scheduleID, cmd.TTLSeconds, cmd.CreatedAt.UTC(),
		nonNilStrings(cmd.Consumers), cmd.RetireAfterSeconds, cmd.RetireApprovedBy, cmd.SinglePhaseAcknowledged, cloudChangeID, cmd.ProviderBinding, dependentChangeID); err != nil {
		return err
	}
	retained, err := scanSecretStaticRotationCommand(tx.QueryRow(ctx,
		`SELECT `+secretStaticRotationColumns+` FROM secret_static_rotation_commands
		 WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, cmd.TenantID, cmd.ID))
	if err != nil {
		return err
	}
	if retained.TenantEpoch != cmd.TenantEpoch || retained.Provider != cmd.Provider || retained.Key != cmd.Key ||
		retained.OldRef != cmd.OldRef || retained.ExpectedVersion != cmd.ExpectedVersion ||
		retained.IdempotencyKeyDigest != cmd.IdempotencyKeyDigest || retained.RequestBinding != cmd.RequestBinding ||
		retained.ScheduleID != cmd.ScheduleID || retained.TTLSeconds != cmd.TTLSeconds ||
		!slices.Equal(retained.Consumers, cmd.Consumers) || retained.RetireAfterSeconds != cmd.RetireAfterSeconds ||
		retained.RetireApprovedBy != cmd.RetireApprovedBy || retained.SinglePhaseAcknowledged != cmd.SinglePhaseAcknowledged ||
		retained.ProviderBinding != cmd.ProviderBinding || retained.CloudChangeID != cmd.CloudChangeID ||
		retained.DependentChangeID != cmd.DependentChangeID || !sameDynamicSecretTime(retained.CreatedAt, cmd.CreatedAt) {
		return fmt.Errorf("%w: retained static rotation command differs from its queue source", ErrIdempotencyConflict)
	}
	// A later try of the retirement has its own outbox intent.
	if retained.Terminal() || retained.RetireAttempt > 0 {
		return nil
	}
	dispatch, err := json.Marshal(SecretStaticRotationDispatch{
		ID: cmd.ID, TenantEpoch: cmd.TenantEpoch, DispatchVersion: 2,
	})
	if err != nil {
		return err
	}
	outboxID, err := ensureSecretIntegrationOutboxEncodingTx(ctx, tx, cmd.TenantID, SecretStaticRotationDestination,
		"dynsecret.provider:"+cmd.Provider, SecretStaticRotationOutboxIdempotencyKey(cmd.TenantEpoch, cmd.ID), dispatch, outboxPayload, nil)
	if err != nil {
		return err
	}
	if outboxID == retained.OutboxID {
		return nil
	}
	tag, err := tx.Exec(ctx,
		`UPDATE secret_static_rotation_commands SET outbox_id = $3
		  WHERE tenant_id = $1 AND id = $2
		    AND (outbox_id IS NULL OR (outbox_id = $4 AND NOT EXISTS (
		        SELECT 1 FROM outbox WHERE tenant_id = $1 AND id = $4
		    )))`, cmd.TenantID, cmd.ID, outboxID, retained.OutboxID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: a different static rotation outbox still owns the command", ErrIdempotencyConflict)
	}
	return nil
}

func (s *Store) ValidateStaticRotationOutboxClaim(ctx context.Context, cmd SecretStaticRotationCommand, payload []byte, legacy bool) error {
	return s.WithTenant(ctx, cmd.TenantID, func(tx pgx.Tx) error {
		if err := s.ValidateApplicationSecretTenantEpochTx(ctx, tx, cmd.TenantID, cmd.TenantEpoch); err != nil {
			return err
		}
		var matches bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM outbox WHERE tenant_id = $1 AND id = $2
			AND destination = $3 AND idempotency_key = $4 AND payload = $5
			AND (effect_lane = $6 OR ($7 AND effect_lane = ''))
		)`, cmd.TenantID, cmd.OutboxID, SecretStaticRotationDestination,
			cmd.OutboxKey(), payload,
			"dynsecret.provider:"+cmd.Provider, legacy).Scan(&matches); err != nil {
			return err
		}
		if !matches {
			return fmt.Errorf("%w: static rotation claim differs from its outbox row", ErrIdempotencyConflict)
		}
		return nil
	})
}

// ApplySecretStaticRotationAdvancedTx projects one phase transition. The update
// is fenced on the exact predecessor phase; a replay whose transition already
// applied is a no-op, and any other mismatch is a conflict rather than a silent
// overwrite.
func (s *Store) ApplySecretStaticRotationAdvancedTx(ctx context.Context, tx pgx.Tx, adv SecretStaticRotationAdvance) error {
	if adv.TenantID == "" || adv.ID == "" || adv.FromPhase == "" || adv.Phase == "" || adv.At.IsZero() {
		return errors.New("store: static rotation advance is incomplete")
	}
	if adv.Phase == SecretStaticRotationStaged || adv.Phase == SecretStaticRotationCutover || adv.Phase == SecretStaticRotationVerified || adv.Phase == SecretStaticRotationCompleted || adv.Phase == SecretStaticRotationRolledBack {
		var native, proven bool
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2),EXISTS(SELECT 1 FROM windows_local_account_rotations WHERE tenant_id=$1 AND id=$2 AND observation->'report'->>'status'='succeeded')`, adv.TenantID, adv.ID).Scan(&native, &proven); e != nil {
			return e
		}
		if native && adv.Phase == SecretStaticRotationRolledBack {
			if err := requireWindowsLocalRollbackTx(ctx, tx, adv.TenantID, adv.ID); err != nil {
				return err
			}
		}
		if native && !proven {
			return errors.New("store: local native generation has no exact successful publication proof or inverse")
		}
	}
	if adv.SealedPreparation != nil && adv.Phase != SecretStaticRotationPrepared {
		return errors.New("store: native preparation is immutable after its prepared phase")
	}
	if adv.Phase == SecretStaticRotationPrepared {
		if len(adv.SealedPreparation) == 0 || len(adv.SealedOld) == 0 || adv.FromPhase != SecretStaticRotationQueued {
			return errors.New("store: native prepared phase requires sealed preparation and predecessor")
		}
		var binding string
		if err := tx.QueryRow(ctx, `SELECT provider_binding FROM secret_static_rotation_commands WHERE tenant_id=$1 AND id=$2`, adv.TenantID, adv.ID).Scan(&binding); err != nil {
			return err
		}
		if len(binding) != 64 {
			return errors.New("store: native preparation has no frozen provider authority")
		}
	}
	if adv.Phase == SecretStaticRotationCutover || adv.Phase == SecretStaticRotationVerified || adv.Phase == SecretStaticRotationCompleted || adv.Phase == SecretStaticRotationRolledBack {
		var parentID string
		if e := tx.QueryRow(ctx, `SELECT coalesce(dependent_change_id::text,'') FROM secret_static_rotation_commands WHERE tenant_id=$1 AND id=$2`, adv.TenantID, adv.ID).Scan(&parentID); e != nil {
			return e
		}
		if parentID != "" {
			parent, e := s.GetServiceDependentRotationTx(ctx, tx, adv.TenantID, parentID)
			if e != nil {
				return e
			}
			if adv.Phase == SecretStaticRotationRolledBack {
				if parent.Direction != "inverse" || !parent.DirectoryRestored {
					return errors.New("store: directory inverse is not observed")
				}
			} else if parent.Direction != "forward" {
				return errors.New("store: forward publication was superseded")
			}
			next, e := s.NextServiceDependentStepTx(ctx, tx, parent, false)
			if e != nil {
				return e
			}
			if next != nil {
				return errors.New("store: native dependents are not functionally verified")
			}
		}
	}
	var terminalAt any
	if SecretStaticRotationPhaseTerminal(adv.Phase) {
		terminalAt = adv.At.UTC()
	}
	tag, err := tx.Exec(ctx,
		`UPDATE secret_static_rotation_commands
		    SET phase = $4,
		        provider_type = CASE WHEN $5 <> '' THEN $5 ELSE provider_type END,
		        new_ref = CASE WHEN $6 <> '' THEN $6 ELSE new_ref END,
		        sealed_new = COALESCE($7, sealed_new),
		        sealed_old = COALESCE($8, sealed_old),
		        result_version = CASE WHEN $9 > 0 THEN $9 ELSE result_version END,
		        restored_version = CASE WHEN $10 > 0 THEN $10 ELSE restored_version END,
		        verify_mode = CASE WHEN $11 <> '' THEN $11 ELSE verify_mode END,
		        error = $12,
		        updated_at = $13,
		        terminal_at = $14,
		        new_expires_at = COALESCE($15, new_expires_at),
		        retire_not_before = COALESCE($16, retire_not_before),
 sealed_preparation = COALESCE($17,sealed_preparation)
		  WHERE tenant_id = $1 AND id = $2 AND phase = $3 AND retire_attempt = $18`,
		adv.TenantID, adv.ID, adv.FromPhase, adv.Phase, adv.ProviderType, adv.NewRef,
		adv.SealedNew, adv.SealedOld, adv.ResultVersion, adv.RestoredVersion, adv.VerifyMode,
		adv.Error, adv.At.UTC(), terminalAt, utcTimePtr(adv.NewExpiresAt), utcTimePtr(adv.RetireNotBefore), adv.SealedPreparation, adv.RetireAttempt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var current string
	var attempt int
	if err := tx.QueryRow(ctx,
		`SELECT phase, retire_attempt FROM secret_static_rotation_commands WHERE tenant_id = $1 AND id = $2`,
		adv.TenantID, adv.ID).Scan(&current, &attempt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSecretStaticRotationCommandNotFound
		}
		return err
	}
	if attempt > adv.RetireAttempt || attempt == adv.RetireAttempt &&
		(current == adv.Phase || secretStaticRotationPhaseRank(current) > secretStaticRotationPhaseRank(adv.Phase)) {
		return nil // exact replay, or a later transition already projected
	}
	return fmt.Errorf("%w: static rotation command %s is in phase %q, transition expected %q",
		ErrIdempotencyConflict, adv.ID, current, adv.FromPhase)
}

// ApplySecretStaticRotationRetirementRetriedTx projects one more try of a
// retirement that ended as retire_pending: the command is verified again, and
// the try's outbox intent commits with it.
func (s *Store) ApplySecretStaticRotationRetirementRetriedTx(ctx context.Context, tx pgx.Tx, adv SecretStaticRotationAdvance) error {
	if adv.TenantID == "" || adv.ID == "" || adv.TenantEpoch == "" || adv.RetireAttempt <= 0 || adv.At.IsZero() {
		return errors.New("store: static rotation retirement retry is incomplete")
	}
	if err := s.ValidateApplicationSecretTenantEpochTx(ctx, tx, adv.TenantID, adv.TenantEpoch); err != nil {
		return err
	}
	cmd, err := scanSecretStaticRotationCommand(tx.QueryRow(ctx, `SELECT `+secretStaticRotationColumns+
		` FROM secret_static_rotation_commands WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, adv.TenantID, adv.ID))
	if err != nil {
		return err
	}
	if cmd.RetireAttempt >= adv.RetireAttempt {
		return nil // exact replay, or a later try already projected
	}
	if cmd.TenantEpoch != adv.TenantEpoch || cmd.Phase != SecretStaticRotationRetirePending || cmd.RetireAttempt != adv.RetireAttempt-1 {
		return fmt.Errorf("%w: static rotation command %s has no retirement to try again", ErrIdempotencyConflict, adv.ID)
	}
	cmd.RetireAttempt = adv.RetireAttempt
	dispatch, err := json.Marshal(SecretStaticRotationDispatch{ID: cmd.ID, TenantEpoch: cmd.TenantEpoch, DispatchVersion: 2})
	if err != nil {
		return err
	}
	outboxID, err := ensureSecretIntegrationOutboxEncodingTx(ctx, tx, cmd.TenantID, SecretStaticRotationDestination,
		"dynsecret.provider:"+cmd.Provider, cmd.OutboxKey(), dispatch, nil, nil)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE secret_static_rotation_commands
		    SET phase = $3, retire_attempt = $4, outbox_id = $5, error = '', updated_at = $6, terminal_at = NULL
		  WHERE tenant_id = $1 AND id = $2`,
		cmd.TenantID, cmd.ID, SecretStaticRotationVerified, cmd.RetireAttempt, outboxID, adv.At.UTC())
	return err
}

// WakeSecretStaticRotationRetirement moves the pending outbox rows of the
// secret's verified static rotations to now, so a retirement waiting on
// consumer evidence looks again as soon as a consumer reports (A240). It only
// reschedules: the worker still decides, and nothing else about a row changes.
func (s *Store) WakeSecretStaticRotationRetirement(ctx context.Context, tenantID, key string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`UPDATE outbox AS o SET next_attempt_at = now()
			   FROM secret_static_rotation_commands AS c
			  WHERE c.tenant_id = $1 AND c.secret_key = $2 AND c.phase = $3
			    AND o.tenant_id = c.tenant_id AND o.id = c.outbox_id
			    AND o.status = 'pending' AND o.next_attempt_at > now()`,
			tenantID, key, SecretStaticRotationVerified)
		return err
	})
}

// utcTimePtr is a nullable timestamp parameter in UTC; nil stays SQL NULL.
func utcTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

func secretStaticRotationPhaseRank(phase string) int {
	switch phase {
	case SecretStaticRotationQueued:
		return 0
	case SecretStaticRotationPrepared:
		return 1
	case SecretStaticRotationStaged:
		return 2
	case SecretStaticRotationCutover:
		return 3
	case SecretStaticRotationVerified:
		return 4
	default:
		return 5 // every terminal phase
	}
}

const secretStaticRotationColumns = /* #nosec G101 -- SQL column list, no credential (CWE-798) */ `tenant_id::text, id::text, tenant_epoch, provider, provider_type, secret_key, old_ref, new_ref,
       phase, expected_version, result_version, restored_version, sealed_new, sealed_old, verify_mode, error,
       idempotency_key_digest, request_binding, coalesce(schedule_id::text, ''), coalesce(outbox_id, 0),
       ttl_seconds, new_expires_at, created_at, updated_at, terminal_at,
       consumers, retire_after_seconds, retire_approved_by, retire_not_before, single_phase_acknowledged,coalesce(cloud_change_id::text, ''),provider_binding,sealed_preparation,coalesce(dependent_change_id::text, ''),retire_attempt`

func scanSecretStaticRotationCommand(row pgx.Row) (SecretStaticRotationCommand, error) {
	var c SecretStaticRotationCommand
	err := row.Scan(&c.TenantID, &c.ID, &c.TenantEpoch, &c.Provider, &c.ProviderType, &c.Key, &c.OldRef, &c.NewRef,
		&c.Phase, &c.ExpectedVersion, &c.ResultVersion, &c.RestoredVersion, &c.SealedNew, &c.SealedOld, &c.VerifyMode, &c.Error,
		&c.IdempotencyKeyDigest, &c.RequestBinding, &c.ScheduleID, &c.OutboxID,
		&c.TTLSeconds, &c.NewExpiresAt, &c.CreatedAt, &c.UpdatedAt, &c.TerminalAt,
		&c.Consumers, &c.RetireAfterSeconds, &c.RetireApprovedBy, &c.RetireNotBefore, &c.SinglePhaseAcknowledged, &c.CloudChangeID, &c.ProviderBinding, &c.SealedPreparation, &c.DependentChangeID, &c.RetireAttempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecretStaticRotationCommand{}, ErrSecretStaticRotationCommandNotFound
	}
	return c, err
}

// GetSecretStaticRotationCommand loads one command with its sealed material.
func (s *Store) GetSecretStaticRotationCommand(ctx context.Context, tenantID, id string) (SecretStaticRotationCommand, error) {
	var out SecretStaticRotationCommand
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanSecretStaticRotationCommand(tx.QueryRow(ctx,
			`SELECT `+secretStaticRotationColumns+` FROM secret_static_rotation_commands WHERE tenant_id = $1 AND id = $2`,
			tenantID, id))
		return err
	})
	return out, err
}

// LatestSecretStaticRotationCommandForKey returns the newest command for a
// secret, so a schedule can chain its predecessor and refuse to overlap an
// in-flight command.
func (s *Store) LatestSecretStaticRotationCommandForKey(ctx context.Context, tenantID, key string) (SecretStaticRotationCommand, bool, error) {
	var out SecretStaticRotationCommand
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanSecretStaticRotationCommand(tx.QueryRow(ctx,
			`SELECT `+secretStaticRotationColumns+` FROM secret_static_rotation_commands
			  WHERE tenant_id = $1 AND secret_key = $2 ORDER BY created_at DESC, id DESC LIMIT 1`,
			tenantID, key))
		if errors.Is(err, ErrSecretStaticRotationCommandNotFound) {
			return nil
		}
		found = err == nil
		return err
	})
	return out, found, err
}

// ListSecretStaticRotationCommandsPage lists commands newest first, optionally
// for one secret, with keyset paging on (created_at, id).
func (s *Store) ListSecretStaticRotationCommandsPage(ctx context.Context, tenantID, key, afterID string, limit int) ([]SecretStaticRotationCommand, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []SecretStaticRotationCommand
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+secretStaticRotationColumns+` FROM secret_static_rotation_commands c
			  WHERE c.tenant_id = $1
			    AND ($2 = '' OR c.secret_key = $2)
			    AND ($3 = '' OR (c.created_at, c.id) < (
			          SELECT p.created_at, p.id FROM secret_static_rotation_commands p
			           WHERE p.tenant_id = $1 AND p.id = $3::uuid))
			  ORDER BY c.created_at DESC, c.id DESC
			  LIMIT $4`, tenantID, key, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanSecretStaticRotationCommand(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}
