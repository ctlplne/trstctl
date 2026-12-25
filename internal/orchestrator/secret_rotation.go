// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	cryptoboundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/rotationcommand"
	"trstctl.com/trstctl/internal/store"
)

var secretRotationScheduleControlNamespace = uuid.MustParse("c3b5e6cb-c391-58db-8223-02e7cd777661")

// SecretRotationScheduleRunID is the legacy (version 3) stable UUID for one
// exact tenant schedule due edge, hashed over the raw registration stream
// sequence. It is kept to recognize a due edge an older replica claimed; a new
// due edge uses the reference identity (ResolveSecretRotationScheduleIdentity).
func SecretRotationScheduleRunID(tenantID string, tenantRegistrationEventSequence uint64, scheduleID string, dueAt time.Time) string {
	return rotationcommand.RunID(tenantID, tenantRegistrationEventSequence, scheduleID, dueAt)
}

// SecretRotationScheduleCommandKey is the inner AN-5 identity shared by the
// schedule command and the application-secret event/outbox receiver.
func SecretRotationScheduleCommandKey(runID string) string {
	return rotationcommand.CommandKey(runID)
}

// SecretRotationScheduleRunEventID is the retained immutable terminal receipt
// identity for a deterministic run.
func SecretRotationScheduleRunEventID(runID string) string {
	return rotationcommand.TerminalEventID(runID)
}

// SecretRotationScheduleIdentity is the run identity of one due edge: the
// registration-bound identity version (3 raw, 4 reference) and every identity
// derived from it.
type SecretRotationScheduleIdentity struct {
	Version         int
	RunID           string
	CommandKey      string
	TerminalEventID string
}

// ResolveSecretRotationScheduleIdentity picks the identity a due edge runs
// under. A new due edge runs under the reference identity (version 4): its run
// ID, command key and terminal event ID are hashed over the tenant's keyed
// reference of the registration sequence, never the raw stream sequence, so a
// tenant that reads them cannot recover a deployment-wide counter (C0543). A due
// edge whose command an older replica already recorded under the raw identity
// (version 3) keeps it: the same due edge never runs twice, and an in-flight
// command finishes under the identity it was claimed with. The unique
// (tenant, identity, registration, schedule, due) key of the command table is the
// database backstop when two replicas of different versions race.
func (o *Orchestrator) ResolveSecretRotationScheduleIdentity(
	ctx context.Context, tenantID string, sched store.SecretRotationSchedule,
) (SecretRotationScheduleIdentity, error) {
	legacyRunID := rotationcommand.RunID(tenantID, sched.TenantRegistrationEventSequence, sched.ID, sched.NextRunAt)
	_, err := o.store.GetSecretRotationScheduleCommand(ctx, tenantID, sched.ID, legacyRunID)
	switch {
	case err == nil:
		return secretRotationScheduleIdentityFor(rotationcommand.EventSchemaVersion, legacyRunID), nil
	case !store.IsNotFound(err):
		return SecretRotationScheduleIdentity{}, err
	}
	runID := rotationcommand.RunIDRef(tenantID, sched.TenantRegistrationEventSequence, sched.ID, sched.NextRunAt)
	if runID == "" {
		return SecretRotationScheduleIdentity{}, fmt.Errorf("%w: tenant registration cannot be referenced", store.ErrSecretRotationScheduleCommandConflict)
	}
	return secretRotationScheduleIdentityFor(rotationcommand.RefEventSchemaVersion, runID), nil
}

func secretRotationScheduleIdentityFor(version int, runID string) SecretRotationScheduleIdentity {
	return SecretRotationScheduleIdentity{
		Version: version, RunID: runID,
		CommandKey: rotationcommand.CommandKey(runID), TerminalEventID: rotationcommand.TerminalEventID(runID),
	}
}

// UpsertSecretRotationSchedule records a tenant rotation cadence as an immutable
// event. The served API admits connector-backed cadences only; replay still
// accepts historical static rows so the scheduler can disable them truthfully.
// The relational schedule row is a projection.
func (o *Orchestrator) UpsertSecretRotationSchedule(ctx context.Context, tenantID string, in store.SecretRotationSchedule) (store.SecretRotationSchedule, error) {
	id := in.ID
	if id == "" {
		id = uuid.NewString()
	}
	source := projections.SecretRotationScheduleUpserted{
		ID: id, Name: strings.TrimSpace(in.Name), Provider: strings.TrimSpace(in.Provider),
		Key: strings.TrimSpace(in.Key), OldRef: strings.TrimSpace(in.OldRef),
		IntervalSeconds: in.IntervalSeconds, Enabled: in.Enabled, NextRunAt: in.NextRunAt,
		Consumers: in.Consumers, RetireAfterSeconds: in.RetireAfterSeconds,
		SinglePhaseAcknowledged: in.SinglePhaseAcknowledged, ValueFormAccepted: in.ValueFormAccepted, TTLSeconds: in.TTLSeconds,
	}
	var eventPayload any = source
	schemaVersion := 1
	if in.ReferenceProviderType != "" {
		eventPayload = projections.SecretRotationScheduleReferenceUpserted{
			SecretRotationScheduleUpserted: source,
			ReferenceProviderType:          in.ReferenceProviderType,
		}
		schemaVersion = projections.SecretRotationScheduleReferenceSchemaVersion
	}
	payload, err := json.Marshal(eventPayload)
	if err != nil {
		return store.SecretRotationSchedule{}, err
	}
	// LS-1: a name another schedule holds is refused before anything is
	// appended; the projection lock spans the check, the append and its
	// projection.
	if err := o.store.WithProjectionLock(ctx, func(ctx context.Context) error {
		if err := o.store.EnsureTenantNameAvailable(ctx, "secret_rotation_schedules", tenantID, id, strings.TrimSpace(in.Name)); err != nil {
			return err
		}
		_, err := o.emitVersioned(ctx, projections.EventSecretRotationScheduleUpserted, tenantID, schemaVersion, payload)
		return err
	}); err != nil {
		return store.SecretRotationSchedule{}, err
	}
	// PostgreSQL persists timestamps at microsecond precision. Return the
	// projected row so the create receipt is byte-for-byte the same record an
	// operator (or an idempotent retry) reads back later.
	return o.store.GetSecretRotationSchedule(ctx, tenantID, id)
}

// RecoverSecretRotationScheduleControl returns the exact first result of a
// retained command before a receiver checks today's schedule or connector
// state. It also finishes an append-before-SQL projection that was lost when
// the first HTTP response disappeared.
func (o *Orchestrator) RecoverSecretRotationScheduleControl(
	ctx context.Context, tenantID, id, action, idempotencyKey, binding string,
) (store.SecretRotationSchedule, bool, error) {
	result, retained, found, err := o.readRetainedSecretRotationScheduleControl(ctx, tenantID, id, action, idempotencyKey, binding)
	if err != nil || !found {
		return store.SecretRotationSchedule{}, found, err
	}
	err = o.withTenantCommand(ctx, tenantID, func(fenced context.Context, tx pgx.Tx) error {
		current, err := o.store.GetSecretRotationScheduleForControlTx(fenced, tx, tenantID, id)
		if err != nil {
			return err
		}
		if retained.Sequence > current.ControlEventSequence {
			return o.proj.ApplyTx(fenced, tx, retained)
		}
		return nil
	})
	if err != nil {
		return store.SecretRotationSchedule{}, true, err
	}
	return result, true, nil
}

// ReadRetainedSecretRotationScheduleControl reads immutable receipt evidence
// for displaying a completed HTTP replay. It does not project an operation.
func (o *Orchestrator) ReadRetainedSecretRotationScheduleControl(
	ctx context.Context, tenantID, id, action, idempotencyKey, binding string,
) (store.SecretRotationSchedule, bool, error) {
	result, _, found, err := o.readRetainedSecretRotationScheduleControl(ctx, tenantID, id, action, idempotencyKey, binding)
	return result, found, err
}

func (o *Orchestrator) readRetainedSecretRotationScheduleControl(
	ctx context.Context, tenantID, id, action, idempotencyKey, binding string,
) (store.SecretRotationSchedule, events.Event, bool, error) {
	eventType, eventID, err := secretRotationScheduleControlIdentity(tenantID, action, idempotencyKey, binding)
	if err != nil {
		return store.SecretRotationSchedule{}, events.Event{}, false, err
	}
	retained, found, err := o.log.EventByID(ctx, eventID)
	if err != nil || !found {
		return store.SecretRotationSchedule{}, retained, found, err
	}
	receipt, err := decodeSecretRotationScheduleControlReceipt(retained, tenantID, id, action, binding, eventType)
	if err != nil {
		return store.SecretRotationSchedule{}, retained, true, err
	}
	return secretRotationScheduleFromControlResult(receipt.Result, retained.SchemaVersion), retained, true, nil
}

// GuardUnprojectedSecretRotationScheduleControl runs while the schedule row is
// locked at final command admission. A control event can survive a failed SQL
// projection; admitting a new due edge or opposite control from that stale row
// would cross the operator's durable pause or retirement. The typed subject
// index skips unrelated events and the projection checkpoint bounds the tail.
func (o *Orchestrator) GuardUnprojectedSecretRotationScheduleControl(
	ctx context.Context, tenantID, id string, controlSequence uint64,
) error {
	snapshot, err := o.log.Snapshot(ctx)
	if err != nil {
		return err
	}
	applied, err := o.store.ProjectionCheckpoint(ctx)
	if err != nil {
		return err
	}
	if applied > snapshot.LastSequence || snapshot.NumDeleted != 0 ||
		snapshot.Messages != snapshot.LastSequence ||
		(snapshot.LastSequence > 0 && snapshot.FirstSequence != 1) {
		return store.ErrResourceAdmissionBusy
	}
	if err := o.log.ReplayTenantTypesThrough(ctx, tenantID, applied+1, snapshot.LastSequence,
		[]string{projections.EventSecretRotationSchedulePaused,
			projections.EventSecretRotationScheduleResumed,
			projections.EventSecretRotationScheduleRetired}, func(event events.Event) error {
			var payload struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(event.Data, &payload); err != nil {
				return fmt.Errorf("orchestrator: decode unprojected secret rotation control: %w", err)
			}
			if payload.ID == id && event.Sequence > controlSequence {
				return store.ErrResourceAdmissionBusy
			}
			return nil
		}); err != nil {
		return err
	}
	after, err := o.log.Snapshot(ctx)
	if err != nil {
		return err
	}
	if after.Name != snapshot.Name || after.Generation != snapshot.Generation ||
		after.FirstSequence != snapshot.FirstSequence || after.NumDeleted != snapshot.NumDeleted ||
		after.LastSequence < snapshot.LastSequence || after.Messages < snapshot.Messages ||
		after.Messages-snapshot.Messages != after.LastSequence-snapshot.LastSequence {
		return store.ErrResourceAdmissionBusy
	}
	return nil
}

// ControlSecretRotationSchedule records a future-eligibility decision as an
// immutable event. The first public result is retained for applied and no-op
// commands. The projector preserves the exact in-flight due tuple; a command
// already claimed before pause or retirement still records its receipt.
func (o *Orchestrator) ControlSecretRotationSchedule(
	ctx context.Context, tenantID, id, action, reasonCode, idempotencyKey, binding string,
) (store.SecretRotationSchedule, error) {
	eventType, eventID, err := secretRotationScheduleControlIdentity(tenantID, action, idempotencyKey, binding)
	if err != nil || reasonCode != "operator_request" {
		return store.SecretRotationSchedule{}, fmt.Errorf("orchestrator: invalid rotation schedule control action or reason")
	}
	var result store.SecretRotationSchedule
	err = o.withTenantCommand(ctx, tenantID, func(fenced context.Context, tx pgx.Tx) error {
		current, err := o.store.GetSecretRotationScheduleForControlTx(fenced, tx, tenantID, id)
		if err != nil {
			return err
		}
		retained, found, err := o.log.EventByID(fenced, eventID)
		if err != nil {
			return err
		}
		if found {
			receipt, err := decodeSecretRotationScheduleControlReceipt(retained, tenantID, id, action, binding, eventType)
			if err != nil {
				return err
			}
			if retained.Sequence > current.ControlEventSequence {
				if err := o.proj.ApplyTx(fenced, tx, retained); err != nil {
					return err
				}
			}
			result = secretRotationScheduleFromControlResult(receipt.Result, retained.SchemaVersion)
			return nil
		}
		if err := o.GuardUnprojectedSecretRotationScheduleControl(fenced, tenantID, id,
			current.ControlEventSequence); err != nil {
			return err
		}
		if current.RetiredAt != nil && action != "retire" {
			return errors.New("orchestrator: retired rotation schedule cannot be controlled")
		}
		applied := current.RetiredAt == nil && ((action == "pause" && current.Enabled) ||
			(action == "resume" && !current.Enabled) || action == "retire")
		at := time.Now().UTC().Truncate(time.Microsecond)
		result = current
		if applied {
			result.Enabled = action == "resume"
			result.UpdatedAt = at
			if action == "retire" {
				result.RetiredAt = &at
			}
		}
		version := 2
		if !store.SecretRotationScheduleHasNamespacedReference(result.Provider) {
			result = store.SecretRotationScheduleReferenceView(result)
			result.ReferenceViewVersion = 1
			version = projections.SecretRotationScheduleControlViewSchemaVersion
		}
		payload, err := json.Marshal(projections.SecretRotationScheduleControlledV2{
			ID: id, Action: action, ReasonCode: reasonCode, Binding: binding,
			Applied: applied, Result: secretRotationScheduleControlResult(result),
		})
		if err != nil {
			return err
		}
		ev, err := o.log.Append(fenced, events.Event{
			ID: eventID, Type: eventType, TenantID: tenantID, SchemaVersion: version, Time: at, Data: payload,
		})
		if err != nil {
			return err
		}
		if ev.ID != eventID || ev.Type != eventType || ev.TenantID != tenantID || ev.SchemaVersion != version ||
			!bytes.Equal(ev.Data, payload) {
			return store.ErrIdempotencyConflict
		}
		return o.proj.ApplyTx(fenced, tx, ev)
	})
	if err != nil {
		return store.SecretRotationSchedule{}, err
	}
	return result, nil
}

func secretRotationScheduleControlIdentity(tenantID, action, idempotencyKey, binding string) (string, string, error) {
	eventType := map[string]string{
		"pause":  projections.EventSecretRotationSchedulePaused,
		"resume": projections.EventSecretRotationScheduleResumed,
		"retire": projections.EventSecretRotationScheduleRetired,
	}[action]
	if tenantID == "" || eventType == "" || idempotencyKey == "" || binding == "" {
		return "", "", errors.New("orchestrator: rotation schedule control requires a bound tenant command")
	}
	return eventType, uuid.NewSHA1(secretRotationScheduleControlNamespace,
		[]byte(tenantID+"\x00"+idempotencyKey)).String(), nil
}

func decodeSecretRotationScheduleControlReceipt(
	event events.Event, tenantID, id, action, binding, eventType string,
) (projections.SecretRotationScheduleControlledV2, error) {
	var receipt projections.SecretRotationScheduleControlledV2
	if event.TenantID != tenantID || event.Type != eventType ||
		(event.SchemaVersion != 2 && event.SchemaVersion != projections.SecretRotationScheduleControlViewSchemaVersion) ||
		json.Unmarshal(event.Data, &receipt) != nil || receipt.ID != id || receipt.Action != action ||
		receipt.ReasonCode != "operator_request" || receipt.Binding != binding ||
		receipt.Result.ID != id || receipt.Result.TenantID != tenantID ||
		receipt.Result.CreatedAt.IsZero() || receipt.Result.UpdatedAt.IsZero() || receipt.Result.NextRunAt.IsZero() {
		return receipt, store.ErrIdempotencyConflict
	}
	if event.Sequence > math.MaxInt64 {
		return receipt, errors.New("orchestrator: rotation schedule control sequence exceeds SQL range")
	}
	return receipt, nil
}

func secretRotationScheduleControlResult(s store.SecretRotationSchedule) projections.SecretRotationScheduleControlResult {
	return projections.SecretRotationScheduleControlResult{
		ID: s.ID, TenantID: s.TenantID, Name: s.Name, Provider: s.Provider, Key: s.Key,
		OldRef: s.OldRef, IntervalSeconds: s.IntervalSeconds, Enabled: s.Enabled,
		NextRunAt: s.NextRunAt, RetiredAt: s.RetiredAt,
		LastRunID: s.LastRunID, LastRunAt: s.LastRunAt, LastRunStatus: s.LastRunStatus,
		LastNewRef: s.LastNewRef, LastError: s.LastError,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

func secretRotationScheduleFromControlResult(r projections.SecretRotationScheduleControlResult, version int) store.SecretRotationSchedule {
	result := store.SecretRotationSchedule{
		ID: r.ID, TenantID: r.TenantID, Name: r.Name, Provider: r.Provider, Key: r.Key,
		OldRef: r.OldRef, IntervalSeconds: r.IntervalSeconds, Enabled: r.Enabled,
		NextRunAt: r.NextRunAt, RetiredAt: r.RetiredAt,
		LastRunID: r.LastRunID, LastRunAt: r.LastRunAt, LastRunStatus: r.LastRunStatus,
		LastNewRef: r.LastNewRef, LastError: r.LastError,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	if version == projections.SecretRotationScheduleControlViewSchemaVersion {
		result.ReferenceViewVersion = 1
	}
	return store.SecretRotationScheduleReferenceView(result)
}

// RecordSecretRotationScheduleRun records the outcome of one due scheduled
// rotation. It stores metadata and refs only; credential values stay inside the
// configured rotator/provider.
func (o *Orchestrator) RecordSecretRotationScheduleRun(ctx context.Context, tenantID string, in store.SecretRotationScheduleRun) (store.SecretRotationScheduleRun, error) {
	if in.RunID == "" {
		return store.SecretRotationScheduleRun{}, errors.New("orchestrator: scheduled rotation terminal run requires deterministic run id")
	}
	command, err := o.store.GetSecretRotationScheduleCommand(ctx, tenantID, in.ScheduleID, in.RunID)
	if err != nil {
		return store.SecretRotationScheduleRun{}, fmt.Errorf("orchestrator: load scheduled rotation command authority: %w", err)
	}
	wantEventID := SecretRotationScheduleRunEventID(in.RunID)
	eventVersion, identityOK := rotationcommand.VersionOf(tenantID, command.TenantRegistrationEventSequence,
		in.ScheduleID, in.RunID, command.DueAt, command.CommandKey, wantEventID)
	if command.TerminalEventID != wantEventID ||
		command.IdentityVersion != store.SecretRotationScheduleIdentityVersion || !identityOK {
		return store.SecretRotationScheduleRun{}, fmt.Errorf("%w: scheduled rotation terminal event identity differs", store.ErrSecretRotationScheduleCommandConflict)
	}
	if !secretRotationScheduleTerminalStatus(in.Status) {
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: status %q is not terminal", store.ErrSecretRotationScheduleCommandConflict, in.Status)
	}
	wantActor := store.SecretRotationScheduleAuthority + in.ScheduleID
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject != wantActor {
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: scheduled rotation terminal actor differs", store.ErrSecretRotationScheduleCommandConflict)
	}
	// A due edge claimed under the reference identity writes its terminal event
	// at the reference version: both stream positions are the tenant's keyed
	// references. A due edge an older replica claimed under the raw identity
	// finishes at the raw version (its run ID already derives from the raw
	// registration sequence, so the event cannot hide it).
	registrationValue, configValue := command.TenantRegistrationEventSequence, command.ConfigEventSequence
	if eventVersion == projections.SecretRotationScheduleRanRefSchemaVersion {
		registrationValue = projections.EventSequenceRef(tenantID, command.TenantRegistrationEventSequence)
		configValue = projections.EventSequenceRef(tenantID, command.ConfigEventSequence)
		if registrationValue == 0 || configValue == 0 {
			return store.SecretRotationScheduleRun{}, fmt.Errorf(
				"%w: scheduled rotation stream positions cannot be referenced", store.ErrSecretRotationScheduleCommandConflict)
		}
	}
	ran := projections.SecretRotationScheduleRan{
		ScheduleID: in.ScheduleID, RunID: in.RunID, DueAt: command.DueAt,
		TenantRegistrationEventID: command.TenantRegistrationEventID,
		TenantRegistrationRef:     registrationValue,
		Provider:                  command.Provider, Key: command.Key, OldRef: command.OldRef,
		IntervalSeconds: command.IntervalSeconds, ConfigRef: configValue,
		CommandKey: command.CommandKey, RequestBinding: command.RequestBinding,
		Status: in.Status, NewRef: in.NewRef, Error: in.Error,
		// The command's start does not change when a stopped run is taken up again.
		MissedEdges: store.MissedSecretRotationEdges(command.DueAt, command.CreatedAt, command.IntervalSeconds),
	}
	payload, err := json.Marshal(ran)
	if err != nil {
		return store.SecretRotationScheduleRun{}, err
	}
	if ran.MissedEdges > 0 && command.PreparedEventDigest != "" && command.PreparedEventDigest != cryptoboundary.SHA256Hex(payload) {
		// An earlier release prepared this run and stopped before it recorded it.
		ran.MissedEdges = 0
		if payload, err = json.Marshal(ran); err != nil {
			return store.SecretRotationScheduleRun{}, err
		}
	}
	preparedRun := store.SecretRotationScheduleRun{
		TenantID: tenantID, IdentityVersion: command.IdentityVersion,
		TenantRegistrationEventID:       command.TenantRegistrationEventID,
		TenantRegistrationEventSequence: command.TenantRegistrationEventSequence,
		ScheduleID:                      in.ScheduleID, RunID: in.RunID,
		SchemaVersion: eventVersion,
		DueAt:         command.DueAt, Provider: command.Provider, Key: command.Key, OldRef: command.OldRef,
		IntervalSeconds: command.IntervalSeconds, ConfigEventSequence: command.ConfigEventSequence,
		CommandKey: command.CommandKey, RequestBinding: command.RequestBinding,
		Status: in.Status, NewRef: in.NewRef, Error: in.Error, RanAt: in.RanAt, MissedEdges: ran.MissedEdges,
		EventID: wantEventID, EventType: projections.EventSecretRotationScheduleRan,
		EventDigest:        cryptoboundary.SHA256Hex(payload),
		TickIdempotencyKey: in.TickIdempotencyKey, TickOrdinal: in.TickOrdinal,
		LeaseToken: in.LeaseToken,
	}
	preparedCommand, err := o.store.PrepareSecretRotationScheduleCommandTerminal(ctx, preparedRun)
	if err != nil {
		return store.SecretRotationScheduleRun{}, fmt.Errorf("orchestrator: prepare scheduled rotation terminal intent: %w", err)
	}
	if preparedCommand.PreparedAt == nil {
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: prepared scheduled rotation command has no event time", store.ErrSecretRotationScheduleCommandConflict)
	}
	if preparedCommand.Status != "claimed" {
		retained, found, reconcileErr := o.reconcileSecretRotationScheduleRun(
			ctx, tenantID, in.ScheduleID, in.RunID, wantEventID, time.Time{}, nil)
		if reconcileErr != nil {
			return store.SecretRotationScheduleRun{}, reconcileErr
		}
		if !found {
			return store.SecretRotationScheduleRun{}, fmt.Errorf(
				"%w: terminal SQL receipt has no retained event", store.ErrSecretRotationScheduleCommandConflict)
		}
		return retained, nil
	}
	ev, err := o.emitPreparedSecretRotationScheduleRun(ctx, events.Event{
		ID: wantEventID, Type: projections.EventSecretRotationScheduleRan,
		TenantID: tenantID, Time: *preparedCommand.PreparedAt,
		SchemaVersion: eventVersion,
		Data:          payload,
	})
	if err != nil {
		return store.SecretRotationScheduleRun{}, err
	}
	return decodeSecretRotationScheduleRunEvent(ev, tenantID, in.ScheduleID, in.RunID)
}

func (o *Orchestrator) emitPreparedSecretRotationScheduleRun(
	ctx context.Context,
	next events.Event,
) (events.Event, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, next.TenantID)
	if admissionErr != nil {
		return events.Event{}, admissionErr
	}
	defer releaseTenant()

	var ev events.Event
	// Read Committed, under the same shared privacy barrier. The served log
	// stages the event's projection in this transaction and settles its restore
	// activity token there; the token is written by another session, which a
	// repeatable-read snapshot cannot see, so a repeatable-read append here could
	// never settle and ended as a 503 on every scheduled rotation.
	err := o.store.WithPrivacyRecoveryBarrier(
		ctx, next.TenantID, "secret rotation scheduler terminal append", func(barrierCtx context.Context) error {
			return o.store.WithTenantProjection(barrierCtx, next.TenantID, func(tx pgx.Tx) error {
				eventCtx, releaseEvent := o.store.BindTenantEventTx(barrierCtx, next.TenantID, tx)
				defer releaseEvent()
				var err error
				ev, err = o.log.Append(eventCtx, next)
				if err != nil {
					return err
				}
				return o.proj.ApplyTx(barrierCtx, tx, ev)
			})
		})
	return ev, err
}

// ReconcileSecretRotationScheduleRun projects a retained deterministic terminal
// event before a retry is allowed to reacquire the due edge. It closes the
// append-ACK/SQL-rollback gap without executing the connector command again.
func (o *Orchestrator) ReconcileSecretRotationScheduleRun(
	ctx context.Context,
	tenantID, scheduleID, runID string,
	dueAt time.Time,
) (store.SecretRotationScheduleRun, bool, error) {
	return o.reconcileSecretRotationScheduleRun(ctx, tenantID, scheduleID, runID,
		SecretRotationScheduleRunEventID(runID), dueAt, nil)
}

// ReconcileSecretRotationScheduleSnapshotRun requires the retained child to
// match the frozen revision before projecting even an existing terminal event.
func (o *Orchestrator) ReconcileSecretRotationScheduleSnapshotRun(
	ctx context.Context, schedule store.SecretRotationSchedule, runID string,
) (store.SecretRotationScheduleRun, bool, error) {
	return o.reconcileSecretRotationScheduleRun(ctx, schedule.TenantID, schedule.ID, runID,
		SecretRotationScheduleRunEventID(runID), schedule.NextRunAt, &schedule)
}

func (o *Orchestrator) reconcileSecretRotationScheduleRun(
	ctx context.Context,
	tenantID, scheduleID, runID, eventID string,
	dueAt time.Time, snapshot *store.SecretRotationSchedule,
) (store.SecretRotationScheduleRun, bool, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return store.SecretRotationScheduleRun{}, false, admissionErr
	}
	defer releaseTenant()

	var (
		retained store.SecretRotationScheduleRun
		found    bool
	)
	err := o.store.WithPrivacyRecoveryBarrier(
		ctx, tenantID, "secret rotation scheduler terminal replay", func(barrierCtx context.Context) error {
			command, commandErr := o.store.GetSecretRotationScheduleCommand(
				barrierCtx, tenantID, scheduleID, runID)
			if commandErr == nil && snapshot != nil {
				if err := command.ValidateScheduleSnapshot(*snapshot); err != nil {
					return err
				}
			}
			var (
				ev        events.Event
				lookupErr error
			)
			switch {
			case commandErr == nil && command.Status == "privacy_erased":
				return fmt.Errorf("%w: scheduled rotation command was permanently closed by privacy erasure",
					store.ErrSecretRotationScheduleCommandConflict)
			case commandErr == nil && command.TerminalEventSequence != nil:
				terminalSequence, sequenceErr := storedSecretRotationEventSequence(*command.TerminalEventSequence)
				if sequenceErr != nil {
					return sequenceErr
				}
				ev, found, lookupErr = o.log.EventAtSequence(barrierCtx, terminalSequence)
			case commandErr == nil:
				// Only an expired claimed receiver reaches this branch. Its stable
				// event ID closes the one append-ACK window that has no SQL sequence.
				ev, found, lookupErr = o.log.EventByID(barrierCtx, eventID)
			default:
				return fmt.Errorf("orchestrator: load scheduled rotation authority for retained event: %w", commandErr)
			}
			if lookupErr != nil {
				return fmt.Errorf("orchestrator: reconcile scheduled rotation terminal event: %w", lookupErr)
			}
			if !found {
				return nil
			}
			run, decodeErr := decodeSecretRotationScheduleRunEvent(ev, tenantID, scheduleID, runID)
			if decodeErr != nil {
				return decodeErr
			}
			if validateErr := validateSecretRotationScheduleRunCommand(run, command); validateErr != nil {
				return validateErr
			}
			if !dueAt.IsZero() && !dueAt.Equal(run.DueAt) {
				return fmt.Errorf("%w: requested due edge differs from retained event",
					store.ErrSecretRotationScheduleCommandConflict)
			}
			if applyErr := o.proj.Apply(barrierCtx, ev); applyErr != nil {
				return fmt.Errorf("orchestrator: project retained scheduled rotation terminal event: %w", applyErr)
			}
			retained = run
			return nil
		})
	return retained, found, err
}

// PurgeSecretRotationScheduleCommands runs one bounded, event-safe retention
// pass. A terminal SQL receipt is reclaimable only when its exact immutable
// terminal event is still retained, the schedule projection has already
// advanced beyond that due edge, and a newer command remains as a finite
// per-schedule lineage fence. Claimed/ambiguous work is never selected or
// deleted. In steady state this retains exactly the newest command per schedule.
//
// A full rebuild remains safe after deletion: the retained current terminal event
// carries the exact due-edge tuple, reconstructs the schedule's successor edge
// without consulting wall time, and cannot re-run the deleted edge.
func (o *Orchestrator) PurgeSecretRotationScheduleCommands(
	ctx context.Context,
	tenantID string,
	limit int,
) (int, error) {
	candidates, err := o.store.ListSecretRotationScheduleCommandGCCandidates(ctx, tenantID, limit)
	if err != nil {
		return 0, fmt.Errorf("orchestrator: list scheduled rotation command GC candidates: %w", err)
	}
	purged := 0
	for _, command := range candidates {
		if command.TerminalEventSequence == nil || command.PreparedAt == nil {
			return purged, fmt.Errorf("%w: terminal command lacks constant-time event authority",
				store.ErrSecretRotationScheduleCommandConflict)
		}
		terminalSequence, sequenceErr := storedSecretRotationEventSequence(*command.TerminalEventSequence)
		if sequenceErr != nil {
			return purged, sequenceErr
		}
		deleted := false
		err := o.store.WithPrivacyRecoveryBarrier(
			ctx, tenantID, "secret rotation scheduler command GC", func(barrierCtx context.Context) error {
				ev, found, lookupErr := o.log.EventAtSequence(barrierCtx, terminalSequence)
				if lookupErr != nil {
					return fmt.Errorf("orchestrator: verify scheduled rotation terminal event for GC: %w", lookupErr)
				}
				if !found {
					// Event retention is the safety boundary. Keep the SQL receiver and
					// fail loudly so bounded GC cannot erase its source-of-truth proof.
					return fmt.Errorf("%w: terminal event %s is unavailable for command GC",
						store.ErrSecretRotationScheduleCommandConflict, command.TerminalEventID)
				}
				run, decodeErr := decodeSecretRotationScheduleRunEvent(
					ev, command.TenantID, command.ScheduleID, command.RunID)
				if decodeErr != nil {
					return decodeErr
				}
				if !rotationcommand.IsRegistrationBound(run.SchemaVersion) ||
					command.TerminalEventType != run.EventType ||
					terminalSequence != run.EventSequence ||
					command.TerminalEventDigest != run.EventDigest || command.Status != run.Status ||
					command.NewRef != run.NewRef || command.Error != run.Error ||
					command.PreparedStatus != run.Status || command.PreparedNewRef != run.NewRef ||
					command.PreparedError != run.Error || command.PreparedEventDigest != run.EventDigest ||
					command.PrivacyRewriteVersion != 0 || command.PrivacySubjectRef != "" ||
					command.PrivacyOperationID != "" || command.PrivacyEventID != "" ||
					command.TerminalAt == nil ||
					!command.TerminalAt.Truncate(time.Microsecond).Equal(run.RanAt.Truncate(time.Microsecond)) ||
					!command.PreparedAt.Truncate(time.Microsecond).Equal(run.RanAt.Truncate(time.Microsecond)) ||
					!run.DueAt.Equal(command.DueAt) || run.Provider != command.Provider ||
					run.Key != command.Key || run.OldRef != command.OldRef ||
					run.IntervalSeconds != command.IntervalSeconds ||
					run.ConfigEventSequence != command.ConfigEventSequence ||
					run.IdentityVersion != command.IdentityVersion ||
					run.TenantRegistrationEventID != command.TenantRegistrationEventID ||
					run.TenantRegistrationEventSequence != command.TenantRegistrationEventSequence ||
					run.CommandKey != command.CommandKey || run.RequestBinding != command.RequestBinding {
					return fmt.Errorf("%w: terminal SQL receipt differs from retained event during GC",
						store.ErrSecretRotationScheduleCommandConflict)
				}
				var purgeErr error
				deleted, purgeErr = o.store.PurgeVerifiedSecretRotationScheduleCommand(barrierCtx, command)
				return purgeErr
			})
		if err != nil {
			return purged, err
		}
		if deleted {
			purged++
		}
	}
	return purged, nil
}

func storedSecretRotationEventSequence(sequence int64) (uint64, error) {
	if sequence <= 0 {
		return 0, fmt.Errorf("%w: terminal event sequence must be positive", store.ErrSecretRotationScheduleCommandConflict)
	}
	return uint64(sequence), nil // #nosec G115 -- the positive int64 value always fits exactly in uint64 (CWE-190).
}

func decodeSecretRotationScheduleRunEvent(
	ev events.Event,
	tenantID, scheduleID, runID string,
) (store.SecretRotationScheduleRun, error) {
	wantID := SecretRotationScheduleRunEventID(runID)
	wantActor := store.SecretRotationScheduleAuthority + scheduleID
	if ev.ID != wantID || ev.Type != projections.EventSecretRotationScheduleRan || ev.TenantID != tenantID ||
		ev.Sequence == 0 || ev.Actor == nil || ev.Actor.Subject != wantActor {
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: retained scheduled rotation terminal envelope differs", store.ErrSecretRotationScheduleCommandConflict)
	}
	var payload projections.SecretRotationScheduleRan
	if err := json.Unmarshal(ev.Data, &payload); err != nil {
		return store.SecretRotationScheduleRun{}, fmt.Errorf("orchestrator: decode scheduled rotation terminal event: %w", err)
	}
	if payload.ScheduleID != scheduleID || payload.RunID != runID || !secretRotationScheduleTerminalStatus(payload.Status) {
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: retained scheduled rotation terminal payload differs", store.ErrSecretRotationScheduleCommandConflict)
	}
	schemaVersion := ev.SchemaVersion
	if schemaVersion == 0 {
		schemaVersion = events.DefaultSchemaVersion
	}
	registrationSequence, configSequence, resolved := payload.Resolve(tenantID, schemaVersion)
	if !resolved {
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: retained scheduled rotation stream positions are not this tenant's references", store.ErrSecretRotationScheduleCommandConflict)
	}
	switch schemaVersion {
	case events.DefaultSchemaVersion:
		// Version 1 predates the durable due-edge command tuple. It remains
		// readable only so genuinely old immutable histories can rebuild.
	case rotationcommand.LegacyBoundEventSchemaVersion:
		if payload.Provider == "" || payload.Key == "" || payload.OldRef == "" || payload.IntervalSeconds <= 0 ||
			configSequence == 0 || payload.RequestBinding == "" ||
			!rotationcommand.LegacyMatches(tenantID, scheduleID, runID,
				payload.DueAt, payload.CommandKey, ev.ID) {
			return store.SecretRotationScheduleRun{}, fmt.Errorf(
				"%w: retained scheduled rotation v2 due-edge tuple differs", store.ErrSecretRotationScheduleCommandConflict)
		}
	case projections.SecretRotationScheduleRanEventSchemaVersion, projections.SecretRotationScheduleRanRefSchemaVersion:
		if payload.Provider == "" || payload.Key == "" || payload.OldRef == "" || payload.IntervalSeconds <= 0 ||
			configSequence == 0 || payload.RequestBinding == "" ||
			payload.TenantRegistrationEventID == "" || registrationSequence == 0 ||
			!rotationcommand.MatchesVersion(schemaVersion, tenantID, registrationSequence,
				scheduleID, runID, payload.DueAt, payload.CommandKey, ev.ID) {
			return store.SecretRotationScheduleRun{}, fmt.Errorf(
				"%w: retained scheduled rotation v%d due-edge tuple differs", store.ErrSecretRotationScheduleCommandConflict, schemaVersion)
		}
	default:
		return store.SecretRotationScheduleRun{}, fmt.Errorf(
			"%w: retained scheduled rotation schema version %d is unsupported", store.ErrSecretRotationScheduleCommandConflict, schemaVersion)
	}
	return store.SecretRotationScheduleRun{
		TenantID: tenantID, IdentityVersion: rotationcommand.IdentityVersionOfEventSchema(schemaVersion),
		TenantRegistrationEventID:       payload.TenantRegistrationEventID,
		TenantRegistrationEventSequence: registrationSequence,
		ScheduleID:                      scheduleID, RunID: runID,
		SchemaVersion: schemaVersion, DueAt: payload.DueAt, Provider: payload.Provider,
		Key: payload.Key, OldRef: payload.OldRef, IntervalSeconds: payload.IntervalSeconds,
		ConfigEventSequence: configSequence, CommandKey: payload.CommandKey,
		RequestBinding: payload.RequestBinding, Status: payload.Status,
		NewRef: payload.NewRef, Error: payload.Error, MissedEdges: payload.MissedEdges,
		RanAt: ev.Time, EventID: ev.ID, EventType: ev.Type, EventSequence: ev.Sequence,
		EventDigest: cryptoboundary.SHA256Hex(ev.Data),
	}, nil
}

func validateSecretRotationScheduleRunCommand(
	run store.SecretRotationScheduleRun,
	command store.SecretRotationScheduleCommand,
) error {
	commandVersion, identityOK := rotationcommand.VersionOf(command.TenantID, command.TenantRegistrationEventSequence,
		command.ScheduleID, command.RunID, command.DueAt, command.CommandKey, command.TerminalEventID)
	if !identityOK || run.SchemaVersion != commandVersion ||
		run.IdentityVersion != command.IdentityVersion ||
		run.TenantRegistrationEventID != command.TenantRegistrationEventID ||
		run.TenantRegistrationEventSequence != command.TenantRegistrationEventSequence ||
		!run.DueAt.Equal(command.DueAt) || run.Provider != command.Provider || run.Key != command.Key ||
		run.OldRef != command.OldRef || run.IntervalSeconds != command.IntervalSeconds ||
		run.ConfigEventSequence != command.ConfigEventSequence || run.CommandKey != command.CommandKey ||
		run.RequestBinding != command.RequestBinding || run.EventID != command.TerminalEventID {
		return fmt.Errorf("%w: retained event is not bound to the exact due-edge command", store.ErrSecretRotationScheduleCommandConflict)
	}
	return nil
}

func secretRotationScheduleTerminalStatus(status string) bool {
	switch status {
	case "completed", "queued", "failed", "rolled_back", "rollback_failed", "retire_pending", "delivery_failed", "unsupported":
		return true
	default:
		return false
	}
}
