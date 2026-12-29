// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/discovery"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/discovery/sourcecatalog"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/store"
)

const discoveryRunDestination = "discovery.run"

const (
	maxDiscoveryRunErrorBytes = 1024
	discoveryRunErrorWithheld = "discovery detail [REDACTED]"
)

// ErrDiscoveryScheduleNotDue is the benign loser of a concurrent scheduler
// race. The winner already committed the run/outbox pair; callers should not
// count or log the loser as a failed delivery.
var ErrDiscoveryScheduleNotDue = errors.New("orchestrator: discovery schedule is no longer due")

// ErrDiscoveryScheduleInactive refuses a run or resume that would cross an
// operator's retained pause/retirement decision.
var ErrDiscoveryScheduleInactive = errors.New("orchestrator: discovery schedule is paused or retired")

var ErrDiscoveryManagedIdentityIDInvalid = errors.New("orchestrator: managed identity ID must be a UUID")

// ErrDiscoveryRelayUnavailable means relay-owned work has no enrolled agent that
// can claim it. Keeping this as a typed admission error lets the API return a
// truthful conflict instead of recording a queued run that cannot start.
var ErrDiscoveryRelayUnavailable = errors.New("orchestrator: no eligible network relay is enrolled")

// ErrDiscoveryFindingInvalid is an admission failure. A finding that cannot be
// projected must be rejected before its immutable event enters the shared log.
var ErrDiscoveryFindingInvalid = errors.New("orchestrator: invalid discovery finding")

func validateDiscoveryFinding(in store.DiscoveryFinding) error {
	if err := discovery.ValidateFindingShape(in.Kind, in.Ref, in.Provenance, in.Fingerprint, in.Metadata); err != nil {
		return fmt.Errorf("%w: %w", ErrDiscoveryFindingInvalid, err)
	}
	return nil
}

// ErrDiscoverySourceIdentityConflict means a tenant-local source name or ID is
// already bound to a different producer identity. Changing the kind of an
// existing source would turn old runs into evidence for a different collector.
var ErrDiscoverySourceIdentityConflict = errors.New("orchestrator: discovery source identity is already bound")

var ErrDiscoverySourceConfigTooLarge = errors.New("orchestrator: discovery source config exceeds 64 KiB")
var ErrDiscoverySourceQuota = errors.New("orchestrator: tenant discovery source limit of 1000 reached")

// ErrDiscoveryScheduleIdentityConflict means a tenant-local schedule name or
// ID already belongs to another declaration. A second event would fail the
// unique read-model projection and obstruct ordered replay.
var ErrDiscoveryScheduleIdentityConflict = errors.New("orchestrator: discovery schedule identity is already bound")

// DiscoveryRelayReadiness is the server-owned answer to "where will this scan
// run?" Ready means an enrolled, non-offboarded agent has the network role. It
// does not promise that the agent is connected at this exact millisecond; the
// durable outbox still handles a temporary disconnect after admission.
type DiscoveryRelayReadiness struct {
	Ready            bool
	ConnectionOrigin string
	BlockedReason    string
}

var agentInventorySourceNamespace = uuid.MustParse("d5e0734a-9cc6-53a4-92f3-4f99387f8c3a")
var secretScanSourceNamespace = uuid.MustParse("f2a0de71-857b-5a96-83be-0e65a0f2f107")
var discoverySourceNamespace = uuid.MustParse("c47d7a97-a79c-5a36-a5b4-673b5afbe3cf")
var discoverySegmentNamespace = uuid.MustParse("5afb44ec-8cfa-5e68-a135-150af6c36e87")
var discoveryRelayEventNamespace = uuid.MustParse("78899482-854a-5b4d-9276-d8d574bdd340")
var discoveryScheduleControlNamespace = uuid.MustParse("3a1f15da-3d9c-5c6e-8e08-71e286d8a980")

// DiscoveryRelayEventID turns one durable job key plus one semantic step into
// an opaque producer identity. Concurrent or crash-retried signed receipts then
// append one immutable event per step rather than merely converging in SQL.
func DiscoveryRelayEventID(tenantID, idempotencyKey, purpose string) string {
	return uuid.NewSHA1(discoveryRelayEventNamespace,
		[]byte(tenantID+"\x00"+idempotencyKey+"\x00"+purpose)).String()
}

// UpsertDiscoverySegment records the operator's declared scan denominator as
// an event. Completing a run records freshness separately; editing the declared
// boundary never manufactures an observation.
// emitDiscoveryDeclaration appends a discovery declaration event and applies it
// inline. When the projection tail concurrently applies the SAME logical
// declaration (a tight declare-then-create), the inline upsert and the tail
// upsert race on the row and one aborts with a transient conflict. The event is
// durable either way, so retrying is safe: the deterministic per-tenant id and
// the projection sequence guard make the re-emitted event a no-op if the row is
// already at or past it, and a clean apply otherwise. This keeps a rapid
// declare-then-create a 201 instead of a spurious 500.
func (o *Orchestrator) emitDiscoveryDeclaration(ctx context.Context, eventType, tenantID string, payload json.RawMessage) (events.Event, error) {
	var ev events.Event
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		ev, err = o.emit(ctx, eventType, tenantID, payload)
		if err == nil || !errors.Is(err, store.ErrDiscoveryDeclarationEventConflict) {
			return ev, err
		}
		select {
		case <-ctx.Done():
			return ev, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 10 * time.Millisecond):
		}
	}
	return ev, err
}

func (o *Orchestrator) UpsertDiscoverySegment(ctx context.Context, tenantID string, in store.DiscoverySegment) (store.DiscoverySegment, error) {
	name := strings.TrimSpace(in.Name)
	id := in.ID
	if id == "" {
		id = uuid.NewSHA1(discoverySegmentNamespace, []byte(tenantID+"\x00"+name)).String()
	}
	ranges := append([]string(nil), in.Ranges...)
	if ranges == nil {
		ranges = []string{}
	}
	payload, err := json.Marshal(projections.DiscoverySegmentUpserted{
		ID: id, Name: name, Ranges: ranges, StalenessHours: in.StalenessHours,
		Excluded: in.Excluded, ExclusionReason: strings.TrimSpace(in.ExclusionReason),
	})
	if err != nil {
		return store.DiscoverySegment{}, err
	}
	if _, err := o.emitDiscoveryDeclaration(ctx, projections.EventDiscoverySegmentUpserted, tenantID, payload); err != nil {
		return store.DiscoverySegment{}, err
	}
	return o.store.GetDiscoverySegmentByName(ctx, tenantID, name)
}

// DiscoverySourceNameTaken says that a new source asks for the name of a saved one whose
// settings differ.
type DiscoverySourceNameTaken struct{ ID string }

func (e *DiscoverySourceNameTaken) Error() string {
	return "orchestrator: discovery source name is taken by source " + e.ID
}

// CreateDiscoverySource records a new source. A request that equals the saved source of the
// same name returns that source and records nothing; a different one is refused, so creating
// never changes a source's settings. The same settings from someone who may also prepare
// deliveries add that permission. The caller sets no ID.
func (o *Orchestrator) CreateDiscoverySource(ctx context.Context, tenantID string, in store.DiscoverySource) (store.DiscoverySource, error) {
	var result store.DiscoverySource
	err := o.store.WithTenantResourceCreation(ctx, tenantID, "discovery-source", func(fenced context.Context) error {
		saved, err := o.store.GetDiscoverySourceByName(fenced, tenantID, strings.TrimSpace(in.Name))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			result, err = o.upsertDiscoverySourceFenced(fenced, tenantID, in)
			return err
		case err != nil:
			return err
		case saved.Kind != in.Kind:
			return ErrDiscoverySourceIdentityConflict
		case !sameJSON(saved.Config, in.Config):
			return &DiscoverySourceNameTaken{ID: saved.ID}
		case in.PreparationAuthorized && !saved.PreparationAuthorized:
			result, err = o.upsertDiscoverySourceFenced(fenced, tenantID, in)
			return err
		}
		result = saved
		return nil
	})
	return result, err
}

func sameJSON(a, b json.RawMessage) bool {
	var left, right any
	return json.Unmarshal(a, &left) == nil && json.Unmarshal(b, &right) == nil && reflect.DeepEqual(left, right)
}

// UpsertDiscoverySource records a tenant discovery source as an event and returns
// the projected source row. Config is metadata/reference JSON only; API validation
// rejects inline credential values before calling this command.
func (o *Orchestrator) UpsertDiscoverySource(ctx context.Context, tenantID string, in store.DiscoverySource) (store.DiscoverySource, error) {
	var result store.DiscoverySource
	err := o.store.WithTenantResourceCreation(ctx, tenantID, "discovery-source", func(fenced context.Context) error {
		var err error
		result, err = o.upsertDiscoverySourceFenced(fenced, tenantID, in)
		return err
	})
	return result, err
}

// The tenant-scoped session lock spans the first identity read, source append,
// and inline projection. A separate replica cannot accept a competing first
// declaration while the winner has appended but not yet projected its event.
func (o *Orchestrator) upsertDiscoverySourceFenced(ctx context.Context, tenantID string, in store.DiscoverySource) (store.DiscoverySource, error) {
	if len(in.Config) > 64*1024 {
		return store.DiscoverySource{}, ErrDiscoverySourceConfigTooLarge
	}
	name := strings.TrimSpace(in.Name)
	id := in.ID
	byName, nameErr := o.store.GetDiscoverySourceByName(ctx, tenantID, name)
	if nameErr != nil && !errors.Is(nameErr, pgx.ErrNoRows) {
		return store.DiscoverySource{}, nameErr
	}
	if errors.Is(nameErr, pgx.ErrNoRows) {
		// A rename asks for the ID of a saved source, whose own earlier events are no
		// competing first declaration: only the new name has to be free.
		unclaimed := id
		if id != "" {
			switch _, err := o.store.GetDiscoverySource(ctx, tenantID, id); {
			case err == nil:
				unclaimed = ""
			case !errors.Is(err, pgx.ErrNoRows):
				return store.DiscoverySource{}, err
			}
		}
		if err := o.guardUnprojectedDiscoveryIdentity(ctx, tenantID, projections.EventDiscoverySourceUpserted, name, unclaimed); err != nil {
			return store.DiscoverySource{}, err
		}
	}
	if nameErr == nil {
		if byName.Kind != in.Kind || (id != "" && byName.ID != id) {
			return store.DiscoverySource{}, ErrDiscoverySourceIdentityConflict
		}
	}
	existingByID := false
	if id == "" {
		switch {
		case nameErr == nil:
			id = byName.ID
		case errors.Is(nameErr, pgx.ErrNoRows):
			// Keep an omitted ID stable across retries, while the session lock
			// and projection-head check protect the first-writer decision.
			id = uuid.NewSHA1(discoverySourceNamespace, []byte(tenantID+"\x00"+name)).String()
		default:
			return store.DiscoverySource{}, nameErr
		}
	} else {
		byID, idErr := o.store.GetDiscoverySource(ctx, tenantID, id)
		if idErr != nil && !errors.Is(idErr, pgx.ErrNoRows) {
			return store.DiscoverySource{}, idErr
		}
		if idErr == nil && byID.Kind != in.Kind {
			return store.DiscoverySource{}, ErrDiscoverySourceIdentityConflict
		}
		existingByID = idErr == nil
	}
	if errors.Is(nameErr, pgx.ErrNoRows) && !existingByID {
		count, err := o.store.CountDiscoverySources(ctx, tenantID)
		if err != nil {
			return store.DiscoverySource{}, err
		}
		if count >= 1000 {
			return store.DiscoverySource{}, ErrDiscoverySourceQuota
		}
	}
	cfg := in.Config
	if len(cfg) == 0 {
		cfg = json.RawMessage(`{}`)
	}
	payload, err := json.Marshal(projections.DiscoverySourceUpserted{
		ID: id, Kind: in.Kind, Name: name, Config: cfg,
		PreparationAuthorized: in.PreparationAuthorized,
	})
	if err != nil {
		return store.DiscoverySource{}, err
	}
	ev, err := o.emitDiscoveryDeclaration(ctx, projections.EventDiscoverySourceUpserted, tenantID, payload)
	if err != nil {
		return store.DiscoverySource{}, err
	}
	return store.DiscoverySource{
		ID: id, TenantID: tenantID, Kind: in.Kind, Name: name, Config: cfg,
		PreparationAuthorized: in.PreparationAuthorized,
		CreatedAt:             ev.Time, UpdatedAt: ev.Time,
	}, nil
}

// guardUnprojectedDiscoveryIdentity checks the finite source cut after the
// ordered relational checkpoint using JetStream's event-type subject index.
// Unrelated events never make a fresh identity look busy. The resource-creation
// session lock prevents another writer of this declaration type from appending
// while the absence decision and new append are in flight. A non-contiguous
// source stream cannot prove absence and is refused before any new event.
func (o *Orchestrator) guardUnprojectedDiscoveryIdentity(ctx context.Context, tenantID, eventType, name, id string) error {
	snapshot, err := o.log.Snapshot(ctx)
	if err != nil {
		return err
	}
	applied, err := o.store.ProjectionCheckpoint(ctx)
	if err != nil {
		return err
	}
	if applied > snapshot.LastSequence {
		return errors.New("orchestrator: discovery source projection checkpoint exceeds the event head")
	}
	if snapshot.NumDeleted != 0 || snapshot.Messages != snapshot.LastSequence ||
		(snapshot.LastSequence > 0 && snapshot.FirstSequence != 1) {
		return store.ErrResourceAdmissionBusy
	}
	if err := o.log.ReplayTenantTypesThrough(ctx, tenantID, applied+1, snapshot.LastSequence,
		[]string{eventType}, func(event events.Event) error {
			var identity struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			}
			if err := json.Unmarshal(event.Data, &identity); err != nil {
				return fmt.Errorf("orchestrator: decode unprojected %s sequence %d: %w", eventType, event.Sequence, err)
			}
			if identity.Name == name || (id != "" && identity.ID == id) {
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

// UpsertDiscoverySchedule records a source schedule. It refuses an absent source
// before emitting anything, so the event log never contains a dangling schedule.
func (o *Orchestrator) UpsertDiscoverySchedule(ctx context.Context, tenantID string, in store.DiscoverySchedule) (store.DiscoverySchedule, error) {
	var result store.DiscoverySchedule
	err := o.store.WithTenantResourceCreation(ctx, tenantID, "discovery-schedule", func(fenced context.Context) error {
		var err error
		result, err = o.upsertDiscoveryScheduleFenced(fenced, tenantID, in)
		return err
	})
	return result, err
}

func (o *Orchestrator) upsertDiscoveryScheduleFenced(ctx context.Context, tenantID string, in store.DiscoverySchedule) (store.DiscoverySchedule, error) {
	if _, err := o.store.GetDiscoverySource(ctx, tenantID, in.SourceID); err != nil {
		return store.DiscoverySchedule{}, err
	}
	name := strings.TrimSpace(in.Name)
	byName, nameErr := o.store.GetDiscoveryScheduleByName(ctx, tenantID, name)
	if nameErr != nil && !errors.Is(nameErr, pgx.ErrNoRows) {
		return store.DiscoverySchedule{}, nameErr
	}
	if nameErr == nil && (in.ID == "" || byName.ID != in.ID) {
		return store.DiscoverySchedule{}, ErrDiscoveryScheduleIdentityConflict
	}
	if nameErr == nil && byName.RetiredAt != nil {
		return store.DiscoverySchedule{}, ErrDiscoveryScheduleInactive
	}
	if nameErr == nil && in.ID != "" && byName.ControlEventSequence > 0 {
		return store.DiscoverySchedule{}, ErrDiscoveryScheduleInactive
	}
	if errors.Is(nameErr, pgx.ErrNoRows) {
		if err := o.guardUnprojectedDiscoveryIdentity(ctx, tenantID, projections.EventDiscoveryScheduleUpserted, name, in.ID); err != nil {
			return store.DiscoverySchedule{}, err
		}
	}
	id := in.ID
	if id == "" {
		id = uuid.NewString()
	} else {
		byID, idErr := o.store.GetDiscoverySchedule(ctx, tenantID, id)
		if idErr != nil && !errors.Is(idErr, pgx.ErrNoRows) {
			return store.DiscoverySchedule{}, idErr
		}
		if idErr == nil && byID.Name != name {
			return store.DiscoverySchedule{}, ErrDiscoveryScheduleIdentityConflict
		}
	}
	payload, err := json.Marshal(projections.DiscoveryScheduleUpserted{
		ID: id, SourceID: in.SourceID, Name: name, IntervalSeconds: in.IntervalSeconds, Enabled: in.Enabled,
	})
	if err != nil {
		return store.DiscoverySchedule{}, err
	}
	ev, err := o.emit(ctx, projections.EventDiscoveryScheduleUpserted, tenantID, payload)
	if err != nil {
		return store.DiscoverySchedule{}, err
	}
	return store.DiscoverySchedule{
		ID: id, TenantID: tenantID, SourceID: in.SourceID, Name: name,
		IntervalSeconds: in.IntervalSeconds, Enabled: in.Enabled,
		CreatedAt: ev.Time, UpdatedAt: ev.Time,
	}, nil
}

// ControlDiscoverySchedule retains a pause, resume, or retirement decision in
// the event log. The exact per-schedule lock is shared with final run admission
// so a stale scheduler due-list cannot queue after a completed pause.
func (o *Orchestrator) ControlDiscoverySchedule(ctx context.Context, tenantID, id, action, idempotencyKey, binding string) (store.DiscoverySchedule, error) {
	if idempotencyKey == "" || binding == "" {
		return store.DiscoverySchedule{}, errors.New("orchestrator: discovery schedule control requires a bound idempotency key")
	}
	eventType := map[string]string{
		"pause":  projections.EventDiscoverySchedulePaused,
		"resume": projections.EventDiscoveryScheduleResumed,
		"retire": projections.EventDiscoveryScheduleRetired,
	}[action]
	if eventType == "" {
		return store.DiscoverySchedule{}, errors.New("orchestrator: invalid discovery schedule control action")
	}
	eventID := uuid.NewSHA1(discoveryScheduleControlNamespace,
		[]byte(tenantID+"\x00"+idempotencyKey)).String()
	var result store.DiscoverySchedule
	err := o.withTenantCommand(ctx, tenantID, func(fenced context.Context, tx pgx.Tx) error {
		if err := lockDiscoveryScheduleDecisionTx(fenced, tx, tenantID, id); err != nil {
			return err
		}
		current, err := o.store.GetDiscoveryScheduleTx(fenced, tx, tenantID, id)
		if err != nil {
			return err
		}
		retained, found, err := o.log.EventByID(fenced, eventID)
		if err != nil {
			return err
		}
		if found {
			var receipt projections.DiscoveryScheduleControlledV2
			if retained.TenantID != tenantID || retained.Type != eventType || retained.SchemaVersion != 2 ||
				json.Unmarshal(retained.Data, &receipt) != nil || receipt.ID != id ||
				receipt.Action != action || receipt.Binding != binding || receipt.ReasonCode != "operator_request" ||
				receipt.Result.ID != id || receipt.Result.TenantID != tenantID {
				return store.ErrIdempotencyConflict
			}
			if retained.Sequence > math.MaxInt64 {
				return errors.New("orchestrator: discovery schedule control sequence exceeds SQL range")
			}
			if int64(retained.Sequence) > current.ControlEventSequence { // #nosec G115 -- retained sequence was checked against MaxInt64 before conversion.
				if err := o.proj.ApplyTx(fenced, tx, retained); err != nil {
					return err
				}
			}
			result = discoveryScheduleFromControlResult(receipt.Result)
			return nil
		}
		if err := o.guardUnprojectedDiscoveryScheduleControl(fenced, tenantID, id, current.ControlEventSequence); err != nil {
			return err
		}
		if current.RetiredAt != nil {
			if action == "retire" {
				// A fresh retirement key still gets an immutable no-op receipt.
			} else {
				return ErrDiscoveryScheduleInactive
			}
		}
		applied := current.RetiredAt == nil && ((action == "pause" && current.Enabled) ||
			(action == "resume" && !current.Enabled) || action == "retire")
		at := time.Now().UTC().Truncate(time.Microsecond)
		result = current
		result.CreatedAt = result.CreatedAt.UTC()
		result.UpdatedAt = result.UpdatedAt.UTC()
		if result.RetiredAt != nil {
			retired := result.RetiredAt.UTC()
			result.RetiredAt = &retired
		}
		if applied {
			result.Enabled = action == "resume"
			result.UpdatedAt = at
			if action == "retire" {
				result.RetiredAt = &at
			}
		}
		payload, err := json.Marshal(projections.DiscoveryScheduleControlledV2{
			ID: id, Action: action, ReasonCode: "operator_request", Binding: binding,
			Applied: applied, Result: discoveryScheduleControlResult(result),
		})
		if err != nil {
			return err
		}
		ev, err := o.log.Append(fenced, events.Event{
			ID: eventID, Type: eventType, TenantID: tenantID, SchemaVersion: 2, Time: at, Data: payload,
		})
		if err != nil {
			return err
		}
		if ev.ID != eventID || ev.TenantID != tenantID || ev.Type != eventType || ev.SchemaVersion != 2 ||
			!bytes.Equal(ev.Data, payload) {
			return store.ErrIdempotencyConflict
		}
		return o.proj.ApplyTx(fenced, tx, ev)
	})
	if err != nil {
		return store.DiscoverySchedule{}, err
	}
	return result, nil
}

func discoveryScheduleControlResult(s store.DiscoverySchedule) projections.DiscoveryScheduleControlResult {
	return projections.DiscoveryScheduleControlResult{
		ID: s.ID, TenantID: s.TenantID, SourceID: s.SourceID, Name: s.Name,
		IntervalSeconds: s.IntervalSeconds, Enabled: s.Enabled, RetiredAt: s.RetiredAt,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

func discoveryScheduleFromControlResult(r projections.DiscoveryScheduleControlResult) store.DiscoverySchedule {
	return store.DiscoverySchedule{
		ID: r.ID, TenantID: r.TenantID, SourceID: r.SourceID, Name: r.Name,
		IntervalSeconds: r.IntervalSeconds, Enabled: r.Enabled, RetiredAt: r.RetiredAt,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func lockDiscoveryScheduleDecisionTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	if _, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"discovery-schedule-due\x1f"+tenantID+"\x1f"+id); err != nil {
		return fmt.Errorf("orchestrator: lock discovery schedule decision: %w", err)
	}
	return nil
}

// The SQL transaction that projects a control event may roll back after the
// JetStream append. Final run admission must then fail closed until the ordered
// tail applies that event. This finite, typed replay uses the retained subject
// index and ignores unrelated event types and schedules.
func (o *Orchestrator) guardUnprojectedDiscoveryScheduleControl(ctx context.Context,
	tenantID, id string, controlSequence int64) error {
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
		[]string{projections.EventDiscoverySchedulePaused, projections.EventDiscoveryScheduleResumed,
			projections.EventDiscoveryScheduleRetired}, func(event events.Event) error {
			var payload struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(event.Data, &payload); err != nil {
				return fmt.Errorf("orchestrator: decode unprojected discovery schedule control: %w", err)
			}
			if payload.ID == id && (controlSequence < 0 || event.Sequence > uint64(controlSequence)) {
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

// QueueDiscoveryRun records a queued run and its external scan intent together.
// The event is the source of truth (AN-2); the outbox row is enqueued in the same
// tenant-scoped transaction as the queued-run projection (AN-6), keyed by the event
// ID so boot reconciliation can recreate a lost outbox intent exactly once.
func (o *Orchestrator) QueueDiscoveryRun(ctx context.Context, tenantID string, in store.DiscoveryRun) (store.DiscoveryRun, error) {
	source, err := o.store.GetDiscoverySource(ctx, tenantID, in.SourceID)
	if err != nil {
		return store.DiscoveryRun{}, err
	}
	if in.ScheduleID != nil {
		sched, err := o.store.GetDiscoverySchedule(ctx, tenantID, *in.ScheduleID)
		if err != nil {
			return store.DiscoveryRun{}, err
		}
		if sched.SourceID != in.SourceID {
			return store.DiscoveryRun{}, fmt.Errorf("orchestrator: discovery schedule %s belongs to source %s, not %s", sched.ID, sched.SourceID, in.SourceID)
		}
	}
	requestedBy := in.RequestedBy
	if requestedBy == "" {
		if actor, ok := events.ActorFromContext(ctx); ok {
			requestedBy = actor.Subject
		}
	}
	id := in.ID
	if id == "" {
		id = uuid.NewString()
	}
	queued := projections.DiscoveryRunQueued{
		ID: id, SourceID: in.SourceID, ScheduleID: in.ScheduleID, RetryOfRunID: in.RetryOfRunID,
		DryRun: in.DryRun, RequestedBy: requestedBy,
		Execution: segmentscan.ExecutionControlPlane,
	}
	destination := discoveryRunDestination
	eventType := projections.EventDiscoveryRunQueued
	eventSchemaVersion := 1
	eventID := ""
	var command any = queued
	switch source.Kind {
	case "network", "ssh":
		resolved, err := segmentscan.Resolve(source.Kind, source.Config)
		if err != nil {
			return store.DiscoveryRun{}, err
		}
		segment, err := o.store.GetDiscoverySegmentByName(ctx, tenantID, resolved.Segment)
		if err != nil {
			return store.DiscoveryRun{}, fmt.Errorf("orchestrator: resolve discovery segment: %w", err)
		}
		if segment.Excluded {
			return store.DiscoveryRun{}, fmt.Errorf("orchestrator: discovery segment %q is declared out of scope", segment.Name)
		}
		if err := segmentscan.ValidateDeclaredSegment(resolved, segment.Ranges); err != nil {
			return store.DiscoveryRun{}, fmt.Errorf("orchestrator: discovery segment scope: %w", err)
		}
		if err := o.requireDiscoveryNetworkRelayForJob(ctx, tenantID, resolved.RequiredAgentID, discoveryRunDestination); err != nil {
			return store.DiscoveryRun{}, err
		}
		resolved.ID, resolved.SourceID, resolved.ScheduleID = id, in.SourceID, in.ScheduleID
		resolved.RetryOfRunID = in.RetryOfRunID
		resolved.DryRun, resolved.RequestedBy = in.DryRun, requestedBy
		resolved.KeepChain = o.keepScannedChains && resolved.Mode == segmentscan.ModeTLS && !resolved.DryRun
		queued = resolved
		command = resolved
	case inspectiondiscovery.SourceKind:
		resolved, err := o.resolveInspectionRun(ctx, tenantID, source, in, id, requestedBy)
		if err != nil {
			return store.DiscoveryRun{}, err
		}
		queued = projections.DiscoveryRunQueued{ID: id, SourceID: in.SourceID, ScheduleID: in.ScheduleID, RetryOfRunID: in.RetryOfRunID, RequestedBy: requestedBy, Execution: resolved.Execution, RequiredAgentRole: resolved.RequiredAgentRole, RequiredAgentID: resolved.RequiredAgentID}
		command, destination, eventType = resolved, inspectiondiscovery.Destination, projections.EventInspectionDiscoveryQueued
	case sshcollection.SourceKind:
		if in.DryRun {
			return store.DiscoveryRun{}, errors.New("SSH trust collection is read-only; use preflight for an effect-free plan")
		}
		cfg, err := sshcollection.DecodeConfig(source.Config)
		if err != nil {
			return store.DiscoveryRun{}, err
		}
		resolved := cfg.Resolve()
		segment, err := o.store.GetDiscoverySegmentByName(ctx, tenantID, resolved.Segment)
		if err != nil {
			return store.DiscoveryRun{}, err
		}
		if segment.Excluded {
			return store.DiscoveryRun{}, errors.New("SSH collection segment is excluded")
		}
		if err := segmentscan.ValidateDeclaredSegment(resolved.ScopeIntent(), segment.Ranges); err != nil {
			return store.DiscoveryRun{}, err
		}
		if err := o.requireDiscoveryNetworkRelayForJob(ctx, tenantID, resolved.RequiredAgentID, sshcollection.Destination); err != nil {
			return store.DiscoveryRun{}, err
		}
		resolved.ID, resolved.SourceID, resolved.ScheduleID = id, in.SourceID, in.ScheduleID
		resolved.RetryOfRunID, resolved.RequestedBy = in.RetryOfRunID, requestedBy
		if err := resolved.Validate(); err != nil {
			return store.DiscoveryRun{}, err
		}
		queued = projections.DiscoveryRunQueued{ID: id, SourceID: in.SourceID, ScheduleID: in.ScheduleID, RetryOfRunID: in.RetryOfRunID, RequestedBy: requestedBy, Execution: resolved.Execution, Segment: resolved.Segment, RequiredAgentRole: resolved.RequiredAgentRole, RequiredAgentID: resolved.RequiredAgentID}
		command = resolved
		destination = sshcollection.Destination
		eventType = projections.EventSSHTrustCollectionQueued
	case adcsdiscovery.SourceKind:
		if in.DryRun {
			return store.DiscoveryRun{}, errors.New("orchestrator: AD CS inventory is already read-only and does not support dry-run")
		}
		resolved, err := adcsdiscovery.ResolveInventoryIntent(source.Config)
		if err != nil {
			return store.DiscoveryRun{}, err
		}
		if err := o.requireDiscoveryNetworkRelayForJob(ctx, tenantID, resolved.RequiredAgentID, resolved.JobKind); err != nil {
			return store.DiscoveryRun{}, err
		}
		resolved.ID, resolved.SourceID, resolved.ScheduleID = id, in.SourceID, in.ScheduleID
		resolved.RetryOfRunID = in.RetryOfRunID
		resolved.RequestedBy = requestedBy
		if resolved.EndpointProbe != nil {
			resolved.PreviousProbePage, err = o.previousADCSEndpointProbeCursor(ctx, tenantID, in.SourceID)
			if err != nil {
				return store.DiscoveryRun{}, err
			}
			eventID = DiscoveryRelayEventID(tenantID, id, "adcs-endpoint-probe-queued")
		}
		queued = projections.DiscoveryRunQueued{
			ID: id, SourceID: in.SourceID, JobKind: resolved.JobKind, RetryOfRunID: in.RetryOfRunID,
			ScheduleID: in.ScheduleID, RequestedBy: requestedBy,
			Execution: resolved.Execution, RequiredAgentRole: resolved.RequiredAgentRole,
			RequiredAgentID: resolved.RequiredAgentID,
		}
		command = resolved
		destination = resolved.JobKind
		if resolved.NestedGroupsEnabled {
			eventSchemaVersion = projections.DiscoveryEnrollmentGroupsQueuedSchemaVersion
		}
		if resolved.EndpointProbe != nil {
			eventSchemaVersion = projections.DiscoveryEndpointProbeQueuedSchemaVersion
		}
		if resolved.TLSCARef != "" {
			eventSchemaVersion = projections.DiscoveryDirectoryTLSQueuedSchemaVersion
		}
	}
	commandPayload, err := json.Marshal(command)
	if err != nil {
		return store.DiscoveryRun{}, err
	}
	var ev events.Event
	if err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if in.ScheduleID != nil {
			if err := lockDiscoveryScheduleDecisionTx(ctx, tx, tenantID, *in.ScheduleID); err != nil {
				return err
			}
			var enabled bool
			var retiredAt *time.Time
			var sourceID string
			var controlSequence int64
			if err := tx.QueryRow(ctx,
				`SELECT enabled, retired_at, source_id::text, control_event_sequence
				   FROM discovery_schedules WHERE tenant_id = $1::uuid AND id = $2::uuid`,
				tenantID, *in.ScheduleID).Scan(&enabled, &retiredAt, &sourceID, &controlSequence); err != nil {
				return err
			}
			if err := o.guardUnprojectedDiscoveryScheduleControl(ctx, tenantID, *in.ScheduleID, controlSequence); err != nil {
				return err
			}
			if !enabled || retiredAt != nil || sourceID != in.SourceID {
				return ErrDiscoveryScheduleInactive
			}
		}
		if in.OnlyIfDue && in.ScheduleID != nil {
			var due bool
			if err := tx.QueryRow(ctx,
				`SELECT s.enabled AND s.retired_at IS NULL AND s.source_id = $3::uuid AND NOT EXISTS (
				   SELECT 1
				     FROM discovery_runs r
				    WHERE r.tenant_id = $1::uuid
				      AND r.source_id = s.source_id
				      AND (r.status IN ('queued', 'running')
				           OR r.created_at > clock_timestamp() - make_interval(secs => GREATEST(s.interval_seconds, 1)))
				 ) FROM discovery_schedules s
				 WHERE s.tenant_id = $1::uuid AND s.id = $2::uuid`, tenantID, *in.ScheduleID, in.SourceID).Scan(&due); err != nil {
				return fmt.Errorf("orchestrator: recheck discovery schedule due decision: %w", err)
			}
			if !due {
				return ErrDiscoveryScheduleNotDue
			}
		}
		var err error
		ev, err = o.log.Append(ctx, events.Event{ID: eventID, Type: eventType, SchemaVersion: eventSchemaVersion, TenantID: tenantID, Data: commandPayload})
		if err != nil {
			return err
		}
		if destination == adcsdiscovery.EndpointProbeJobKind {
			if _, err := o.BoundADCSNestedCommand(ctx, tenantID, ev.ID, commandPayload); err != nil {
				return err
			}
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		_, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
			TenantID:          tenantID,
			Destination:       destination,
			IdempotencyKey:    ev.ID,
			Payload:           commandPayload,
			RequiredAgentRole: queued.RequiredAgentRole,
			RequiredAgentID:   queued.RequiredAgentID,
		})
		return err
	}); err != nil {
		return store.DiscoveryRun{}, err
	}
	return store.DiscoveryRun{
		ID: id, TenantID: tenantID, SourceID: in.SourceID, ScheduleID: in.ScheduleID, RetryOfRunID: in.RetryOfRunID,
		Status: "queued", DryRun: in.DryRun, RequestedBy: requestedBy,
		Execution: queued.Execution, Segment: queued.Segment, RequiredAgentRole: queued.RequiredAgentRole,
		RequiredAgentID: queued.RequiredAgentID, CreatedAt: ev.Time,
	}, nil
}

func (o *Orchestrator) requireDiscoveryNetworkRelayForJob(ctx context.Context, tenantID, agentID, jobKind string) error {
	readiness, err := o.DiscoveryNetworkRelayReadinessForJob(ctx, tenantID, agentID, jobKind)
	if err != nil {
		return err
	}
	if !readiness.Ready {
		return fmt.Errorf("%w: %s", ErrDiscoveryRelayUnavailable, readiness.BlockedReason)
	}
	return nil
}

// DiscoveryNetworkRelayReadiness is shared by preview, saved-source preflight,
// manual runs, and scheduled runs. That prevents the console from claiming a
// different execution truth than the queue admission path enforces.
func (o *Orchestrator) DiscoveryNetworkRelayReadiness(ctx context.Context, tenantID, agentID string) (DiscoveryRelayReadiness, error) {
	return o.DiscoveryNetworkRelayReadinessForJob(ctx, tenantID, agentID, discoveryRunDestination)
}

// DiscoveryNetworkRelayReadinessForJob proves both halves of executable relay
// readiness: an eligible tenant relay exists AND the served agent channel is
// configured to hand out this exact job kind.
func (o *Orchestrator) DiscoveryNetworkRelayReadinessForJob(ctx context.Context, tenantID, agentID, jobKind string) (DiscoveryRelayReadiness, error) {
	jobKind = strings.TrimSpace(jobKind)
	if o.claimableAgentJobKindsConfigured {
		if _, enabled := o.claimableAgentJobKinds[jobKind]; !enabled {
			return DiscoveryRelayReadiness{
				ConnectionOrigin: "Agent dispatch is not enabled for " + jobKind,
				BlockedReason:    "Enable " + jobKind + " in agent_channel.claimable_job_kinds before starting this source.",
			}, nil
		}
	}
	interval := o.agentHeartbeatInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	now := time.Now().UTC()
	staleBefore := now.Add(-2 * interval)
	futureLimit := now.Add(interval)
	agentID = strings.TrimSpace(agentID)
	if agentID != "" {
		agent, err := o.store.GetAgent(ctx, tenantID, agentID)
		if err != nil {
			if store.IsNotFound(err) {
				return DiscoveryRelayReadiness{
					ConnectionOrigin: "Selected network relay is not enrolled",
					BlockedReason:    "Select an enrolled agent with the network role, or enroll one before starting this source.",
				}, nil
			}
			return DiscoveryRelayReadiness{}, fmt.Errorf("orchestrator: resolve discovery relay: %w", err)
		}
		if agent.Status == "offboarded" || !containsString(agent.Roles, segmentscan.RequiredRoleNetwork) {
			return DiscoveryRelayReadiness{
				ConnectionOrigin: "Selected agent cannot run network discovery",
				BlockedReason:    "Select a non-offboarded agent with the network role before starting this source.",
			}, nil
		}
		if agent.LastSeenAt == nil || agent.LastSeenAt.Before(staleBefore) || agent.LastSeenAt.After(futureLimit) {
			return DiscoveryRelayReadiness{
				ConnectionOrigin: "Selected network relay has no fresh authenticated heartbeat",
				BlockedReason:    "Restore the selected network relay's authenticated heartbeat or re-enroll its expired certificate before starting this source.",
			}, nil
		}
		if jobKind == relay.KindADCSDatabase && !nestedADCSReaderReady(agent, staleBefore, futureLimit, jobKind) {
			return DiscoveryRelayReadiness{ConnectionOrigin: "Selected relay has not advertised the CA database reader", BlockedReason: "Run the selected relay on a domain-joined Windows host with --relay-claim and certutil (--adcs-certutil), and restore its authenticated executor census, before reading a CA database."}, nil
		}
		if (jobKind == adcsdiscovery.NestedGroupsJobKind || jobKind == adcsdiscovery.EndpointProbeJobKind) && !nestedADCSReaderReady(agent, staleBefore, futureLimit, jobKind) {
			return DiscoveryRelayReadiness{ConnectionOrigin: "Selected relay has not advertised the enabled AD CS reader", BlockedReason: "Upgrade the selected network relay, enable --relay-claim and restore its authenticated executor census for " + jobKind + " before starting this source."}, nil
		}
		return DiscoveryRelayReadiness{
			Ready: true, ConnectionOrigin: "Network relay " + agent.ID,
		}, nil
	}
	present, err := o.store.TenantHasFreshNetworkRelay(ctx, tenantID, staleBefore, futureLimit)
	if err != nil {
		return DiscoveryRelayReadiness{}, err
	}
	if !present {
		return DiscoveryRelayReadiness{
			ConnectionOrigin: "No network relay has a fresh authenticated heartbeat",
			BlockedReason:    "Enroll an agent with the network role, or restore its authenticated heartbeat and re-enroll an expired certificate before starting this source.",
		}, nil
	}
	return DiscoveryRelayReadiness{
		Ready: true, ConnectionOrigin: "Enrolled network-role relay selected when the run is claimed",
	}, nil
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// StartDiscoveryRun records that an outbox worker began executing a run.
func (o *Orchestrator) StartDiscoveryRun(ctx context.Context, tenantID, runID string) error {
	return o.startDiscoveryRun(ctx, tenantID, runID, "")
}

// StartDiscoveryRunWithEventID is the durable-receiver form. eventID is derived
// from the claimed outbox key, so two copies of one receipt share one event.
func (o *Orchestrator) StartDiscoveryRunWithEventID(ctx context.Context, tenantID, runID, eventID string) error {
	if strings.TrimSpace(eventID) == "" {
		return errors.New("orchestrator: discovery start event id is required")
	}
	return o.startDiscoveryRun(ctx, tenantID, runID, eventID)
}

func (o *Orchestrator) startDiscoveryRun(ctx context.Context, tenantID, runID, eventID string) error {
	payload, err := json.Marshal(projections.DiscoveryRunStarted{ID: runID})
	if err != nil {
		return err
	}
	if eventID == "" {
		_, err = o.emit(ctx, projections.EventDiscoveryRunStarted, tenantID, payload)
	} else {
		_, err = o.emitPreparedExact(ctx, events.Event{
			ID: eventID, Type: projections.EventDiscoveryRunStarted, TenantID: tenantID, Data: payload,
		})
	}
	return err
}

// RecordDiscoveryFinding records one metadata-only finding for a run.
func (o *Orchestrator) RecordDiscoveryFinding(ctx context.Context, tenantID string, in store.DiscoveryFinding) (store.DiscoveryFinding, error) {
	return o.recordDiscoveryFinding(ctx, tenantID, in, "", false)
}

// RecordDiscoveryFindingWithEventID appends one receipt-bound observation.
func (o *Orchestrator) RecordDiscoveryFindingWithEventID(ctx context.Context, tenantID, eventID string, in store.DiscoveryFinding) (store.DiscoveryFinding, error) {
	if strings.TrimSpace(eventID) == "" {
		return store.DiscoveryFinding{}, errors.New("orchestrator: discovery finding event id is required")
	}
	return o.recordDiscoveryFinding(ctx, tenantID, in, eventID, false)
}

// RecordAttackPathFindingWithEventID records a provider verdict from AttackPathFinding.
func (o *Orchestrator) RecordAttackPathFindingWithEventID(ctx context.Context, tenantID, eventID string, in store.DiscoveryFinding) (store.DiscoveryFinding, error) {
	if strings.TrimSpace(eventID) == "" || in.Kind != AttackPathFindingKind {
		return store.DiscoveryFinding{}, errors.New("orchestrator: attack-path finding kind and event ID are required")
	}
	return o.recordDiscoveryFinding(ctx, tenantID, in, eventID, true)
}

func (o *Orchestrator) recordDiscoveryFinding(ctx context.Context, tenantID string, in store.DiscoveryFinding, eventID string, attackPath bool) (store.DiscoveryFinding, error) {
	if err := validateDiscoveryFinding(in); err != nil {
		return store.DiscoveryFinding{}, err
	}
	id := in.ID
	if id == "" {
		if in.SourceID != "" {
			// One row per observed credential per source: a repeat observation by a
			// later run projects onto the same finding (see store.ApplyDiscoveryFindingRecordedTx).
			id = discovery.FindingIdentity(tenantID, in.SourceID, in.Kind, in.Ref, in.Fingerprint)
		} else {
			id = discovery.FindingID(tenantID, in.RunID, in.Kind, in.Ref, in.Fingerprint)
		}
	}
	meta := in.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	recorded := projections.DiscoveryFindingRecorded{
		ID: id, RunID: in.RunID, SourceID: in.SourceID, Kind: in.Kind, Ref: in.Ref,
		Provenance: in.Provenance, Fingerprint: in.Fingerprint, RiskScore: in.RiskScore,
		Metadata: meta,
	}
	var body any = recorded
	origin := ""
	if attackPath {
		origin = discoveryRefusedOrigin(in.AttackPathRefusedOrigin)
		body = projections.DiscoveryAttackPathFindingRecorded{DiscoveryFindingRecorded: recorded, RefusedOrigin: origin}
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	var ev events.Event
	if eventID == "" {
		ev, err = o.emit(ctx, projections.EventDiscoveryFindingRecorded, tenantID, payload)
	} else if attackPath {
		ev, err = o.emitDiscoveryDiagnosticEvent(ctx, events.Event{
			ID: eventID, Type: projections.EventDiscoveryFindingRecorded, TenantID: tenantID,
			SchemaVersion: projections.DiscoveryAttackPathFindingSchemaVersion, Data: payload,
		}, sameAttackPathFinding)
	} else {
		ev, err = o.emitPreparedExact(ctx, events.Event{
			ID: eventID, Type: projections.EventDiscoveryFindingRecorded, TenantID: tenantID, Data: payload,
		})
	}
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	out := in
	out.ID, out.TenantID, out.Metadata, out.DiscoveredAt = id, tenantID, meta, ev.Time
	out.AttackPathRefusedOrigin = origin
	if ev.SchemaVersion != projections.DiscoveryAttackPathFindingSchemaVersion {
		out.AttackPathRefusedOrigin = ""
	} else {
		var receipt projections.DiscoveryAttackPathFindingRecorded
		if err := json.Unmarshal(ev.Data, &receipt); err != nil {
			return store.DiscoveryFinding{}, err
		}
		out.Metadata, out.AttackPathRefusedOrigin = receipt.Metadata, receipt.RefusedOrigin
	}
	return out, nil
}

// RecordCertificateWithEventID records public certificate metadata with both a
// stable event ID and stable projected row ID. It is intentionally narrow: key
// material never enters this receiver path, and a certificate's public bytes do
// only when a scan kept them (A211).
func (o *Orchestrator) RecordCertificateWithEventID(ctx context.Context, tenantID, eventID string, in store.Certificate) (store.Certificate, error) {
	if strings.TrimSpace(eventID) == "" {
		return store.Certificate{}, errors.New("orchestrator: certificate event id is required")
	}
	rowID := uuid.NewSHA1(discoveryRelayEventNamespace, []byte("certificate-row\x00"+eventID)).String()
	payload, err := json.Marshal(certificateRecordedPayload(rowID, in, nil, nil))
	if err != nil {
		return store.Certificate{}, err
	}
	if _, err := o.emitPreparedExact(ctx, events.Event{
		ID: eventID, Type: projections.EventCertificateRecorded, SchemaVersion: certificateRecordingSchema(in), TenantID: tenantID, Data: payload,
	}); err != nil {
		return store.Certificate{}, err
	}
	return o.store.GetCertificateByFingerprint(ctx, tenantID, in.Fingerprint)
}

// ClaimDiscoveryFinding marks a tenant finding as managed by an identity. The
// event log is the source of truth; the read model changes only when the
// projection applies discovery.finding.triage_changed.
func (o *Orchestrator) ClaimDiscoveryFinding(ctx context.Context, tenantID, findingID string, managedIdentityID *string, reason string, metadataPatch json.RawMessage) (store.DiscoveryFinding, error) {
	return o.triageDiscoveryFinding(ctx, tenantID, findingID, discovery.TriageManaged, managedIdentityID, reason, metadataPatch)
}

// DismissDiscoveryFinding marks a tenant finding as dismissed.
func (o *Orchestrator) DismissDiscoveryFinding(ctx context.Context, tenantID, findingID, reason string, metadataPatch json.RawMessage) (store.DiscoveryFinding, error) {
	return o.triageDiscoveryFinding(ctx, tenantID, findingID, discovery.TriageDismissed, nil, reason, metadataPatch)
}

// InvestigateDiscoveryFinding marks a tenant finding as actively under review.
func (o *Orchestrator) InvestigateDiscoveryFinding(ctx context.Context, tenantID, findingID, reason string) (store.DiscoveryFinding, error) {
	return o.triageDiscoveryFinding(ctx, tenantID, findingID, discovery.TriageInvestigating, nil, reason, nil)
}

// TriageDiscoveryFinding records an explicit operator triage decision for a
// served workflow that already validated the finding kind and decision vocabulary.
func (o *Orchestrator) TriageDiscoveryFinding(ctx context.Context, tenantID, findingID string, status discovery.TriageStatus, managedIdentityID *string, reason string, metadataPatch json.RawMessage) (store.DiscoveryFinding, error) {
	return o.triageDiscoveryFinding(ctx, tenantID, findingID, status, managedIdentityID, reason, metadataPatch)
}

func (o *Orchestrator) triageDiscoveryFinding(ctx context.Context, tenantID, findingID string, status discovery.TriageStatus, managedIdentityID *string, reason string, metadataPatch json.RawMessage) (store.DiscoveryFinding, error) {
	return o.reviewDiscoveryTriage(ctx, tenantID, findingID, status, managedIdentityID, reason, metadataPatch, "")
}

// ClaimReviewedDiscoveryFinding binds this decision to the observation and managed
// identity picked by the operator, even when another replica is processing claims.
func (o *Orchestrator) ClaimReviewedDiscoveryFinding(ctx context.Context, tenantID, findingID, expectedRun string, identity *string, reason string, patch json.RawMessage) (store.DiscoveryFinding, error) {
	if expectedRun == "" || identity == nil {
		return store.DiscoveryFinding{}, ErrDiscoveryManagedIdentityIDInvalid
	}
	return o.reviewDiscoveryTriage(ctx, tenantID, findingID, discovery.TriageManaged, identity, reason, patch, expectedRun)
}

var ErrDiscoveryClaimChanged = errors.New("discovery: review the current finding and managed identity before claiming")

func (o *Orchestrator) reviewDiscoveryTriage(ctx context.Context, tenantID, findingID string, status discovery.TriageStatus, identity *string, reason string, patch json.RawMessage, expectedRun string) (store.DiscoveryFinding, error) {
	// Older observation IDs can be aliases for the same row. Serialize decisions on
	// its canonical ID, then re-read state under that lock before appending the event.
	row, err := o.store.GetDiscoveryFinding(ctx, tenantID, findingID)
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	var result store.DiscoveryFinding
	err = o.store.WithTenantResourceCreation(ctx, tenantID, "finding-triage/"+row.ID, func(fenced context.Context) error {
		var err error
		result, err = o.applyDiscoveryTriage(fenced, tenantID, row.ID, status, identity, reason, patch, expectedRun)
		return err
	})
	return result, err
}

func (o *Orchestrator) applyDiscoveryTriage(ctx context.Context, tenantID, findingID string, status discovery.TriageStatus, managedIdentityID *string, reason string, metadataPatch json.RawMessage, expectedRun string) (store.DiscoveryFinding, error) {
	if managedIdentityID != nil {
		id, err := uuid.Parse(*managedIdentityID)
		if err != nil {
			return store.DiscoveryFinding{}, ErrDiscoveryManagedIdentityIDInvalid
		}
		canonical := id.String()
		managedIdentityID = &canonical
	}
	current, err := o.store.GetDiscoveryFinding(ctx, tenantID, findingID)
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	if expectedRun != "" {
		if current.RunID != expectedRun || (current.ManagedIdentityID != nil && (managedIdentityID == nil || *current.ManagedIdentityID != *managedIdentityID)) {
			return store.DiscoveryFinding{}, ErrDiscoveryClaimChanged
		}
		if _, err = o.store.GetIdentity(ctx, tenantID, *managedIdentityID); store.IsNotFound(err) {
			return store.DiscoveryFinding{}, ErrDiscoveryClaimChanged
		} else if err != nil {
			return store.DiscoveryFinding{}, err
		}
		if current.TriageStatus == string(discovery.TriageManaged) && current.ManagedIdentityID == nil {
			return store.DiscoveryFinding{}, ErrDiscoveryClaimChanged
		}
	}
	if err := discovery.ValidateTriageTransition(discovery.TriageStatus(current.TriageStatus), status); err != nil {
		return store.DiscoveryFinding{}, err
	}
	// A certificate of the tenant's own CAs is claimed in any file, without an identity. When the
	// file turns out to be a destination's, the identity is added to that claim.
	namesIdentity := status == discovery.TriageManaged && managedIdentityID != nil &&
		current.ManagedIdentityID == nil && current.TriageReason == discovery.OwnAuthorityReason
	if discovery.TriageStatus(current.TriageStatus) == status && !namesIdentity {
		return current, nil
	}
	actor := ""
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = a.Subject
	}
	payload, err := json.Marshal(projections.DiscoveryFindingTriageChanged{
		ID: findingID, Status: string(status), ManagedIdentityID: managedIdentityID,
		Actor: actor, Reason: strings.TrimSpace(reason), MetadataPatch: metadataPatch,
	})
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	ev, err := o.emit(ctx, projections.EventDiscoveryFindingTriageChanged, tenantID, payload)
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	return store.DiscoveryFinding{
		ID: findingID, TenantID: tenantID, RunID: current.RunID, SourceID: current.SourceID,
		Kind: current.Kind, Ref: current.Ref, Provenance: current.Provenance, Fingerprint: current.Fingerprint,
		RiskScore: current.RiskScore, Metadata: mergeDiscoveryFindingMetadata(current.Metadata, metadataPatch), DiscoveredAt: current.DiscoveredAt,
		TriageStatus: string(status), ManagedIdentityID: managedIdentityID, TriageActor: actor,
		TriageReason: strings.TrimSpace(reason), TriagedAt: &ev.Time,
	}, nil
}

func mergeDiscoveryFindingMetadata(current, patch json.RawMessage) json.RawMessage {
	if len(patch) == 0 {
		return current
	}
	base := map[string]any{}
	if len(current) > 0 {
		if err := json.Unmarshal(current, &base); err != nil {
			return current
		}
	}
	delta := map[string]any{}
	if err := json.Unmarshal(patch, &delta); err != nil {
		return current
	}
	for key, value := range delta {
		base[key] = value
	}
	merged, err := json.Marshal(base)
	if err != nil {
		return current
	}
	return merged
}

// RecordAgentInventory records one already-executed, metadata-only agent inventory
// batch. Unlike QueueDiscoveryRun, it does not write an outbox row: the external scan
// happened on the agent host before the report reached the control plane. The source,
// run, findings, and terminal counts are still immutable discovery events, so replay
// rebuilds the served inventory exactly.
func (o *Orchestrator) RecordAgentInventory(ctx context.Context, tenantID, agentName, agentID, sourceKind string, findings []store.DiscoveryFinding) (store.DiscoveryRun, int, int, error) {
	return o.RecordAgentInventoryWithCoverage(ctx, tenantID, agentName, agentID, sourceKind, findings, InventoryCoverage{})
}

// InventoryCoverage records the scanner's root digest and the receiver's
// independently counted rejections. Neither side can override the other.
type InventoryCoverage struct {
	FilesystemScope      string
	FilesystemIncomplete bool
	Refused              int
}

const (
	filesystemIncomplete = "Certificate scan incomplete. Check " + transport.AgentLog + " for malformed certificates, unreadable files or scan limits, then rescan. Missing files remain unconfirmed."
	privateKeyIncomplete = "Private-key scan incomplete. Check " + transport.AgentLog + " for unreadable or unparsable files, then rescan. Missing files remain unconfirmed."
)

// RecordAgentInventoryWithCoverage commits the scope and success of the
// scan in the same completion event as the counts. An empty successful
// report can prove removal, but a partial one can only add observations.
func (o *Orchestrator) RecordAgentInventoryWithCoverage(ctx context.Context, tenantID, agentName, agentID, sourceKind string, findings []store.DiscoveryFinding, coverage InventoryCoverage) (store.DiscoveryRun, int, int, error) {
	if coverage.Refused < 0 || coverage.Refused > 1000 {
		return store.DiscoveryRun{}, 0, 0, ErrDiscoveryFindingInvalid
	}
	if scope := coverage.FilesystemScope; scope != "" || coverage.FilesystemIncomplete {
		// The two scans of files on a host say what they covered; only their findings may.
		scanned, known := map[string]string{"filesystem": "x509_certificate", "private-key": "private_key"}[sourceKind]
		if !known || len(scope) != 64 || strings.ToLower(scope) != scope {
			return store.DiscoveryRun{}, 0, 0, ErrDiscoveryFindingInvalid
		}
		if _, err := hex.DecodeString(scope); err != nil {
			return store.DiscoveryRun{}, 0, 0, ErrDiscoveryFindingInvalid
		}
		for _, row := range findings {
			if row.Kind != scanned {
				return store.DiscoveryRun{}, 0, 0, ErrDiscoveryFindingInvalid
			}
		}
	}
	agentName = strings.TrimSpace(agentName)
	agentID = strings.TrimSpace(agentID)
	// Validate the durable agent row before emitting the first discovery event.
	// A missing/mismatched row would otherwise fail the completed-run foreign key
	// after source, run and findings had already been appended.
	agent, err := o.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, fmt.Errorf("orchestrator: inventory agent is not registered: %w", err)
	}
	if agent.Name != agentName || agent.Status == "offboarded" {
		return store.DiscoveryRun{}, 0, 0, errors.New("orchestrator: inventory agent identity is not active or does not match")
	}
	sourceKind = strings.TrimSpace(sourceKind)
	if sourceKind == "" {
		sourceKind = "agent"
	}
	if len(sourceKind) > discovery.MaxFindingKindBytes {
		return store.DiscoveryRun{}, 0, 0, ErrDiscoveryFindingInvalid
	}
	// Preflight the batch before source/run events so an invalid event never
	// reaches the log. C0258: an oversized, invalid or repeated finding is
	// refused and counted on its own; the other findings are still recorded.
	seen := make(map[string]bool, len(findings))
	refused := make([]bool, len(findings))
	valid := 0
	for i, finding := range findings {
		finding.Kind = strings.TrimSpace(finding.Kind)
		finding.Ref = strings.TrimSpace(finding.Ref)
		if finding.Kind == "" || finding.Ref == "" {
			continue // The run records these as rejected findings below.
		}
		if finding.Provenance == "" {
			finding.Provenance = sourceKind + ":" + finding.Ref
		}
		if err := validateDiscoveryFinding(finding); err != nil {
			refused[i] = true
			continue
		}
		key := finding.Kind + "\x00" + finding.Ref + "\x00" + finding.Fingerprint
		if seen[key] {
			refused[i] = true
			continue
		}
		seen[key] = true
		valid++
	}
	// A batch whose every named finding is refused is refused whole, before any
	// event, as before C0258: there is nothing in it to record.
	if valid == 0 && slices.Contains(refused, true) {
		return store.DiscoveryRun{}, 0, 0, ErrDiscoveryFindingInvalid
	}
	sourceID := uuid.NewSHA1(agentInventorySourceNamespace, []byte(tenantID+"\x00"+agentName+"\x00"+sourceKind)).String()
	sourceName := sourcecatalog.AgentSourcePrefix + agentName + ":" + sourceKind
	cfg, err := json.Marshal(map[string]string{"agent": agentName, "source_kind": sourceKind})
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}
	if err := o.upsertAgentInventorySource(ctx, tenantID, store.DiscoverySource{
		ID: sourceID, Kind: "agent", Name: sourceName, Config: cfg,
	}); err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}

	authorities := sync.OnceValues(func() (map[string]bool, error) { return o.store.OwnAuthorityFingerprints(ctx, tenantID) })
	runID := uuid.NewString()
	requestedBy := "agent:" + agentName
	payload, err := json.Marshal(projections.DiscoveryRunQueued{
		ID: runID, SourceID: sourceID, RequestedBy: requestedBy,
	})
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}
	ev, err := o.emit(ctx, projections.EventDiscoveryRunQueued, tenantID, payload)
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}
	if err := o.StartDiscoveryRun(ctx, tenantID, runID); err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}

	recorded, rejected := 0, coverage.Refused
	for i, f := range findings {
		f.Kind = strings.TrimSpace(f.Kind)
		f.Ref = strings.TrimSpace(f.Ref)
		if f.Kind == "" || f.Ref == "" || refused[i] {
			rejected++
			continue
		}
		if f.Provenance == "" {
			f.Provenance = sourceKind + ":" + f.Ref
		}
		f.RunID = runID
		f.SourceID = sourceID
		recordedFinding, err := o.RecordDiscoveryFinding(ctx, tenantID, f)
		if errors.Is(err, ErrDiscoveryFindingInvalid) {
			rejected++ // one malformed finding must not hide the others
			continue
		} else if err != nil {
			return store.DiscoveryRun{}, recorded, rejected, err
		}
		if err := o.claimOwnCertificateFile(ctx, tenantID, agentID, sourceKind, recordedFinding, authorities); err != nil {
			return store.DiscoveryRun{}, recorded, rejected, fmt.Errorf("orchestrator: claim own certificate file: %w", err)
		}
		if err := o.recordAgentCertificate(ctx, tenantID, sourceKind, f); err != nil {
			return store.DiscoveryRun{}, recorded, rejected, fmt.Errorf("orchestrator: record agent certificate observation: %w", err)
		}
		recorded++
	}

	status := "succeeded"
	msg := ""
	if rejected > 0 {
		status = "partial"
		msg = "some agent inventory findings were rejected"
	}
	if coverage.FilesystemIncomplete {
		status = "partial"
		msg = filesystemIncomplete
		if sourceKind == "private-key" {
			msg = privateKeyIncomplete
		}
	}
	// An empty report (P7-L2: a host with no MCP client configuration left)
	// is a complete inventory that lists nothing, not a failure.
	if recorded == 0 && len(findings) > 0 {
		status = "failed"
		if msg == "" {
			msg = "agent inventory report contained no valid findings"
		}
	}
	var results []store.DiscoveryTargetResult
	if coverage.FilesystemScope != "" {
		outcome := "succeeded"
		if status != "succeeded" {
			outcome = "failed"
		}
		results = []store.DiscoveryTargetResult{{Kind: "filesystem", Target: coverage.FilesystemScope, Status: outcome, Error: msg}}
	}
	run := store.DiscoveryRun{ID: runID, TenantID: tenantID, SourceID: sourceID, Status: status, RequestedBy: requestedBy,
		Targets: len(findings) + coverage.Refused, Discovered: recorded, Rejected: rejected, Error: msg, CreatedAt: ev.Time, ExecutedByAgentID: agentID, TargetResults: results}
	if err := o.CompleteDiscoveryRun(ctx, tenantID, run); err != nil {
		return store.DiscoveryRun{}, recorded, rejected, err
	}
	return run, recorded, rejected, nil
}

// agentSourceFenceWait bounds how long one agent's report waits for another source to be
// declared.
const agentSourceFenceWait = 5 * time.Second

// upsertAgentInventorySource declares the source of an agent's report. The fence around a
// declaration lets one writer per tenant in at a time, so that the quota of sources and the
// first use of a name are decided once. A fleet reports at the same moment and each turn
// is short, so a report waits its turn here instead of being sent back.
func (o *Orchestrator) upsertAgentInventorySource(ctx context.Context, tenantID string, source store.DiscoverySource) error {
	deadline := time.Now().Add(agentSourceFenceWait)
	for {
		_, err := o.UpsertDiscoverySource(ctx, tenantID, source)
		if !errors.Is(err, store.ErrResourceAdmissionBusy) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// RecordSecretScan records one already-executed code secret-scan batch. The
// Gitleaks process has already scanned the target before this method is called;
// this method records the source, run, findings, and terminal counts as immutable
// discovery events so replay rebuilds the served scan findings and graph nodes.
func (o *Orchestrator) RecordSecretScan(ctx context.Context, tenantID, scanner, target string, rulesActive int, findings []store.DiscoveryFinding) (store.DiscoveryRun, int, int, error) {
	scanner = strings.TrimSpace(scanner)
	target = strings.TrimSpace(target)
	if scanner == "" {
		scanner = "gitleaks"
	}
	sourceID := uuid.NewSHA1(secretScanSourceNamespace, []byte(tenantID+"\x00"+scanner+"\x00"+target)).String()
	sourceName := sourcecatalog.SecretScanSourcePrefix + scanner
	if target != "" {
		sourceName += ":" + target
	}
	cfg, err := json.Marshal(map[string]any{"scanner": scanner, "target": target, "rules_active": rulesActive})
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}
	if _, err := o.UpsertDiscoverySource(ctx, tenantID, store.DiscoverySource{
		ID: sourceID, Kind: "secret_scan", Name: sourceName, Config: cfg,
	}); err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}

	requestedBy := "api:secrets-scan"
	if actor, ok := events.ActorFromContext(ctx); ok && strings.TrimSpace(actor.Subject) != "" {
		requestedBy = actor.Subject
	}
	runID := uuid.NewString()
	payload, err := json.Marshal(projections.DiscoveryRunQueued{
		ID: runID, SourceID: sourceID, RequestedBy: requestedBy,
	})
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}
	ev, err := o.emit(ctx, projections.EventDiscoveryRunQueued, tenantID, payload)
	if err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}
	if err := o.StartDiscoveryRun(ctx, tenantID, runID); err != nil {
		return store.DiscoveryRun{}, 0, 0, err
	}

	recorded, rejected := 0, 0
	for _, f := range findings {
		f.Kind = strings.TrimSpace(f.Kind)
		f.Ref = strings.TrimSpace(f.Ref)
		if f.Kind == "" || f.Ref == "" {
			rejected++
			continue
		}
		if f.Provenance == "" {
			f.Provenance = scanner + ":" + f.Ref
		}
		f.RunID = runID
		f.SourceID = sourceID
		if _, err := o.RecordDiscoveryFinding(ctx, tenantID, f); errors.Is(err, ErrDiscoveryFindingInvalid) {
			rejected++ // one malformed finding must not hide the others
			continue
		} else if err != nil {
			return store.DiscoveryRun{}, recorded, rejected, err
		}
		recorded++
	}

	status := "succeeded"
	msg := ""
	if rejected > 0 {
		status = "partial"
		msg = "some secret-scan findings were rejected"
	}
	if recorded == 0 {
		status = "succeeded"
		msg = "secret scan completed with no findings"
	}
	if err := o.CompleteDiscoveryRun(ctx, tenantID, store.DiscoveryRun{
		ID: runID, Status: status, Targets: len(findings), Discovered: recorded, Rejected: rejected, Error: msg,
	}); err != nil {
		return store.DiscoveryRun{}, recorded, rejected, err
	}
	return store.DiscoveryRun{
		ID: runID, TenantID: tenantID, SourceID: sourceID, Status: status,
		RequestedBy: requestedBy, Targets: len(findings), Discovered: recorded,
		Rejected: rejected, Error: msg, CreatedAt: ev.Time,
	}, recorded, rejected, nil
}

// CompleteDiscoveryRun records terminal run counts. Status is usually
// "succeeded" or "failed"; partial scans use "partial".
func (o *Orchestrator) CompleteDiscoveryRun(ctx context.Context, tenantID string, in store.DiscoveryRun) error {
	return o.completeDiscoveryRun(ctx, tenantID, in, "", DiscoveryDiagnosticAuthority{})
}

// CompleteDiscoveryRunWithDiagnostics records approved configuration labels
// alongside the closed error classes used for provider and relay diagnostics.
func (o *Orchestrator) CompleteDiscoveryRunWithDiagnostics(ctx context.Context, tenantID string, in store.DiscoveryRun, authority DiscoveryDiagnosticAuthority) error {
	return o.completeDiscoveryRun(ctx, tenantID, in, "", authority)
}

// CompleteDiscoveryRunWithEventID is the receipt-bound terminal transition.
func (o *Orchestrator) CompleteDiscoveryRunWithEventID(ctx context.Context, tenantID, eventID string, in store.DiscoveryRun) error {
	return o.CompleteDiscoveryRunWithEventIDAndDiagnostics(ctx, tenantID, eventID, in, DiscoveryDiagnosticAuthority{})
}

// CompleteDiscoveryRunWithEventIDAndDiagnostics binds a terminal transition to
// its receipt event and renders only the diagnostic evidence the receiver owns.
func (o *Orchestrator) CompleteDiscoveryRunWithEventIDAndDiagnostics(ctx context.Context, tenantID, eventID string, in store.DiscoveryRun, authority DiscoveryDiagnosticAuthority) error {
	if strings.TrimSpace(eventID) == "" {
		return errors.New("orchestrator: discovery completion event id is required")
	}
	return o.completeDiscoveryRun(ctx, tenantID, in, eventID, authority)
}

func (o *Orchestrator) completeDiscoveryRun(ctx context.Context, tenantID string, in store.DiscoveryRun, eventID string, authority DiscoveryDiagnosticAuthority) error {
	in.TargetResults = append([]store.DiscoveryTargetResult(nil), in.TargetResults...)
	targetAuthority := authority
	targetAuthority.KubernetesNotDelivered = 0
	for i := range in.TargetResults {
		target := &in.TargetResults[i]
		targetAuthority.KubernetesNamespace = authority.KubernetesNamespaces[target.Target]
		targetAuthority.refusedOrigin = authority.RefusedOrigins[target.Target]
		target.Error = targetAuthority.classify(target.Error)
		target.Error = withProviderReason(target.Error, authority.ProviderReasons[target.Target])
	}
	in.Error = withArtifactCleanup(authority.runSummary(in.Error, in.TargetResults), authority.ArtifactCleanup)
	if err := validateDiscoveryTargetResults(in.TargetResults); err != nil {
		return err
	}
	targetResults := make([]projections.DiscoveryTargetResult, 0, len(in.TargetResults))
	for _, result := range in.TargetResults {
		targetResults = append(targetResults, projections.DiscoveryTargetResult{
			Kind: result.Kind, Target: result.Target, Status: result.Status,
			Cursor: result.Cursor, Error: result.Error,
		})
	}
	payload, err := json.Marshal(projections.DiscoveryRunCompleted{
		ID: in.ID, Status: in.Status, Targets: in.Targets, Discovered: in.Discovered,
		Failed: in.Failed, Rejected: in.Rejected, Blocked: in.Blocked, Error: in.Error,
		Segment: in.Segment, ExecutedByAgentID: in.ExecutedByAgentID,
		TargetResults: targetResults,
	})
	if err != nil {
		return err
	}
	_, err = o.emitDiscoveryDiagnosticEvent(ctx, events.Event{
		ID: eventID, Type: projections.EventDiscoveryRunCompleted, TenantID: tenantID,
		SchemaVersion: projections.DiscoveryDiagnosticsSchemaVersion, Data: payload,
	}, sameDiscoveryCompletion)
	if err != nil {
		return err
	}
	o.recordCertificatePresence(ctx, tenantID, in.ID)
	return nil
}

// Keep the elected privacy operation and active history generation stable
// across both canonical selection and the SQL commit. A projected diagnostic
// must never restore a value erased from the authoritative history.
func (o *Orchestrator) emitDiscoveryDiagnosticEvent(ctx context.Context, next events.Event, matches func(events.Event, events.Event) bool) (events.Event, error) {
	fenced, release, err := o.beginTenantCommand(ctx, next.TenantID)
	if err != nil {
		return events.Event{}, err
	}
	defer release()
	var canonical events.Event
	err = o.store.WithPrivacyHistoryProjection(fenced, next.TenantID, func(privacyCtx context.Context, tx pgx.Tx) error {
		return o.log.WithHistoryRead(privacyCtx, func(readCtx context.Context) error {
			// The append is bound to this transaction: the served log stages the
			// diagnostic's projection here, not on a second session.
			eventCtx, releaseEvent := o.store.BindTenantEventTx(readCtx, next.TenantID, tx)
			defer releaseEvent()
			found := false
			var err error
			if next.ID != "" {
				canonical, found, err = o.log.EventByID(readCtx, next.ID)
				if err != nil {
					return err
				}
			}
			if !found {
				canonical, err = o.log.Append(eventCtx, next)
				if err != nil {
					return err
				}
			}
			if canonical.TenantID != next.TenantID || canonical.Type != next.Type || canonical.SensitiveErased ||
				(next.ID != "" && (canonical.ID != next.ID || !matches(canonical, next))) {
				return fmt.Errorf("%w: canonical discovery diagnostic receipt differs", store.ErrIdempotencyConflict)
			}
			if found {
				applied, err := o.store.ProjectionAppliedEventReceiptTx(readCtx, tx,
					canonical.TenantID, canonical.ID, canonical.Sequence)
				if err != nil {
					return err
				}
				if applied {
					// The committed read model may already contain an authorized
					// history rewrite. Its receipt proves the original projection;
					// the canonical match above proves this exact retry.
					return o.store.SettleCommandProjectionTx(readCtx, tx, canonical.TenantID, canonical.ID)
				}
			}
			return o.proj.ApplyTx(readCtx, tx, canonical)
		})
	})
	if errors.Is(err, store.ErrPrivacyHistoryOperationActive) || errors.Is(err, store.ErrPrivacySubjectErasurePreparationActive) {
		err = DeferDelivery(err)
	}
	return canonical, err
}

func sameDiscoveryCompletion(retained, next events.Event) bool {
	if retained.SchemaVersion == next.SchemaVersion && bytes.Equal(retained.Data, next.Data) {
		return true
	}
	var prior, candidate projections.DiscoveryRunCompleted
	if json.Unmarshal(retained.Data, &prior) != nil || json.Unmarshal(next.Data, &candidate) != nil {
		return false
	}
	if retained.SchemaVersion == next.SchemaVersion {
		return sameErasedDiscoveryCompletion(retained.Data, prior, candidate)
	}
	if retained.SchemaVersion >= projections.DiscoveryDiagnosticsSchemaVersion {
		return false
	}
	// The old diagnostic text may differ from the new classifier's output.
	// Replay compares facts and retains the original event and audit bytes.
	prior.Error, candidate.Error = "", ""
	for i := range prior.TargetResults {
		prior.TargetResults[i].Error = ""
	}
	for i := range candidate.TargetResults {
		candidate.TargetResults[i].Error = ""
	}
	return reflect.DeepEqual(prior, candidate)
}

func sameErasedDiscoveryCompletion(data []byte, prior, candidate projections.DiscoveryRunCompleted) bool {
	var cleared struct {
		Error   *string `json:"error"`
		Targets []struct {
			Error *string `json:"error"`
		} `json:"target_results"`
	}
	if json.Unmarshal(data, &cleared) != nil || len(prior.TargetResults) != len(candidate.TargetResults) {
		return false
	}
	// The producer omits empty error fields. The history rewrite explicitly
	// clears the field and keeps its position, restoring all unrelated facts.
	matchedClear := false
	if cleared.Error != nil && *cleared.Error == "" {
		candidate.Error = ""
		matchedClear = true
	}
	for i, outcome := range cleared.Targets {
		if outcome.Error != nil && *outcome.Error == "" {
			candidate.TargetResults[i].Error = ""
			matchedClear = true
		}
	}
	return matchedClear && reflect.DeepEqual(prior, candidate)
}

func validateDiscoveryTargetResults(results []store.DiscoveryTargetResult) error {
	seen := make(map[string]struct{}, len(results))
	for _, result := range results {
		switch result.Kind {
		case "ct_log", "network", "ssh", "cloud_provider", "k8s_tls_auto_issuance", "filesystem":
		default:
			return fmt.Errorf("orchestrator: unsupported discovery target result kind %q", result.Kind)
		}
		target := strings.TrimSpace(result.Target)
		if target == "" {
			return errors.New("orchestrator: discovery target result target is required")
		}
		if target != result.Target {
			return errors.New("orchestrator: discovery target result target must be canonical")
		}
		if _, ok := seen[target]; ok {
			return fmt.Errorf("orchestrator: duplicate discovery target result %q", target)
		}
		seen[target] = struct{}{}
		switch result.Status {
		case "succeeded", "failed":
		case "blocked", "rejected":
			if result.Kind == "ct_log" {
				return fmt.Errorf("orchestrator: invalid discovery target result status %q", result.Status)
			}
		case "not_delivered":
			// A Kubernetes TLS resource the run found and could not deliver to
			// (B15-L1); the reason travels with it.
			if result.Kind != "k8s_tls_auto_issuance" || strings.TrimSpace(result.Error) == "" {
				return fmt.Errorf("orchestrator: invalid discovery target result status %q", result.Status)
			}
		case "delivery_queued", "delivered":
			// A Kubernetes TLS resource handed to its source's in-cluster agent
			// (B15-L1): queued until the agent reports, delivered once deployed.
			if result.Kind != "k8s_tls_auto_issuance" || strings.TrimSpace(result.Error) != "" {
				return fmt.Errorf("orchestrator: invalid discovery target result status %q", result.Status)
			}
		default:
			return fmt.Errorf("orchestrator: invalid discovery target result status %q", result.Status)
		}
		if result.Cursor < 0 {
			return errors.New("orchestrator: discovery target result cursor must be non-negative")
		}
		if result.Kind != "ct_log" && result.Cursor != 0 {
			return errors.New("orchestrator: only CT-log target results carry a cursor")
		}
		if result.Status == "succeeded" && result.Error != "" {
			return errors.New("orchestrator: successful discovery target result cannot carry an error")
		}
		if len(result.Error) > 1024 || !utf8.ValidString(result.Error) {
			return errors.New("orchestrator: discovery target result error must be valid UTF-8 and at most 1024 bytes")
		}
	}
	return nil
}

// emitPreparedExact verifies that duplicate suppression returned the same
// immutable meaning. Reusing a receipt key with changed report bytes fails
// closed instead of silently applying the earlier event.
// discoveryRunFinished reports whether the projection holds a run in a
// terminal status. A run it has not seen, or an id that names no run, is not
// finished.
func (o *Orchestrator) discoveryRunFinished(ctx context.Context, tenantID, runID string) (bool, error) {
	if _, err := uuid.Parse(runID); err != nil {
		return false, nil
	}
	run, err := o.store.GetDiscoveryRun(ctx, tenantID, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch run.Status {
	case "succeeded", "partial", "failed":
		return true, nil
	}
	return false, nil
}

func (o *Orchestrator) emitPreparedExact(ctx context.Context, next events.Event) (events.Event, error) {
	ev, err := o.emitPrepared(ctx, next)
	if err != nil {
		return events.Event{}, err
	}
	if ev.ID != next.ID || ev.Type != next.Type || ev.TenantID != next.TenantID ||
		// A retained event written by an older replica names its outbox row by the
		// raw ID; this replica names it by the tenant's reference. Same event (C0543).
		!projections.SameOutboxEventBytes(next.TenantID, ev.Data, next.Data, "outbox_id", "job_id") {
		return events.Event{}, fmt.Errorf("%w: canonical discovery receipt event differs", store.ErrIdempotencyConflict)
	}
	return ev, nil
}

// ownCertificateFileReason says why a scan of a host's files leaves a file of trstctl's own alone.
const ownCertificateFileReason = "trstctl issued this certificate and installed it in this file."

// claimOwnCertificateFile claims what an agent's inventory shows of trstctl's own, so that it is no
// stranger on the host: the certificate file that trstctl's own agent wrote at that very path, and
// a certificate of the tenant's own CA hierarchy, which any chain file or trust store may hold.
// Without the claim each renewal would come back as something new that nobody manages. The
// same certificate in another file is not claimed, and what a person decided about the finding
// stays. authorities is read once for a whole inventory.
func (o *Orchestrator) claimOwnCertificateFile(ctx context.Context, tenantID, agentID, sourceKind string, finding store.DiscoveryFinding, authorities func() (map[string]bool, error)) error {
	if finding.Kind != "x509_certificate" && finding.Kind != "trust-store" {
		return nil
	}
	current, err := o.store.GetDiscoveryFinding(ctx, tenantID, finding.ID)
	if err != nil || (current.TriageStatus != "" && current.TriageStatus != string(discovery.TriageUnmanaged)) {
		return err
	}
	var identity *string
	reason := ""
	if sourceKind == "filesystem" {
		identityID, err := o.store.OwnCertificateFileIdentity(ctx, tenantID, agentID, finding.Fingerprint, finding.Ref)
		if err != nil {
			return err
		}
		if identityID != "" {
			identity, reason = &identityID, ownCertificateFileReason
		}
	}
	if reason == "" {
		own, err := authorities()
		if err != nil {
			return err
		}
		if !own[strings.ToLower(finding.Fingerprint)] {
			return nil
		}
		reason = discovery.OwnAuthorityReason
	}
	actor := events.ContextWithActor(ctx, events.Actor{Subject: "agent:" + agentID})
	_, err = o.ClaimDiscoveryFinding(actor, tenantID, finding.ID, identity, reason, nil)
	return err
}

// DeleteDiscoverySource records that a source is out of use, and whether what it found
// stays.
func (o *Orchestrator) DeleteDiscoverySource(ctx context.Context, tenantID string, deleted projections.DiscoverySourceDeleted) error {
	data, err := json.Marshal(deleted)
	if err != nil {
		return err
	}
	_, err = o.emitPrepared(ctx, events.Event{ID: DiscoveryRelayEventID(tenantID, deleted.ID, "source-deleted"),
		Type: projections.EventDiscoverySourceDeleted, TenantID: tenantID, Data: data})
	return err
}
