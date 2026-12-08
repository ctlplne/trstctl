// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// EventProjectionTenantQuarantineResolved is the audited operator decision that
// ends one projection quarantine. It names the exact failed event; the event's
// actor is the operator. Replay never projects it into a tenant table: every
// replay skips the named event, and an atomic rebuild from the start of history
// also clears the durable marker once the tenant's other events are projected.
const EventProjectionTenantQuarantineResolved = "projection.tenant_quarantine.resolved"

// ProjectionTenantQuarantineResolvedSchemaVersion is the envelope version that
// names the failed event by its deployment-wide stream sequence.
const ProjectionTenantQuarantineResolvedSchemaVersion = 1

// ProjectionTenantQuarantineResolvedRefSchemaVersion names the failed event by
// the tenant's keyed reference instead (C0543, M0067): the sequence counts every
// tenant's events and the resolution is readable by the tenant. Version 1 stays
// readable for retained history.
const ProjectionTenantQuarantineResolvedRefSchemaVersion = 2

// QuarantineDispositionSkipEvent accepts the loss of the one named event. It is
// the only disposition: the event log is immutable, so recovery cannot repair
// or replace the event it could not project.
const QuarantineDispositionSkipEvent = "skip_event"

// ProjectionTenantQuarantineResolved carries bounded fixed fields only.
type ProjectionTenantQuarantineResolved struct {
	// FailedRef is the tenant's keyed reference for the failed event's stream
	// sequence (version 2), or the raw sequence (version 1). Resolve it with
	// SequenceAt; DecodeProjectionTenantQuarantineResolved does.
	FailedRef   uint64 `json:"failed_sequence"`
	ReasonCode  string `json:"reason_code"`
	Disposition string `json:"disposition"`
	// Reference is an optional change-record identifier (letters, digits,
	// '.', '_', '-', at most 64 bytes). It is not free text.
	Reference string `json:"reference,omitempty"`
}

func init() {
	knownSchemaVersions[EventProjectionTenantQuarantineResolved] = map[int]bool{
		ProjectionTenantQuarantineResolvedSchemaVersion:    true,
		ProjectionTenantQuarantineResolvedRefSchemaVersion: true,
	}
	for _, version := range []int{ProjectionTenantQuarantineResolvedSchemaVersion,
		ProjectionTenantQuarantineResolvedRefSchemaVersion} {
		if err := events.RegisterPrivacyEventPolicy(EventProjectionTenantQuarantineResolved,
			version, events.PrivacyEventPolicy{
				Rules: []events.PrivacyFieldRule{
					{Path: "/failed_sequence", Mode: events.PrivacyFieldOpaqueExact},
					{Path: "/reason_code", Mode: events.PrivacyFieldOpaqueExact},
					{Path: "/disposition", Mode: events.PrivacyFieldOpaqueExact},
					{Path: "/reference", Mode: events.PrivacyFieldOpaqueExact},
				},
				PayloadShape: events.PrivacyPayloadShapeOf[ProjectionTenantQuarantineResolved](),
			}); err != nil {
			panic(err)
		}
	}
}

// ErrQuarantineResolutionInvalid marks a resolution that does not name a
// well-formed quarantine coordinate.
var ErrQuarantineResolutionInvalid = errors.New("projections: quarantine resolution is invalid")

// QuarantineResolutionRecord is a well-formed resolution with the failed event's
// raw stream sequence resolved from either schema version.
type QuarantineResolutionRecord struct {
	FailedSequence uint64
	ReasonCode     string
	Disposition    string
	Reference      string
}

// NewProjectionTenantQuarantineResolved builds the resolution event for the
// tenant's current marker coordinate. The failed event is named by the
// tenant's reference, never by the raw sequence.
func NewProjectionTenantQuarantineResolved(tenantID string, failedSequence uint64, reasonCode, reference string) (events.Event, error) {
	payload := ProjectionTenantQuarantineResolved{
		FailedRef: EventSequenceRef(tenantID, failedSequence), ReasonCode: reasonCode,
		Disposition: QuarantineDispositionSkipEvent, Reference: reference,
	}
	if uuid.Validate(tenantID) != nil || !validQuarantineResolution(payload) {
		return events.Event{}, ErrQuarantineResolutionInvalid
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return events.Event{}, err
	}
	return events.Event{Type: EventProjectionTenantQuarantineResolved, TenantID: tenantID,
		SchemaVersion: ProjectionTenantQuarantineResolvedRefSchemaVersion, Data: data}, nil
}

// DecodeProjectionTenantQuarantineResolved returns a well-formed resolution
// event with the failed sequence resolved to the raw stream position, from
// either schema version. A value of the wrong shape for its version, or one
// this deployment did not make for the tenant, is invalid.
func DecodeProjectionTenantQuarantineResolved(e events.Event) (QuarantineResolutionRecord, error) {
	var payload ProjectionTenantQuarantineResolved
	if e.Type != EventProjectionTenantQuarantineResolved || uuid.Validate(e.TenantID) != nil {
		return QuarantineResolutionRecord{}, ErrQuarantineResolutionInvalid
	}
	if v := schemaVersionOf(e); v != ProjectionTenantQuarantineResolvedSchemaVersion &&
		v != ProjectionTenantQuarantineResolvedRefSchemaVersion {
		return QuarantineResolutionRecord{}, ErrQuarantineResolutionInvalid
	}
	if err := json.Unmarshal(e.Data, &payload); err != nil || !validQuarantineResolution(payload) {
		return QuarantineResolutionRecord{}, ErrQuarantineResolutionInvalid
	}
	raw, ok := SequenceAt(e.TenantID, e.Type, schemaVersionOf(e), payload.FailedRef)
	if !ok {
		return QuarantineResolutionRecord{}, ErrQuarantineResolutionInvalid
	}
	return QuarantineResolutionRecord{FailedSequence: raw, ReasonCode: payload.ReasonCode,
		Disposition: payload.Disposition, Reference: payload.Reference}, nil
}

func validQuarantineResolution(p ProjectionTenantQuarantineResolved) bool {
	if p.FailedRef == 0 || p.Disposition != QuarantineDispositionSkipEvent ||
		p.ReasonCode == "" || len(p.ReasonCode) > 64 || len(p.Reference) > 64 {
		return false
	}
	for _, text := range []string{p.ReasonCode, p.Reference} {
		for i := 0; i < len(text); i++ {
			c := text[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
				return false
			}
		}
	}
	return true
}

// loadResolutions reads every resolution through the replay cut. The typed
// replay uses the retained subject index, so it costs a few reads however long
// the history is.
func (q *tenantPoisonQuarantine) loadResolutions(ctx context.Context, log *events.Log, through uint64) error {
	if q == nil || log == nil || through == 0 {
		return nil
	}
	err := log.ReplayTypesThrough(ctx, 1, through, []string{EventProjectionTenantQuarantineResolved},
		func(e events.Event) error {
			q.observeResolution(e)
			return nil
		})
	if err != nil {
		return fmt.Errorf("projections: read quarantine resolutions: %w", err)
	}
	return nil
}

// observeResolution records a well-formed resolution. A malformed one resolves
// nothing; the tenant stays quarantined.
func (q *tenantPoisonQuarantine) observeResolution(e events.Event) {
	payload, err := DecodeProjectionTenantQuarantineResolved(e)
	if err != nil || (e.Sequence != 0 && payload.FailedSequence >= e.Sequence) {
		return
	}
	if q.resolved == nil {
		q.resolved = make(map[string]map[uint64]bool)
	}
	if q.resolved[e.TenantID] == nil {
		q.resolved[e.TenantID] = make(map[uint64]bool)
	}
	q.resolved[e.TenantID][payload.FailedSequence] = true
}

// resolutionSkips reports events replay never projects: a resolution itself,
// and the exact event a resolution names.
func (q *tenantPoisonQuarantine) resolutionSkips(e events.Event) bool {
	if e.Type == EventProjectionTenantQuarantineResolved {
		q.observeResolution(e)
		return true
	}
	return e.Sequence != 0 && q.resolved[e.TenantID][e.Sequence] &&
		!isKeyStateMutationEventType(e.Type)
}

// durablyQuarantined reads the tenant's marker. A rebuild from the start of
// history (clearResolved) treats a marker whose failed event is resolved as
// absent and deletes it in the rebuild transaction, so the marker and the
// re-derived tenant rows commit together.
func (q *tenantPoisonQuarantine) durablyQuarantined(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	if !q.clearResolved || len(q.resolved[tenantID]) == 0 {
		if tx == nil {
			return q.store.ProjectionTenantQuarantined(ctx, tenantID)
		}
		return q.store.ProjectionTenantQuarantinedTx(ctx, tx, tenantID)
	}
	if tx == nil {
		if q.cleared[tenantID] {
			return false, nil
		}
		seq, _, found, err := q.store.ProjectionTenantQuarantineMarker(ctx, tenantID)
		if err != nil || !found {
			return false, err
		}
		if !q.resolved[tenantID][seq] {
			return true, nil
		}
		q.markCleared(tenantID)
		return false, nil
	}
	seq, _, found, err := q.store.ProjectionTenantQuarantineMarkerTx(ctx, tx, tenantID)
	if err != nil || !found {
		return false, err
	}
	if !q.resolved[tenantID][seq] {
		return true, nil
	}
	if err := q.store.DeleteProjectionTenantQuarantineTx(ctx, tx, tenantID); err != nil {
		return false, err
	}
	q.markCleared(tenantID)
	return false, nil
}

func (q *tenantPoisonQuarantine) markCleared(tenantID string) {
	if q.cleared == nil {
		q.cleared = make(map[string]bool)
	}
	q.cleared[tenantID] = true
}
