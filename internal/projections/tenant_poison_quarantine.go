// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/risk"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/delegation"
)

// QuarantineUnknownSchema is the reason of an organization that stopped at a record of
// a version that the program did not know: a newer program wrote it.
const QuarantineUnknownSchema = "unknown_core_schema"

// tenantPoisonQuarantine caches positive durable lookups during an ordered
// replay. A healthy answer is checked again on the next event, because a peer
// projector may quarantine that tenant between events. Known deterministic
// text, identity, data, and range failures are quarantined;
// transport, custody, and unknown projection errors still stop replay.
type tenantPoisonQuarantine struct {
	store                    *store.Store
	known                    map[string]bool
	lastAppliedEventSequence uint64
	// resolved holds audited resolutions by tenant and failed sequence. rejudge is
	// set only by a rebuild from the start of history, which removes every marker
	// in its transaction and records again the ones that are still true. found
	// holds those that its checks before the transaction came upon.
	resolved          map[string]map[uint64]bool
	rejudge           bool
	found             []store.ProjectionTenantQuarantine
	resolutionsLoaded bool
	// remember is how long a replay of the whole history reuses what the
	// database said about a tenant, instead of asking again for every event.
	remember time.Duration
	healthy  map[string]healthyTenant
}

// healthyTenant is what the database said, at asked, about a tenant that is not
// quarantined: a committed offboard erased its rows for every event before
// erasedBefore, or that is zero.
type healthyTenant struct {
	asked        time.Time
	erasedBefore uint64
}

// extensionReplayRecheck bounds how long the replay that rebuilds the in-memory
// projections at start-up keeps a healthy answer. It asked three questions about
// every event there is, so a restart took longer the longer the history was. A
// peer's quarantine is seen this much later at most, as if it had come after the
// events in between.
const extensionReplayRecheck = 50 * time.Millisecond

// remembered returns a healthy answer that may still be used.
func (q *tenantPoisonQuarantine) remembered(tx pgx.Tx, tenantID string) (healthyTenant, bool) {
	answer, ok := q.healthy[tenantID]
	return answer, ok && tx == nil && q.remember > 0 && time.Since(answer.asked) < q.remember
}

// ErrTenantProjectionData marks a deterministic tenant read-model rejection.
// Projection adapters may wrap it only after they establish that a failure is
// caused by the event or tenant state, rather than key custody or availability.
var ErrTenantProjectionData = errors.New("projections: tenant event data cannot be projected")

func newTenantPoisonQuarantine(st *store.Store) *tenantPoisonQuarantine {
	return &tenantPoisonQuarantine{store: st, known: make(map[string]bool)}
}

func (q *tenantPoisonQuarantine) skip(ctx context.Context, e events.Event) (bool, error) {
	return q.skipWithReplayTx(ctx, e, nil)
}

func (q *tenantPoisonQuarantine) skipForExtensions(ctx context.Context, e events.Event) (bool, error) {
	skip, err := q.skip(ctx, e)
	if err == nil && q.lastAppliedEventSequence == e.Sequence && e.Sequence != 0 {
		return false, nil
	}
	return skip, err
}

func (q *tenantPoisonQuarantine) skipWithReplayTx(ctx context.Context, e events.Event, tx pgx.Tx) (bool, error) {
	q.lastAppliedEventSequence = 0
	// Historical Provider audit has a textual pre-UUID partition. It is not a
	// customer tenant and must keep its existing replay path. There is no
	// tenant-scoped quarantine row to write for this legacy scope.
	if events.IsLegacyProviderGlobalAudit(e) {
		return false, events.ValidateEventText(e)
	}
	if q.resolutionSkips(e) {
		return true, nil
	}
	quarantined, seen := q.known[e.TenantID]
	answer, remembered := q.remembered(tx, e.TenantID)
	if !seen && !remembered {
		answer = healthyTenant{asked: time.Now()}
		var err error
		quarantined, err = q.durablyQuarantined(ctx, tx, e.TenantID)
		if err != nil {
			return false, err
		}
		if quarantined {
			q.known[e.TenantID] = true
		}
	}
	if quarantined {
		// A tenant's served read model is unavailable, but erasure, key
		// destruction, and other custody changes still need replay. If one
		// cannot be projected safely, stop instead of pretending it ran.
		if isKeyStateMutationEventType(e.Type) {
			if err := events.ValidateEventText(e); err != nil {
				return false, err
			}
			if e.Type == EventTenantOffboarded {
				// OffboardTenant deletes the durable marker. A later registration
				// of the same UUID must query it again rather than inherit this
				// replay worker's positive cache from the prior lifecycle.
				delete(q.known, e.TenantID)
				delete(q.healthy, e.TenantID)
			}
			return false, nil
		}
		return true, nil
	}
	textErr := events.ValidateEventText(e)
	if textErr == nil {
		if err := ValidateSchemaVersion(e); err != nil {
			if !errors.Is(err, ErrUnknownSchemaVersion) || !tenantCoreProjectionCandidate(e) {
				return false, err
			}
			if err := q.record(ctx, tx, e.TenantID, e.Sequence, QuarantineUnknownSchema); err != nil {
				return false, err
			}
			q.known[e.TenantID] = true
			return true, nil
		}
		if nativeFailureReceiptVersion(e) && (e.Type == EventWindowsLocalAccountScanFailed ||
			e.Type == EventServiceDependentScanFailed) &&
			ValidateNativeAgentReceipt(e.Type, e.Data) != nil {
			if err := q.record(ctx, tx, e.TenantID, e.Sequence, "native_failure_receipt_invalid"); err != nil {
				return false, err
			}
			q.known[e.TenantID] = true
			return true, nil
		}
		if e.Type == EventAgentHeartbeat && schemaVersionOf(e) <= AgentHeartbeatRelayEgressSchemaVersion {
			var heartbeat AgentHeartbeat
			if err := json.Unmarshal(e.Data, &heartbeat); err == nil &&
				ValidateAgentHeartbeat(schemaVersionOf(e), e.TenantID, heartbeat) != nil {
				if err := q.record(ctx, tx, e.TenantID, e.Sequence, "agent_heartbeat_invalid"); err != nil {
					return false, err
				}
				q.known[e.TenantID] = true
				return true, nil
			}
		}
		if e.Type == EventDiscoveryFindingRecorded && schemaVersionOf(e) <= DiscoveryAttackPathFindingSchemaVersion {
			var finding DiscoveryAttackPathFindingRecorded
			if err := json.Unmarshal(e.Data, &finding); err == nil {
				metadata := bytes.TrimSpace(finding.Metadata)
				// This is a replay-only guard for an old natural key that cannot
				// fit PostgreSQL's btree entry. Admission uses tighter per-field
				// limits. Do not quarantine already accepted historical metadata
				// merely because it exceeds today's admission policy.
				if len(finding.Kind)+len(finding.Ref)+len(finding.Fingerprint) > 2300 ||
					(len(metadata) > 0 && metadata[0] != '{' && string(metadata) != "null" &&
						(risk.DiscoveryUrgency(finding.RiskScore) != "" ||
							(finding.Kind == "ssh_key" && finding.Fingerprint != ""))) {
					if err := q.record(ctx, tx, e.TenantID, e.Sequence, "discovery_finding_unprojectable"); err != nil {
						return false, err
					}
					q.known[e.TenantID] = true
					return true, nil
				}
			}
		}
		if tx == nil && e.Type != EventTenantOffboarded && uuid.Validate(e.TenantID) == nil {
			// A protected offboard can commit inline ahead of this replay. Its
			// exact pending destruction row proves all earlier tenant rows and
			// effects were erased in that commit. Reapplying them would create
			// residue that the offboard's strict retry must refuse. The offboard
			// itself still runs and verifies the sole pending row and no residue.
			if !remembered {
				var err error
				if answer.erasedBefore, err = q.store.PendingEventKeyDestructionSequence(ctx, e.TenantID); err != nil {
					return false, err
				}
				if q.healthy == nil {
					q.healthy = make(map[string]healthyTenant)
				}
				q.healthy[e.TenantID] = answer
			}
			if answer.erasedBefore > e.Sequence {
				return true, nil
			}
		}
		if e.Type == succession.TypeDelegationApplied {
			if e.SchemaVersion > succession.DelegationAppliedSchemaV1 {
				return false, nil // a future envelope belongs to its versioned projector
			}
			var payload succession.DelegationAppliedV1
			if err := json.Unmarshal(e.Data, &payload); err == nil && payload.TenantID == e.TenantID {
				var receipt delegation.Receipt
				if json.Unmarshal(payload.ReceiptJSON, &receipt) == nil && receipt.TenantID == e.TenantID &&
					receipt.OperationID != "" && receipt.ScopeID != "" && receipt.ScopeID != receipt.ParentScopeID &&
					(receipt.Kind == "scope" || receipt.Kind == "floor") &&
					receipt.AppliedFloor == receipt.EpochFloor && receipt.AppliedFloor > delegation.MaxEpochFloor && receipt.Verify() == nil {
					if err := q.record(ctx, tx, e.TenantID, e.Sequence, "pcas_delegation_floor_out_of_range"); err != nil {
						return false, err
					}
					q.known[e.TenantID] = true
					return true, nil
				}
			}
			return false, nil
		}
		if e.Type != EventSecretSyncWorkloadIdentityUpserted {
			return false, nil
		}
		var source SecretSyncWorkloadIdentitySourceUpserted
		if err := json.Unmarshal(e.Data, &source); err != nil || source.ID == "" || source.Provider == "" || source.TargetID == "" {
			// Leave malformed payloads to the normal schema projector. Only an
			// exact occupied target is a known, tenant-confined failure.
			return false, nil
		}
		var owner string
		var err error
		if tx == nil {
			owner, err = q.store.SecretSyncWorkloadIdentitySourceTargetOwner(ctx, e.TenantID, source.Provider, source.TargetID)
		} else {
			owner, err = q.store.SecretSyncWorkloadIdentitySourceTargetOwnerTx(ctx, tx, e.TenantID, source.Provider, source.TargetID)
		}
		if err != nil || owner == "" || owner == source.ID {
			return false, err
		}
		var applied bool
		if tx == nil {
			applied, err = q.store.ProjectionAppliedEventReceipt(ctx, e.TenantID, e.ID, e.Sequence)
		} else {
			applied, err = q.store.ProjectionAppliedEventReceiptTx(ctx, tx, e.TenantID, e.ID, e.Sequence)
		}
		if err != nil {
			return false, err
		}
		if applied {
			// This exact core event committed before the target changed. Its
			// extension projections still receive the replayed envelope.
			q.lastAppliedEventSequence = e.Sequence
			return true, nil
		}
		if err := q.record(ctx, tx, e.TenantID, e.Sequence, "workload_source_target_conflict"); err != nil {
			return false, err
		}
		q.known[e.TenantID] = true
		return true, nil
	}
	if isKeyStateMutationEventType(e.Type) {
		return false, fmt.Errorf("projections: key-state event %d cannot be quarantined: %w", e.Sequence, textErr)
	}
	reasonCode := ""
	switch {
	case errors.Is(textErr, inputtext.ErrNUL):
		reasonCode = "nul_text"
	case errors.Is(textErr, inputtext.ErrInvalidUTF8):
		reasonCode = "invalid_utf8"
	case errors.Is(textErr, inputtext.ErrInvalidUnicodeEscape):
		reasonCode = "json_unicode_escape"
	case errors.Is(textErr, inputtext.ErrJSONNumberRange):
		reasonCode = "json_number_range"
	default:
		return false, textErr
	}
	if err := q.record(ctx, tx, e.TenantID, e.Sequence, reasonCode); err != nil {
		return false, err
	}
	q.known[e.TenantID] = true
	return true, nil
}

func (q *tenantPoisonQuarantine) record(ctx context.Context, tx pgx.Tx, tenantID string, seq uint64, reasonCode string) error {
	if tx != nil {
		return q.store.RecordProjectionTenantQuarantineTx(ctx, tx, tenantID, seq, reasonCode)
	}
	if q.rejudge {
		q.found = append(q.found, store.ProjectionTenantQuarantine{TenantID: tenantID, FailedSequence: seq, ReasonCode: reasonCode})
		return nil
	}
	return q.store.RecordProjectionTenantQuarantine(ctx, tenantID, seq, reasonCode)
}

// confineApplyFailure records a deterministic read-model rejection under the
// event's tenant. Transport, datastore availability, and key-custody failures
// still stop replay so they cannot be mistaken for tenant data errors.
func (q *tenantPoisonQuarantine) confineApplyFailure(ctx context.Context, tx pgx.Tx, e events.Event, applyErr error) (bool, error) {
	if !tenantConfinedApplyFailure(e, applyErr) {
		return false, nil
	}
	reason := "projection_rejected"
	if errors.Is(applyErr, eventspec.ErrUnknownSchemaVersion) {
		// An attached family (agent delegation, succession) decoded a known type
		// at a schema version this build does not know. Same cause and same
		// confinement as an unknown core schema.
		reason = QuarantineUnknownSchema
	}
	if err := q.record(ctx, tx, e.TenantID, e.Sequence, reason); err != nil {
		return false, err
	}
	q.known[e.TenantID] = true
	return true, nil
}

func tenantConfinedApplyFailure(e events.Event, applyErr error) bool {
	var networkErr net.Error
	if isKeyStateMutationEventType(e.Type) || events.IsLegacyProviderGlobalAudit(e) ||
		uuid.Validate(e.TenantID) != nil || e.Sequence == 0 ||
		errors.Is(applyErr, context.Canceled) || errors.Is(applyErr, context.DeadlineExceeded) ||
		errors.Is(applyErr, io.EOF) || errors.Is(applyErr, io.ErrUnexpectedEOF) ||
		errors.Is(applyErr, pgx.ErrTxClosed) || errors.As(applyErr, &networkErr) ||
		errors.Is(applyErr, store.ErrDatastoreBusy) ||
		errors.Is(applyErr, store.ErrRestoreInProgress) ||
		errors.Is(applyErr, store.ErrRestoreActivityUnresolved) ||
		errors.Is(applyErr, store.ErrRestoreAdmissionLost) ||
		errors.Is(applyErr, store.ErrKeyStateOwnerUnavailable) ||
		errors.Is(applyErr, ErrCanonicalEventRequired) {
		return false
	}
	var pgErr *pgconn.PgError
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	projectableDataError := errors.As(applyErr, &typeErr) || errors.As(applyErr, &syntaxErr) ||
		errors.Is(applyErr, store.ErrNotificationRoutingIdentityConflict) ||
		errors.Is(applyErr, ErrTenantProjectionData) ||
		errors.Is(applyErr, eventspec.ErrUnknownSchemaVersion)
	if errors.As(applyErr, &pgErr) {
		// Data exceptions and integrity constraints are stable for the same
		// event and read-model state. Connection, resource, and transaction
		// failures remain retryable and must stop the ordered replay.
		projectableDataError = len(pgErr.Code) >= 2 && (pgErr.Code[:2] == "22" || pgErr.Code[:2] == "23")
	}
	return projectableDataError
}

func (q *tenantPoisonQuarantine) apply(ctx context.Context, e events.Event, step func() error) error {
	return q.finishApply(ctx, e, step())
}

func (q *tenantPoisonQuarantine) finishApply(ctx context.Context, e events.Event, applyErr error) error {
	if applyErr == nil {
		return nil
	}
	confined, err := q.confineApplyFailure(ctx, nil, e, applyErr)
	if err != nil {
		return errors.Join(applyErr, err)
	}
	if confined {
		return nil
	}
	return applyErr
}

// nativeFailureReceiptVersion reports whether e carries a version of a native
// failure receipt this binary writes: version 1, or the version that names the
// job by reference (C0543).
func nativeFailureReceiptVersion(e events.Event) bool {
	if e.SchemaVersion == 1 {
		return true
	}
	if refVersion, ok := OutboxRefVersionOf(e.Type); ok && e.SchemaVersion == refVersion {
		return e.Type == EventWindowsLocalAccountScanFailed || e.Type == EventServiceDependentScanFailed
	}
	return false
}
