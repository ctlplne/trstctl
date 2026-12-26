// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

// CertificateRecoveryEventsVisited is how many certificate-metadata events
// past the recovery checkpoints this orchestrator's recording scans have read.
func (o *Orchestrator) CertificateRecoveryEventsVisited() uint64 {
	return o.certificateRecoveryVisited.Load()
}

// CertificateHistoryEventsReverified is how many already-verified history
// events the rotating re-verification has checked again.
func (o *Orchestrator) CertificateHistoryEventsReverified() uint64 {
	return o.certificateHistoryReverified.Load()
}

// RecordCertificateEvent preserves an issuer's existing stable event identity
// while using the same append-order fence, immutable binding and recovery path
// as ordinary certificate recording. Callers must supply a complete public fact.
func (o *Orchestrator) RecordCertificateEvent(ctx context.Context, event events.Event) error {
	if event.ID == "" || event.Type != projections.EventCertificateRecorded {
		return errors.New("orchestrator: a stable certificate recording event is required")
	}
	_, err := o.emitCertificateRecording(ctx, event)
	return err
}

func (o *Orchestrator) emitCertificateRecording(ctx context.Context, next events.Event) (events.Event, error) {
	return o.appendCertificateRecording(ctx, next, false)
}

// A host observation may introduce a missing fingerprint. Test this under the
// same lock as issuance, after recovering any append whose SQL commit failed.
func (o *Orchestrator) appendCertificateRecording(ctx context.Context, next events.Event, onlyIfMissing bool) (events.Event, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, next.TenantID)
	if admissionErr != nil {
		return events.Event{}, admissionErr
	}
	defer releaseTenant()

	material, recording, err := projections.CertificateRecordingMaterial(next)
	if err != nil {
		return events.Event{}, err
	}
	if !recording {
		return events.Event{}, errors.New("orchestrator: expected certificate recording")
	}
	var result events.Event
	err = o.store.WithPrivacyRecoveryBarrier(ctx, next.TenantID, "certificate recording recovery", func(readCtx context.Context) error {
		return o.store.WithTenantEvent(readCtx, next.TenantID, func(readCtx context.Context, tx pgx.Tx) error {
			// It reads the log several times before it appends; one history read wall
			// covers them all.
			return o.log.WithHistoryRead(readCtx, func(readCtx context.Context) error {
				start, err := o.store.StartCertificateRecordingTx(readCtx, tx, next.TenantID, material.Fingerprint)
				if err != nil {
					return err
				}
				retained, found, recovered, err := o.catchUpCertificateRecordingTx(readCtx, tx, next.TenantID, start, next.ID, 0)
				if err != nil {
					return err
				}
				if onlyIfMissing {
					head, err := o.store.CertificateRecordingHeadTx(readCtx, tx, next.TenantID, material.Fingerprint)
					if err != nil {
						return err
					}
					if head.Exists {
						return nil
					}
				}
				if !start.Head.Exists && !recovered && !found {
					readCtx = o.store.WithNewCertificateRecording(readCtx, tx, next.TenantID, material.Fingerprint)
				}
				if err := o.store.ValidateCertificateIssuanceBindingTx(readCtx, tx, next.TenantID, material); err != nil {
					return err
				}
				if found {
					version := next.SchemaVersion
					if version == 0 {
						version = events.DefaultSchemaVersion
					}
					if retained.Type != next.Type || !sameCertificateRecordingTenant(retained.TenantID, next.TenantID) ||
						retained.SchemaVersion != version || !bytes.Equal(retained.Data, next.Data) {
						return fmt.Errorf("%w: retained certificate command differs", store.ErrIdempotencyConflict)
					}
					result = retained
					return o.proj.ApplyTx(readCtx, tx, retained)
				}
				recorded, err := o.guardCertificateRecordingAppendTx(readCtx, tx, next.TenantID, material)
				if err != nil {
					return err
				}
				if !recorded {
					if err := o.admitNewCertificateTx(readCtx, tx, next, material); err != nil {
						return err
					}
				}
				result, err = o.log.Append(readCtx, next)
				if err != nil {
					return err
				}
				return o.proj.ApplyTx(readCtx, tx, result)
			})
		})
	})
	return result, err
}

// The tenant metadata fence covers every certificate, not only this fingerprint.
// A previous append for another leaf may have won while its SQL transaction lost.
// Recover those recordings before advancing the shared metadata watermark; the
// next boot must still be able to replay every retained event in source order.
// The log cut is finite; caller cancellation and deadlines remain active.
//
// start is what the caller read under its locks. A span of 0 reads to the log head;
// otherwise at most that many source positions are verified. The result is the retained
// event with eventID, if there is one, and whether a recording had to be recovered.
func (o *Orchestrator) catchUpCertificateRecordingTx(ctx context.Context, tx pgx.Tx, tenantID string,
	start store.CertificateRecordingStart, eventID string, span uint64,
) (retained events.Event, found, recovered bool, err error) {
	fail := func(err error) (events.Event, bool, bool, error) { return events.Event{}, false, false, err }
	head := start.Head
	if head.Exists && head.Sequence == 0 {
		return fail(store.ErrCertificateRecordingRebuildRequired)
	}
	through, err := o.log.LastSequence(ctx)
	if err != nil {
		return fail(err)
	}
	if head.Sequence > through {
		return fail(errors.New("orchestrator: certificate recording cursor is beyond retained log head"))
	}
	lifetimeFloor, err := o.certificateRecordingLifetimeFloor(ctx, tenantID, start, through)
	if err != nil {
		return fail(err)
	}
	// The scan reads the history past the tenant's recovery checkpoint (A266):
	// every metadata event at or below it had an exact receipt when an earlier
	// scan under this same fence verified it, and a receipt changed since then
	// moves the start back to it (the 0436 trigger), so a corrupted or
	// rewritten receipt anywhere is still found before the next append. The
	// history the scan skips is re-verified a page at a time below. Starting
	// after the recorded leaf's own head instead meant a new leaf (head 0)
	// re-read the tenant's whole history, so an import grew quadratically.
	state := start.Recovery
	if state.Through > through {
		return fail(errors.New("orchestrator: certificate recording recovery checkpoint is beyond retained log head"))
	}
	verified := state.Through
	if state.RecheckFrom > 0 && state.RecheckFrom-1 < verified {
		verified = state.RecheckFrom - 1
	}
	from := max(lifetimeFloor, verified) + 1
	if from == 0 {
		return fail(errors.New("orchestrator: certificate recording cursor overflow"))
	}
	if span > 0 && through >= from && through-from >= span {
		through = from + span - 1
	}
	page := make([]events.Event, 0, store.CertificateMetadataReceiptBatchLimit)
	pageBytes := 0
	visited := uint64(0)
	flush := func() error {
		done, err := o.store.CertificateMetadataEventsAppliedTx(ctx, tx, tenantID, page)
		if err != nil {
			return err
		}
		for i, e := range page {
			if done[i] {
				continue
			}
			_, recording, err := projections.CertificateRecordingMaterial(e)
			if err != nil {
				return err
			}
			if !recording {
				return fmt.Errorf("%w: pending metadata event %d must project in order before a new recording", store.ErrCertificateRecordingRebuildRequired, e.Sequence)
			}
			if err := o.proj.ApplyTx(ctx, tx, e); err != nil {
				return err
			}
			recovered = true
		}
		clear(page)
		page, pageBytes = page[:0], 0
		return nil
	}
	visit := func(e events.Event) error {
		if !sameCertificateRecordingTenant(e.TenantID, tenantID) {
			return nil
		}
		dependent, err := projections.CertificateMetadataEvent(e)
		if err != nil {
			return err
		}
		if !dependent {
			return nil
		}
		visited++
		// Match ApplyTx: admit the schema, then verify the whole immutable
		// envelope against its completion receipt before decoding certificate
		// material again. Only an exact receipt can skip domain decoding;
		// flush still decodes every unapplied recording before projection.
		// Keep transport and memory bounded without replacing source history
		// with a maximum SQL sequence. Large envelopes get their own page.
		const maxPageBytes = 1 << 20
		if len(page) > 0 && pageBytes+len(e.Data) > maxPageBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		page = append(page, e)
		pageBytes += len(e.Data)
		if len(page) == cap(page) || pageBytes >= maxPageBytes {
			return flush()
		}
		return nil
	}
	if eventID != "" {
		// The durable identity projection covers the retained source, including
		// an older command before the metadata cursor. Never accept a command
		// appended after this transaction's frozen source cut; retry with a new
		// cut instead of mixing a newer identity with an older metadata view.
		retained, found, err = o.log.EventByID(ctx, eventID)
		if err != nil {
			return fail(err)
		}
		if found && retained.Sequence > through {
			return fail(errors.New("orchestrator: certificate recording identity advanced past the frozen source cut; retry"))
		}
	}
	// The tenant index visits only this tenant's metadata dependencies, so a
	// tenant that records rarely does not step over what all others appended
	// since. The source cut and privacy barrier still fence recovery against a
	// rewrite.
	err = o.log.ReplayTenantTailThrough(ctx, tenantID, from, through,
		projections.CertificateMetadataEventTypes(), visit)
	if err != nil {
		return fail(err)
	}
	if err := flush(); err != nil {
		return fail(err)
	}
	o.certificateRecoveryVisited.Add(visited)
	cursor := state.Cursor
	if o.certificateHistoryReverifyDue(tenantID, time.Now()) {
		if cursor, err = o.reverifyCertificateHistoryPageTx(ctx, tx, tenantID, state.Cursor, lifetimeFloor, from-1); err != nil {
			return fail(err)
		}
	}
	// Every metadata event through the cut now has an exact receipt in this
	// transaction: the next scan starts after it.
	if err := o.store.SaveCertificateRecordingRecoveryStateTx(ctx, tx, tenantID, through, cursor); err != nil {
		return fail(err)
	}
	if found && retained.Sequence <= lifetimeFloor {
		return fail(fmt.Errorf("%w: certificate command belongs to an earlier tenant registration", store.ErrIdempotencyConflict))
	}
	return retained, found, recovered, nil
}

// errHistoryPageFull stops a re-verification page's replay once it is full.
var errHistoryPageFull = errors.New("orchestrator: certificate history page full")

// certificateHistoryReverifyPage is how many already-verified history events
// one recording checks again. Each costs a retained-event read, so the page
// is what a recording pays for continuous re-verification: on the A266
// harness 16 recorded an import at 123 rows/s against 91 for a full receipt
// batch of 128. A receipt changed through SQL is rechecked at the next
// recording whatever the page (the 0436 trigger); the page sets how many
// recordings a pass over the whole history takes, n/16.
const certificateHistoryReverifyPage = 16

// certificateHistoryReverifyEvery is how often a tenant's recordings on this replica check
// a page. Recordings that follow each other faster, as in a rollout or an import, share
// one: the check runs all the time either way, and none of them waits for more than one.
const certificateHistoryReverifyEvery = time.Second

func (o *Orchestrator) certificateHistoryReverifyDue(tenantID string, now time.Time) bool {
	o.certificateReverifyMu.Lock()
	defer o.certificateReverifyMu.Unlock()
	if last, ok := o.certificateReverifiedAt[tenantID]; ok && now.Sub(last) < o.certificateReverifyEvery {
		return false
	}
	if o.certificateReverifiedAt == nil {
		o.certificateReverifiedAt = make(map[string]time.Time)
	}
	o.certificateReverifiedAt[tenantID] = now
	return true
}

// reverifyCertificateHistoryPageTx re-checks one page (certificateHistoryReverifyPage
// events) of the metadata history
// a recovery scan skipped, (floor, end], resuming at cursor and wrapping
// round, so every receipt below the checkpoint is checked again continuously
// at a constant cost per recording. Each event must carry its exact receipt:
// a mismatch is an idempotency conflict and a missing one requires the
// ordered rebuild, since the history was verified complete. It returns where
// the next page starts.
func (o *Orchestrator) reverifyCertificateHistoryPageTx(ctx context.Context, tx pgx.Tx, tenantID string, cursor, floor, end uint64) (uint64, error) {
	if end <= floor {
		return floor + 1, nil
	}
	start := cursor
	if start <= floor || start > end {
		start = floor + 1
	}
	page := make([]events.Event, 0, certificateHistoryReverifyPage)
	pageBytes := 0
	err := o.log.ReplayTenantTailThrough(ctx, tenantID, start, end, projections.CertificateMetadataEventTypes(), func(e events.Event) error {
		if !sameCertificateRecordingTenant(e.TenantID, tenantID) {
			return nil
		}
		dependent, err := projections.CertificateMetadataEvent(e)
		if err != nil || !dependent {
			return err
		}
		const maxPageBytes = 1 << 20
		if len(page) > 0 && pageBytes+len(e.Data) > maxPageBytes {
			return errHistoryPageFull
		}
		page = append(page, e)
		pageBytes += len(e.Data)
		if len(page) == cap(page) || pageBytes >= maxPageBytes {
			return errHistoryPageFull
		}
		return nil
	})
	if err != nil && !errors.Is(err, errHistoryPageFull) {
		return 0, err
	}
	full := errors.Is(err, errHistoryPageFull)
	done, err := o.store.CertificateMetadataEventsAppliedTx(ctx, tx, tenantID, page)
	if err != nil {
		return 0, err
	}
	for i, e := range page {
		if !done[i] {
			return 0, fmt.Errorf("%w: certificate metadata event %d below the recovery checkpoint has no completion receipt", store.ErrCertificateRecordingRebuildRequired, e.Sequence)
		}
	}
	o.certificateHistoryReverified.Add(uint64(len(page)))
	if !full || len(page) == 0 {
		return floor + 1, nil
	}
	next := page[len(page)-1].Sequence + 1
	if next > end {
		next = floor + 1
	}
	return next, nil
}

// The caller already holds the certificate relation/metadata fence. Offboard
// must acquire that same fence before erasing the tenant; registration cannot
// replace an existing row. Read without a row/lifecycle lock: taking either here
// would invert offboard's lifecycle -> certificate order. The privacy barrier
// outside the transaction keeps the retained history generation fixed.
func (o *Orchestrator) certificateRecordingLifetimeFloor(ctx context.Context, tenantID string, start store.CertificateRecordingStart, through uint64) (uint64, error) {
	registration, name := start.Registration, start.TenantName
	if !start.Registered {
		return 0, fmt.Errorf("%w: certificate recording requires a live tenant", store.ErrCertificateRecordingRebuildRequired)
	}
	if registration < 0 {
		return 0, fmt.Errorf("%w: tenant registration is outside retained history", store.ErrCertificateRecordingRebuildRequired)
	}
	registrationSequence := uint64(registration)
	if registrationSequence > through {
		return 0, fmt.Errorf("%w: tenant registration is outside retained history", store.ErrCertificateRecordingRebuildRequired)
	}
	if registrationSequence > 0 {
		event, found, err := o.log.EventAtSequence(ctx, registrationSequence)
		if err != nil {
			return 0, err
		}
		if !found || event.Type != projections.EventTenantRegistered || !sameCertificateRecordingTenant(event.TenantID, tenantID) ||
			projections.ValidateSchemaVersion(event) != nil || validateTenantRegistrationPayload(event.Data, name) != nil {
			return 0, fmt.Errorf("%w: tenant registration has no matching retained envelope", store.ErrCertificateRecordingRebuildRequired)
		}
		if isDurableTenantRegistrationIdentity(event.ID) {
			return registrationSequence, nil
		}
	}
	// Legacy tenant.registered events also represented renames. Their latest
	// row sequence is not necessarily the beginning of a customer lifetime, so
	// retain same-lifetime recovery and locate the last explicit erase instead.
	// A zero-sequence SQL bootstrap is supported only without retained erasure.
	var floor uint64
	err := o.log.ReplayTypesThrough(ctx, 1, through,
		[]string{projections.EventTenantOffboarded}, func(event events.Event) error {
			if !sameCertificateRecordingTenant(event.TenantID, tenantID) || event.Type != projections.EventTenantOffboarded {
				return nil
			}
			if err := projections.ValidateSchemaVersion(event); err != nil {
				return err
			}
			if registrationSequence == 0 || event.Sequence >= registrationSequence {
				return fmt.Errorf("%w: retained offboard has no later live registration", store.ErrCertificateRecordingRebuildRequired)
			}
			floor = event.Sequence
			return nil
		})
	return floor, err
}

// SQL tenant keys are UUIDs. Recovery must compare the same UUID domain as the
// transaction lock, including an older event that used uppercase UUID spelling.
func sameCertificateRecordingTenant(left, right string) bool {
	a, err := uuid.Parse(left)
	if err != nil {
		return false
	}
	b, err := uuid.Parse(right)
	return err == nil && a == b
}

// Check and lock metadata before the irreversible append as well as before its
// projection. The actual retained head is a bound, never a guessed next sequence.
// A concurrent later writer can cause a conservative refusal; retry reads a new
// head. Unknown provenance requires explicit rebuild, with no new event appended.
//
// recorded says whether the leaf is already in the inventory.
func (o *Orchestrator) guardCertificateRecordingAppendTx(ctx context.Context, tx pgx.Tx, tenantID string, material store.Certificate) (recorded bool, err error) {
	through, err := o.log.LastSequence(ctx)
	if err != nil {
		return false, err
	}
	// A first recording may be the first event after tenant bootstrap. Zero
	// still goes through the metadata fence: unknown writes and SQL state
	// ahead of the retained source are rejected before any append.
	return o.store.GuardCertificateRecordingTx(ctx, tx, tenantID, material.Fingerprint, material.ReplacesID, through)
}

// admitNewCertificateTx applies the tenant's cap on current certificates
// (C0206) at the one place every certificate is recorded, whichever door it
// came through: the API, ACME, EST, SCEP, CMP, an agent, an import or a
// discovery. The caller holds the tenant's certificate metadata lock, which
// serializes recordings in the tenant, so the count read here cannot be
// overtaken by another recording before this one commits.
//
// Only a certificate that adds to the current stock is checked. A certificate
// already in the inventory (the caller has looked), an expired one and a rotation
// successor add nothing. A renewal always passes (owner decision 2026-12-05): a certificate
// for an identity the tenant already holds a current certificate for is
// admitted even at the cap, because refusing it would turn a storage limit
// into an outage.
func (o *Orchestrator) admitNewCertificateTx(ctx context.Context, tx pgx.Tx, next events.Event, material store.Certificate) error {
	if next.Type != projections.EventCertificateRecorded || material.ReplacesID != nil {
		return nil
	}
	now := time.Now().UTC()
	if material.NotAfter != nil && !material.NotAfter.After(now) {
		return nil
	}
	quotaErr := usage.AllowCreate(ctx, next.TenantID, usage.MeterCertificatesCurrent)
	if quotaErr == nil || !errors.Is(quotaErr, usage.ErrQuotaExhausted) {
		return quotaErr
	}
	var identity struct {
		Subject string   `json:"subject"`
		SANs    []string `json:"sans"`
	}
	if err := json.Unmarshal(next.Data, &identity); err != nil {
		return quotaErr
	}
	renewal, err := o.store.CurrentCertificateForIdentityExistsTx(ctx, tx, next.TenantID, identity.Subject, identity.SANs, now)
	if err != nil {
		return err
	}
	if renewal {
		return nil
	}
	return quotaErr
}

// certificateRecoveryPointSpan bounds how much of the log one transaction of
// AdvanceCertificateRecoveryPoint verifies while it holds the tenant's fence.
const certificateRecoveryPointSpan = 20_000

// AdvanceCertificateRecoveryPoint moves the tenant's verified point towards the
// log head by at most one span, as a recording does. A tenant whose certificate
// events come from paths that do not record (a private CA's leaves) would
// otherwise leave every lookup reading an ever longer tail.
func (o *Orchestrator) AdvanceCertificateRecoveryPoint(ctx context.Context, tenantID string) error {
	ctx, releaseTenant, err := o.beginTenantCommand(ctx, tenantID)
	if err != nil {
		return err
	}
	defer releaseTenant()
	return o.store.WithPrivacyRecoveryBarrier(ctx, tenantID, "certificate recovery point", func(readCtx context.Context) error {
		return o.store.WithTenantEvent(readCtx, tenantID, func(readCtx context.Context, tx pgx.Tx) error {
			return o.log.WithHistoryRead(readCtx, func(readCtx context.Context) error {
				// No leaf is being recorded; the lock order is that of a recording.
				start, err := o.store.StartCertificateRecordingTx(readCtx, tx, tenantID, "recovery-point")
				if err != nil {
					return err
				}
				_, _, _, err = o.catchUpCertificateRecordingTx(readCtx, tx, tenantID, start, "", certificateRecoveryPointSpan)
				return err
			})
		})
	})
}
