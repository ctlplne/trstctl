// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// RecordCertificateReprotectionCutover appends one first-writer event after a
// signed, verified host receipt. The projector applies its certificate and
// identity changes atomically. A retry after a lost response reuses the exact
// event, including its original timestamp and payload.
func (o *Orchestrator) RecordCertificateReprotectionCutover(ctx context.Context,
	tenantID string, cut store.CertificateReprotectionCutover) error {
	if o == nil || o.store == nil || o.log == nil || tenantID == "" || cut.IdentityID == "" || cut.JobID == "" {
		return store.ErrCertificateReprotectionConflict
	}
	// The receipt ID's shape decides the event's schema version (C0543): a new
	// cutover names its job by the tenant's reference and is written at
	// CertificateReprotectionCutoverRefSchemaVersion. A cutover whose ID is
	// the legacy shape (work that began before the change) keeps schema 1.
	version := certificateReprotectionCutoverVersion(cut)
	if err := store.ValidateCertificateReprotectionCutoverAt(tenantID, version, cut); err != nil {
		return err
	}
	raw, err := json.Marshal(cut)
	if err != nil {
		return err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("ca-reprotection-cutover\x00"+tenantID+"\x00"+cut.JobID)).String()
	return o.store.WithIdentityIssuanceFence(ctx, tenantID, cut.IdentityID, func(fenced context.Context) error {
		next := events.Event{ID: id, TenantID: tenantID, Type: projections.EventCertificateReprotectionCutover,
			SchemaVersion: version, Data: raw}
		matches := func(ev events.Event) bool {
			if ev.ID != id || ev.TenantID != tenantID || ev.Type != next.Type ||
				(ev.SchemaVersion != version && ev.SchemaVersion != 1) {
				return false
			}
			return sameCertificateReprotectionObservation(tenantID, ev.SchemaVersion, ev.Data, cut, version)
		}
		prior, found, err := o.log.EventByID(fenced, id)
		if err != nil {
			return err
		}
		if found {
			if !matches(prior) {
				return fmt.Errorf("%w: retained CA re-protection cutover differs from signed receipt", store.ErrCertificateReprotectionConflict)
			}
			// The protected log binds the original producer bytes. Replay the
			// first signed observation through ordinary command admission.
			next.SchemaVersion, next.Data = prior.SchemaVersion, prior.Data
		}
		ev, err := o.emitPrepared(fenced, next)
		if err != nil {
			return err
		}
		if !matches(ev) {
			return fmt.Errorf("%w: retained CA re-protection cutover differs from signed receipt", store.ErrCertificateReprotectionConflict)
		}
		return nil
	})
}

// certificateReprotectionCutoverVersion is the event schema version a cutover
// is written at, decided by the shape of its receipt ID.
func certificateReprotectionCutoverVersion(cut store.CertificateReprotectionCutover) int {
	if _, ref := store.AgentJobReceiptShape(cut.ReceiptID); ref {
		return store.CertificateReprotectionCutoverRefSchemaVersion
	}
	return 1
}

// A retry can carry a fresh agent signature and timestamp after a lost
// response. The signed observation, job attempt and every cutover binding must
// still be identical; the source event keeps its first verified signature.
//
// A retained event of the legacy shape (schema 1) is the first writer for work
// that began before the upgrade; a retry of it in the new shape is the same
// cutover, not a second one. The two receipt IDs are compared by the job and
// attempt they resolve to, and both are bound to the signed statement.
func sameCertificateReprotectionObservation(tenantID string, priorVersion int, priorRaw []byte, next store.CertificateReprotectionCutover, nextVersion int) bool {
	var prior store.CertificateReprotectionCutover
	if json.Unmarshal(priorRaw, &prior) != nil ||
		store.ValidateCertificateReprotectionCutoverAt(tenantID, priorVersion, prior) != nil ||
		store.ValidateCertificateReprotectionCutoverAt(tenantID, nextVersion, next) != nil ||
		!store.SameAgentJobReceiptObservation(prior.ReceiptStatement, next.ReceiptStatement) {
		return false
	}
	priorJob, priorAttempt, priorOK := store.AgentJobReceiptSignedJob(tenantID, prior.ReceiptID)
	nextJob, nextAttempt, nextOK := store.AgentJobReceiptSignedJob(tenantID, next.ReceiptID)
	if !priorOK || !nextOK || priorJob != nextJob || priorAttempt != nextAttempt {
		return false
	}
	prior.ReceiptID, next.ReceiptID = "", ""
	prior.ReceiptStatement, next.ReceiptStatement = "", ""
	prior.ReceiptSignature, next.ReceiptSignature = "", ""
	prior.ReceiptSignerFingerprint, next.ReceiptSignerFingerprint = "", ""
	return reflect.DeepEqual(prior, next)
}
