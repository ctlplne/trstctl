// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ExternalRevocationResultID binds one result to the retained batch and leaf.
func ExternalRevocationResultID(tenantID string, command store.ExternalCertificateRevocation) string {
	return "certificate.external-revoked:" + crypto.SHA256Hex([]byte(tenantID+"\x00"+command.EventID+"\x00"+command.CertificateID))
}

// RecordExternalRevocation records when the worker received confirmation.
// The retained batch names the authorizing operator. The result names the
// worker, and never puts an external serial into a platform CA ledger.
func (o *Orchestrator) RecordExternalRevocation(ctx context.Context, tenantID string, command store.ExternalCertificateRevocation) error {
	if command.CertificateID == "" || command.EventID == "" || command.ExternalCAID == "" ||
		command.Serial == "" || command.Fingerprint == "" ||
		!crypto.IsValidRevocationReason(command.Reason) || command.Reason == "removeFromCRL" {
		return store.ErrIdempotencyConflict
	}
	resultID := ExternalRevocationResultID(tenantID, command)
	now := time.Now().UTC().Truncate(time.Microsecond)
	receipt := events.Event{
		ID: resultID, Type: projections.EventCertificateRevoked, TenantID: tenantID, Time: now,
		Actor: &events.Actor{Subject: "trstctl:external-revocation-worker", Roles: []string{"worker"}},
	}
	payload := projections.CertificateRevoked{
		Fingerprint: command.Fingerprint, Serial: command.Serial, Reason: command.Reason,
		ReasonCode: crypto.CRLReasonCode(crypto.RevocationReason(command.Reason)), RevokedAt: now,
	}
	prior, found, err := o.log.EventByID(ctx, resultID)
	if err != nil {
		return err
	}
	if found {
		if prior.TenantID != tenantID || prior.Type != receipt.Type {
			return store.ErrIdempotencyConflict
		}
		// Older workers left revoked_at empty. The projector uses envelope time
		// for those rows. A retry must preserve their original bytes and actor.
		receipt.Time, receipt.Actor = prior.Time, prior.Actor
		payload.RevokedAt = prior.Time
		var previous projections.CertificateRevoked
		if json.Unmarshal(prior.Data, &previous) != nil {
			return store.ErrIdempotencyConflict
		}
		if previous.RevokedAt.IsZero() {
			payload.RevokedAt = time.Time{}
		}
	}
	receipt.Data, err = json.Marshal(payload)
	if err != nil {
		return err
	}
	if found && !bytes.Equal(receipt.Data, prior.Data) {
		return store.ErrIdempotencyConflict
	}
	_, err = o.emitPreparedExact(ctx, receipt)
	return err
}
