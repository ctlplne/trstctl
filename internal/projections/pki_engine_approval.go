// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventPKIEngineRequestAuthorized spends the approval of one certificate request
// to the secret store's PKI engine. The certificate has its own record.
const EventPKIEngineRequestAuthorized = "pki.engine.request_authorized"

// PKIEngineRequestAuthorized references the immutable approval.
type PKIEngineRequestAuthorized struct {
	RequestID    string `json:"request_id"`
	IntentDigest string `json:"intent_digest"`
}

// EventID is one per approved request, so an approval is spent once.
func (p PKIEngineRequestAuthorized) EventID(tenantID string) string {
	return crypto.UUIDv5OID([]byte("pki-engine-request\x00" + tenantID + "\x00" + p.RequestID + "\x00" + p.IntentDigest))
}

func (p *Projector) applyPKIEngineRequestAuthorizedTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var fact PKIEngineRequestAuthorized
	if err := decode(e, &fact); err != nil {
		return err
	}
	if !canonicalUUID(fact.RequestID) || fact.IntentDigest == "" || e.ID != fact.EventID(e.TenantID) || e.Actor == nil || e.Actor.Subject == "" {
		return store.ErrApprovalDigestMismatch
	}
	r, err := p.store.GetOperationApprovalForUpdateTx(ctx, tx, e.TenantID, fact.RequestID)
	if err != nil {
		return err
	}
	if r.ResourceKind != store.PKIEngineApprovalKind || r.IntentDigest != fact.IntentDigest || r.RequiredApprovals < 1 {
		return store.ErrApprovalDigestMismatch
	}
	if err := validateApprovalActor(e, r.Requester); err != nil {
		return err
	}
	use, err := store.OperationApprovalUseFromRequest(r)
	if err != nil {
		return err
	}
	return p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, use, e.ID, e.Time)
}
