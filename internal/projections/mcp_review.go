// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventMCPToolAuthorized spends the permission to dispatch one exact request.
// It does not claim that the underlying operation succeeded. The route and
// its own events remain responsible for that outcome.
const EventMCPToolAuthorized = "mcp.tool.authorized"

// MCPToolAuthorized references the immutable approval. Never copy the tool's
// parameters, request body, secrets or HTTP credentials to the event log.
type MCPToolAuthorized struct {
	RequestID    string `json:"request_id"`
	IntentDigest string `json:"intent_digest"`
}

func (m MCPToolAuthorized) EventID(tenantID string) string {
	return crypto.UUIDv5OID([]byte("mcp-tool-authorization\x00" + tenantID + "\x00" + m.RequestID + "\x00" + m.IntentDigest))
}

func (p *Projector) applyMCPToolAuthorizedTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var m MCPToolAuthorized
	if err := decode(e, &m); err != nil {
		return err
	}
	if !canonicalUUID(m.RequestID) || m.IntentDigest == "" || e.ID != m.EventID(e.TenantID) || e.Actor == nil || e.Actor.Subject == "" {
		return store.ErrApprovalDigestMismatch
	}
	r, err := p.store.GetOperationApprovalForUpdateTx(ctx, tx, e.TenantID, m.RequestID)
	if err != nil {
		return err
	}
	if r.ResourceKind != store.MCPApprovalKind || r.Action != store.MCPApprovalAction || r.IntentDigest != m.IntentDigest || r.RequiredApprovals < 1 {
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
