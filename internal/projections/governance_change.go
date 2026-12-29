// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventGovernanceChangeAuthorized records that somebody was about to change how the tenant is
// governed: why, what would change and, where a second person decides, the approval it spends.
// It does not claim that the change succeeded; the change records itself.
const EventGovernanceChangeAuthorized = "governance.change.authorized"

// GovernanceChangeAuthorized is that record.
type GovernanceChangeAuthorized struct {
	Change     string   `json:"change"`
	ResourceID string   `json:"resource_id"`
	Reason     string   `json:"reason,omitempty"`
	Statement  []string `json:"statement"`
	// CommandDigest names the command, so that its retry is not a second change.
	CommandDigest string `json:"command_digest"`
	RequestID     string `json:"request_id,omitempty"`
	IntentDigest  string `json:"intent_digest,omitempty"`
}

// EventID is one per approval, and one per command where no approval is needed.
func (c GovernanceChangeAuthorized) EventID(tenantID string) string {
	spent := c.RequestID
	if spent == "" {
		spent = c.CommandDigest
	}
	return crypto.UUIDv5OID([]byte("governance-change\x00" + tenantID + "\x00" + c.Change + "\x00" + spent))
}

func (p *Projector) applyGovernanceChangeAuthorizedTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var c GovernanceChangeAuthorized
	if err := decode(e, &c); err != nil {
		return err
	}
	if c.RequestID == "" {
		return nil
	}
	if !canonicalUUID(c.RequestID) || e.ID != c.EventID(e.TenantID) || e.Actor == nil {
		return store.ErrApprovalDigestMismatch
	}
	r, err := p.store.GetOperationApprovalForUpdateTx(ctx, tx, e.TenantID, c.RequestID)
	if err != nil {
		return err
	}
	if r.IntentDigest != c.IntentDigest {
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
