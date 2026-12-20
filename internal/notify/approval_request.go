// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

const ApprovalRequestPrefix = "approval-request:"
const ApprovalInactive = "notification_approval_inactive"

type inactiveApproval struct{}

func (inactiveApproval) Error() string {
	return "This approval request is no longer actionable. Check the current decision in Approvals."
}
func (inactiveApproval) SafeDeliveryClass() string { return ApprovalInactive }

var ErrApprovalInactive = inactiveApproval{}

// ApprovalLink identifies the exact decision that caused an approval alert.
// A matching human-readable name alone must never authorize delivery.
type ApprovalLink struct {
	ID                      string
	tenant, subject, digest string
}

func (link ApprovalLink) Matches(req store.OperationApprovalRequest) bool {
	return link.ID != "" && link.ID == req.ID && link.tenant == req.TenantID &&
		link.subject == req.ResourceID && link.digest == req.IntentDigest
}

// ParseApprovalLink returns an empty link for other kinds of alert, including
// emergency access reviews that also use the approval channel.
func ParseApprovalLink(tenant, key string, payload []byte) (ApprovalLink, error) {
	var a Alert
	if json.Unmarshal(payload, &a) != nil {
		return ApprovalLink{}, ErrApprovalInactive
	}
	id, linked := strings.CutPrefix(key, ApprovalRequestPrefix)
	if !linked && a.Kind != KindApprovalRequest {
		return ApprovalLink{}, nil
	}
	parsed, err := uuid.Parse(id)
	if !linked || err != nil || parsed.String() != id || parsed == uuid.Nil || a.Kind != KindApprovalRequest ||
		tenant == "" || a.TenantID != tenant || a.OperationID != "approval-"+id || a.Subject == "" || a.RequestBinding == "" {
		return ApprovalLink{}, ErrApprovalInactive
	}
	return ApprovalLink{ID: id, tenant: tenant, subject: a.Subject, digest: a.RequestBinding}, nil
}

// CheckApprovalRequest rechecks each attempt before contacting any receiver.
// A manual retry holds the decision row through command publication. Dispatch
// takes a fresh snapshot without holding a transaction over external I/O.
func CheckApprovalRequest(ctx context.Context, st *store.Store, tx pgx.Tx, tenant, key string, payload []byte) error {
	link, err := ParseApprovalLink(tenant, key, payload)
	if err != nil || link.ID == "" {
		return err
	}
	if st == nil {
		return errors.New("approval store unavailable")
	}
	var req store.OperationApprovalRequest
	if tx == nil {
		req, err = st.GetOperationApproval(ctx, tenant, link.ID)
	} else {
		req, err = st.GetOperationApprovalForUpdateTx(ctx, tx, tenant, link.ID)
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !link.Matches(req) || req.Status != store.ApprovalStatusPending || !time.Now().Before(req.ExpiresAt) {
		return ErrApprovalInactive
	}
	return nil
}
