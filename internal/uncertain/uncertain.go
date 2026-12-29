// SPDX-License-Identifier: BUSL-1.1

// Package uncertain is the tenant-facing side of uncertain deliveries: the
// listing of outbox rows whose outcome is unknown and the governed operator
// release that clears them. It shows a tenant only its own masked references
// and never a deployment-wide row ID. The API and the provider lane share it,
// so both apply the same approval rule and the same guards.
package uncertain

import (
	"context"
	"errors"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// ErrNotFound means no blocking delivery has that reference in this tenant.
var ErrNotFound = errors.New("uncertain: no uncertain delivery with that reference")

// ErrBadCursor means a cursor this route did not return for this tenant.
var ErrBadCursor = errors.New("uncertain: cursor is not one this route returned")

// Acknowledgment is the sentence a release request must repeat.
const Acknowledgment = projections.UncertainDeliveryAcknowledgment

const cursorEndpoint = "uncertain-deliveries"

// View is one blocking delivery as the tenant sees it.
type View struct {
	Ref                     int64     `json:"ref"`
	Destination             string    `json:"destination"`
	Purpose                 string    `json:"purpose"`
	State                   string    `json:"state"`
	Attempts                int       `json:"attempts"`
	UnresolvedMarkers       int       `json:"unresolved_markers"`
	UnresolvedAgentAttempts int       `json:"unresolved_agent_attempts"`
	Unresolved              int       `json:"unresolved"`
	OldestAt                time.Time `json:"oldest_at"`
	AgeSeconds              int64     `json:"age_seconds"`
	BlocksOffboarding       bool      `json:"blocks_offboarding"`
	BlocksRestore           bool      `json:"blocks_restore"`
	Releasable              bool      `json:"releasable"`
	NotReleasableBecause    string    `json:"not_releasable_because,omitempty"`
	// Release is the caller's own open release request for what the row holds
	// now, if there is one.
	Release *PendingRelease `json:"release,omitempty"`
}

// PendingRelease is a release that was requested and not yet completed.
type PendingRelease struct {
	ApprovalRequestID string `json:"approval_request_id"`
	// Approved says that nothing is missing but the requester completing it.
	Approved bool `json:"approved"`
}

// Page is one page of the listing.
type Page struct {
	Items      []View `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// ViewOf renders one row for its tenant.
func ViewOf(tenantID string, u store.UncertainDelivery) View {
	refusal := u.ReleaseRefusal()
	age := u.Now.Sub(u.OldestAt())
	if age < 0 {
		age = 0
	}
	return View{
		Ref: tenantview.MaskID(tenantID, tenantview.OutboxID, u.RowID), Destination: u.Destination,
		Purpose: store.UncertainDeliveryPurpose(u.Destination, u.Payload), State: u.Status, Attempts: u.Attempts,
		UnresolvedMarkers: len(u.Markers), UnresolvedAgentAttempts: len(u.UnresolvedAttempts), Unresolved: u.Unresolved(),
		OldestAt: u.OldestAt().UTC(), AgeSeconds: int64(age / time.Second),
		BlocksOffboarding: u.Blocks(), BlocksRestore: u.Blocks(),
		Releasable: refusal == "", NotReleasableBecause: refusal,
	}
}

// Service lists and releases a tenant's uncertain deliveries.
type Service struct{ orch *orchestrator.Orchestrator }

// New returns a service over the orchestrator.
func New(orch *orchestrator.Orchestrator) *Service { return &Service{orch: orch} }

// List returns one page, oldest first, behind a sealed cursor.
// caller is the signed-in person, or empty for a lane that shows no requests.
func (s *Service) List(ctx context.Context, tenantID, caller, cursor string, limit int) (Page, error) {
	var after int64
	if cursor != "" {
		n, ok := tenantview.OpenCursor(tenantID, cursorEndpoint, cursor)
		if !ok || n > 1<<62 {
			return Page{}, ErrBadCursor
		}
		after = int64(n) // #nosec G115 -- bounded above (CWE-190)
	}
	rows, err := s.orch.ListUncertainDeliveries(ctx, tenantID, after, limit+1)
	if err != nil {
		return Page{}, err
	}
	var requests map[string]store.OperationApprovalRequest
	if caller != "" {
		if requests, err = s.orch.OpenReleaseRequests(ctx, tenantID, caller); err != nil {
			return Page{}, err
		}
	}
	page := Page{Items: []View{}}
	for i, row := range rows {
		if i == limit {
			page.NextCursor = tenantview.SealCursor(tenantID, cursorEndpoint, uint64(rows[i-1].RowID)) // #nosec G115 -- a row ID is positive (CWE-190)
			break
		}
		view := ViewOf(tenantID, row)
		if request, ok := requests[orchestrator.OpenReleaseRequestKey(tenantID, row)]; ok {
			view.Release = &PendingRelease{ApprovalRequestID: request.ID, Approved: request.Status == store.ApprovalStatusApproved}
		}
		page.Items = append(page.Items, view)
	}
	return page, nil
}

// ReleaseInput is a release request.
type ReleaseInput struct {
	Reason            string
	Acknowledge       string
	ApprovalRequestID string
}

// ReleaseResult is either the approval request now awaiting review
// (State "pending_approval") or the recorded release (State "released").
type ReleaseResult struct {
	State             string    `json:"state"`
	Ref               int64     `json:"ref"`
	Destination       string    `json:"destination"`
	ApprovalRequestID string    `json:"approval_request_id"`
	IntentDigest      string    `json:"intent_digest"`
	ApprovalStatus    string    `json:"approval_status"`
	RequiredApprovals int       `json:"required_approvals"`
	ApprovalCount     int       `json:"approval_count"`
	ExpiresAt         time.Time `json:"expires_at"`
	ReleasedMarkers   int       `json:"released_markers"`
	AbandonedAttempts []int     `json:"abandoned_agent_attempts"`
	ReleasedBy        string    `json:"released_by,omitempty"`
	Approvers         []string  `json:"approvers,omitempty"`
	SoleOperator      bool      `json:"sole_operator"`
	ReleasedAt        time.Time `json:"released_at,omitzero"`
	Next              string    `json:"next"`
}

// Release opens the governed request or, when named, executes an approved one.
func (s *Service) Release(ctx context.Context, tenantID, requester, ref string, in ReleaseInput) (ReleaseResult, error) {
	shown, err := strconv.ParseInt(ref, 10, 64)
	if err != nil {
		return ReleaseResult{}, ErrNotFound
	}
	row, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, shown)
	if !ok || row <= 0 {
		return ReleaseResult{}, ErrNotFound
	}
	out, err := s.orch.ReleaseUncertainDelivery(ctx, tenantID, orchestrator.UncertainReleaseCommand{
		RowID: row, Requester: requester, Reason: in.Reason, Acknowledge: in.Acknowledge, ApprovalRequestID: in.ApprovalRequestID,
	})
	if errors.Is(err, store.ErrUncertainDeliveryNotFound) {
		return ReleaseResult{}, ErrNotFound
	}
	if err != nil {
		return ReleaseResult{}, err
	}
	res := ReleaseResult{
		Ref: shown, ApprovalRequestID: out.Approval.ID, IntentDigest: out.Approval.IntentDigest,
		ApprovalStatus: out.Approval.Status, RequiredApprovals: out.Approval.RequiredApprovals,
		ApprovalCount: out.Approval.ApprovalCount, ExpiresAt: out.Approval.ExpiresAt.UTC(), AbandonedAttempts: []int{},
	}
	if out.Released {
		res.State, res.Destination = "released", out.Release.Destination
		res.ReleasedMarkers, res.ReleasedBy = len(out.Release.Markers), out.Release.ReleasedBy
		res.AbandonedAttempts = append([]int{}, out.Release.Attempts...)
		res.Approvers, res.SoleOperator, res.ReleasedAt = out.Release.Approvers, out.Release.SoleOperator, out.Release.ReleasedAt.UTC()
		res.Next = "Released. The tenant can now be suspended, erased or restored in place if nothing else blocks it."
		return res, nil
	}
	res.State, res.Destination = "pending_approval", out.Row.Destination
	res.ReleasedMarkers, res.AbandonedAttempts = len(out.Row.Markers), append([]int{}, out.Row.UnresolvedAttempts...)
	res.Next = "Another administrator approves approval request " + out.Approval.ID + " (a tenant with one operator and single-operator mode on approves its own request with the single-operator mark); then repeat this release naming approval_request_id."
	return res, nil
}
