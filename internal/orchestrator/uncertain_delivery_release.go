// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// Errors an uncertain-delivery release can refuse with.
var (
	// ErrUncertainDeliveryLive means the row may still have live work behind it.
	ErrUncertainDeliveryLive = errors.New("orchestrator: this delivery may still be running")
	// ErrUncertainDeliveryChanged means the row's markers or unresolved attempts
	// differ from what the approval was bound to; a fresh review is required.
	ErrUncertainDeliveryChanged = errors.New("orchestrator: the unresolved markers changed since the release was requested; request a fresh review")
	// ErrUncertainDeliveryNotAcknowledged means the acknowledgment sentence is missing.
	ErrUncertainDeliveryNotAcknowledged = errors.New("orchestrator: acknowledge that " + projections.UncertainDeliveryAcknowledgment)
	// ErrUncertainDeliveryInvalid is a malformed release command.
	ErrUncertainDeliveryInvalid = errors.New("orchestrator: invalid uncertain-delivery release")
)

const (
	uncertainDeliveryApprovalTTL = 24 * time.Hour
	maxUncertainReasonBytes      = 1024
	// defaultUncertainMinAge is the bound when no outbox is attached: the
	// production delivery timeout plus one lease.
	defaultUncertainMinAge = 55 * time.Second
)

var uncertainDeliveryReleaseNamespace = uuid.MustParse("6a1d4f0e-3b0c-4f6a-8d2e-4c1b7a9e5d03")

// UncertainDeliveryReleaseEventID is the one release event of one approval request.
func UncertainDeliveryReleaseEventID(tenantID, requestID string) string {
	return uuid.NewSHA1(uncertainDeliveryReleaseNamespace, fmt.Appendf(nil, "%s\x00%s", tenantID, requestID)).String()
}

// UncertainDeliveryMinAge is how old the newest marker must be before its row
// may be released: the delivery timeout plus one lease, the same bound
// beginRemoteDelivery enforces on a worker. It guards live work; it is never an
// automatic release.
func (o *Orchestrator) UncertainDeliveryMinAge() time.Duration {
	if o != nil && o.outbox != nil && o.outbox.deliveryTimeout > 0 && o.outbox.leaseTTL > 0 {
		return o.outbox.deliveryTimeout + o.outbox.leaseTTL
	}
	return defaultUncertainMinAge
}

// guardLongDelivery keeps a row with a longer deadline from being released while
// the worker that added its newest marker may still be running.
func (o *Orchestrator) guardLongDelivery(row *store.UncertainDelivery) {
	if o == nil || o.outbox == nil || row.MarkerAt == nil {
		return
	}
	if timeout, ok := o.outbox.destinationTimeouts[row.Destination]; ok {
		row.RecentMarker = row.MarkerAt.Add(timeout + o.outbox.leaseTTL).After(row.Now)
	}
}

// ListUncertainDeliveries returns the tenant's blocking rows after a raw row ID.
func (o *Orchestrator) ListUncertainDeliveries(ctx context.Context, tenantID string, after int64, limit int) ([]store.UncertainDelivery, error) {
	var out []store.UncertainDelivery
	err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = o.store.ListUncertainDeliveriesTx(ctx, tx, tenantID, after, limit, o.UncertainDeliveryMinAge())
		for i := range out {
			o.guardLongDelivery(&out[i])
		}
		return err
	})
	return out, err
}

// UncertainReleaseCommand asks to release one row. RowID is the raw row ID the
// caller resolved from the tenant's reference.
type UncertainReleaseCommand struct {
	RowID             int64
	Requester         string
	Reason            string
	Acknowledge       string
	ApprovalRequestID string
}

// UncertainReleaseOutcome is the result: either the approval request that now
// awaits review, or the recorded release.
type UncertainReleaseOutcome struct {
	Released bool
	Approval store.OperationApprovalRequest
	Release  projections.OutboxUncertainDeliveryReleased
	Row      store.UncertainDelivery
}

func uncertainDeliveryIntent(tenantID string, row store.UncertainDelivery, requester, reason string) OperationApprovalIntent {
	ref := tenantview.MaskID(tenantID, tenantview.OutboxID, row.RowID)
	attempts := make([]string, len(row.UnresolvedAttempts))
	for i, a := range row.UnresolvedAttempts {
		attempts[i] = strconv.Itoa(a)
	}
	return OperationApprovalIntent{
		ResourceKind: projections.UncertainDeliveryApprovalKind, ResourceID: projections.UncertainDeliveryResourceID(ref),
		ResourceName: "Uncertain delivery to " + row.Destination, Action: projections.UncertainDeliveryApprovalAction,
		Requester: requester, FromState: projections.UncertainDeliverySetState(row.SetDigest(tenantID)), ToState: "released",
		TargetVersion: 1, Reason: reason,
		EvidenceRefs: []string{
			"destination:" + row.Destination,
			"markers:" + strconv.Itoa(len(row.Markers)),
			"agent-attempts:" + strings.Join(attempts, ","),
		},
		RequiredApprovals: 1, TTL: uncertainDeliveryApprovalTTL,
	}
}

func uncertainLiveError(reason string) error {
	return fmt.Errorf("%w: %s", ErrUncertainDeliveryLive, reason)
}

// ReleaseUncertainDelivery is the governed operator release. Without an
// approval request it opens one over the exact set of markers and unresolved
// attempts now on the row and releases nothing. With one that the tenant's
// approval rule has approved, it clears exactly that set, or refuses if the
// set changed. The requester must be the one who asked.
func (o *Orchestrator) ReleaseUncertainDelivery(ctx context.Context, tenantID string, cmd UncertainReleaseCommand) (UncertainReleaseOutcome, error) {
	cmd.Requester = strings.TrimSpace(cmd.Requester)
	cmd.Reason = strings.TrimSpace(cmd.Reason)
	if err := o.completeApprovedRelease(ctx, tenantID, &cmd); err != nil {
		return UncertainReleaseOutcome{}, err
	}
	if cmd.Requester == "" || cmd.RowID <= 0 || cmd.Reason == "" || len(cmd.Reason) > maxUncertainReasonBytes {
		return UncertainReleaseOutcome{}, fmt.Errorf("%w: a requester, a row and a reason of at most %d bytes are required", ErrUncertainDeliveryInvalid, maxUncertainReasonBytes)
	}
	if !strings.EqualFold(strings.TrimSpace(cmd.Acknowledge), projections.UncertainDeliveryAcknowledgment) {
		return UncertainReleaseOutcome{}, ErrUncertainDeliveryNotAcknowledged
	}
	if o == nil || o.store == nil || o.log == nil || o.proj == nil {
		return UncertainReleaseOutcome{}, errors.New("orchestrator: uncertain-delivery release is not configured")
	}
	if cmd.ApprovalRequestID != "" {
		return o.executeUncertainRelease(ctx, tenantID, cmd)
	}
	var row store.UncertainDelivery
	if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		row, err = o.store.GetUncertainDeliveryTx(ctx, tx, tenantID, cmd.RowID, o.UncertainDeliveryMinAge(), false)
		o.guardLongDelivery(&row)
		return err
	}); err != nil {
		return UncertainReleaseOutcome{}, err
	}
	if reason := row.ReleaseRefusal(); reason != "" {
		return UncertainReleaseOutcome{}, uncertainLiveError(reason)
	}
	request, err := o.EnsureOperationApprovalRequest(ctx, tenantID, uncertainDeliveryIntent(tenantID, row, cmd.Requester, cmd.Reason))
	if err != nil {
		return UncertainReleaseOutcome{}, err
	}
	return UncertainReleaseOutcome{Approval: request, Row: row}, nil
}

// completeApprovedRelease takes the reason and the acknowledgment of an approved
// release from its request, where both already stand, so that the requester
// completes it by naming the request and nothing else.
func (o *Orchestrator) completeApprovedRelease(ctx context.Context, tenantID string, cmd *UncertainReleaseCommand) error {
	if cmd.ApprovalRequestID == "" || cmd.Reason != "" || o == nil || o.store == nil {
		return nil
	}
	if id, err := uuid.Parse(cmd.ApprovalRequestID); err != nil || id == uuid.Nil {
		return store.ErrApprovalRequestNotFound
	}
	return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		request, err := o.store.GetOperationApprovalTx(ctx, tx, tenantID, cmd.ApprovalRequestID)
		if err != nil {
			return err
		}
		// executeUncertainRelease checks that the request is this row's and the
		// caller's own.
		cmd.Reason = request.Reason
		if strings.TrimSpace(cmd.Acknowledge) == "" {
			cmd.Acknowledge = projections.UncertainDeliveryAcknowledgment
		}
		return nil
	})
}

// OpenReleaseRequests returns the release requests that requester opened and has
// not used yet, by the resource they name.
func (o *Orchestrator) OpenReleaseRequests(ctx context.Context, tenantID, requester string) (map[string]store.OperationApprovalRequest, error) {
	open, err := o.store.ListOpenOperationApprovalsRequestedBy(ctx, tenantID, requester, 500)
	if err != nil {
		return nil, err
	}
	out := map[string]store.OperationApprovalRequest{}
	for _, request := range open {
		if request.ResourceKind == projections.UncertainDeliveryApprovalKind {
			out[request.ResourceID+"\x00"+request.FromState] = request
		}
	}
	return out, nil
}

// OpenReleaseRequestKey is where OpenReleaseRequests files the request over
// exactly what this row holds now.
func OpenReleaseRequestKey(tenantID string, row store.UncertainDelivery) string {
	ref := tenantview.MaskID(tenantID, tenantview.OutboxID, row.RowID)
	return projections.UncertainDeliveryResourceID(ref) + "\x00" + projections.UncertainDeliverySetState(row.SetDigest(tenantID))
}

func (o *Orchestrator) executeUncertainRelease(ctx context.Context, tenantID string, cmd UncertainReleaseCommand) (UncertainReleaseOutcome, error) {
	requestID, err := uuid.Parse(cmd.ApprovalRequestID)
	if err != nil || requestID == uuid.Nil {
		return UncertainReleaseOutcome{}, store.ErrApprovalRequestNotFound
	}
	eventID := UncertainDeliveryReleaseEventID(tenantID, requestID.String())
	var out UncertainReleaseOutcome
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		request, err := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, requestID.String())
		if err != nil {
			return err
		}
		ref := tenantview.MaskID(tenantID, tenantview.OutboxID, cmd.RowID)
		if request.Requester != cmd.Requester || request.ResourceKind != projections.UncertainDeliveryApprovalKind ||
			request.Action != projections.UncertainDeliveryApprovalAction ||
			request.ResourceID != projections.UncertainDeliveryResourceID(ref) {
			return store.ErrApprovalDigestMismatch
		}
		if canonical, found, err := o.log.EventByID(ctx, eventID); err != nil {
			return err
		} else if found {
			// Released before: whoever asks again gets that record.
			if canonical.Type != projections.EventOutboxUncertainDeliveryReleased || canonical.TenantID != tenantID {
				return fmt.Errorf("%w: uncertain-delivery release envelope changed", store.ErrIdempotencyConflict)
			}
			if err := o.proj.ApplyTx(ctx, tx, canonical); err != nil {
				return err
			}
			if err := json.Unmarshal(canonical.Data, &out.Release); err != nil {
				return err
			}
			out.Released = true
			out.Approval, err = o.store.GetOperationApprovalTx(ctx, tx, tenantID, request.ID)
			return err
		}
		row, err := o.store.GetUncertainDeliveryTx(ctx, tx, tenantID, cmd.RowID, o.UncertainDeliveryMinAge(), true)
		if errors.Is(err, store.ErrUncertainDeliveryNotFound) {
			return ErrUncertainDeliveryChanged
		}
		if err != nil {
			return err
		}
		o.guardLongDelivery(&row)
		if projections.UncertainDeliverySetState(row.SetDigest(tenantID)) != request.FromState {
			return ErrUncertainDeliveryChanged
		}
		if reason := row.ReleaseRefusal(); reason != "" {
			return uncertainLiveError(reason)
		}
		use, err := store.OperationApprovalUseFromRequest(request)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, use, now); err != nil {
			return err
		}
		approvers, sole, err := o.store.OperationApprovalApproversTx(ctx, tx, tenantID, request.ID)
		if err != nil {
			return err
		}
		released := projections.OutboxUncertainDeliveryReleased{
			ID: eventID, OutboxRef: projections.EventOutboxRef(tenantID, row.RowID), Destination: row.Destination,
			ReleasedBy: cmd.Requester, Approvers: approvers, SoleOperator: sole, Reason: cmd.Reason,
			Markers: row.Markers, Attempts: row.UnresolvedAttempts, Set: row.SetDigest(tenantID),
			ReleasedAt: now, Approval: &use,
		}
		if released.Markers == nil {
			released.Markers = []string{}
		}
		if released.Attempts == nil {
			released.Attempts = []int{}
		}
		if err := projections.ValidateOutboxUncertainDeliveryReleased(released); err != nil {
			return err
		}
		raw, err := json.Marshal(released)
		if err != nil {
			return err
		}
		canonical, err := o.log.Append(ctx, events.Event{ID: eventID, TenantID: tenantID,
			Type: projections.EventOutboxUncertainDeliveryReleased, Data: raw})
		if err != nil {
			return err
		}
		if err := validateOperationApprovalBoundActor(canonical.Actor, tenantID, cmd.Requester); err != nil {
			return err
		}
		if err := o.proj.ApplyTx(ctx, tx, canonical); err != nil {
			return err
		}
		out = UncertainReleaseOutcome{Released: true, Release: released, Row: row}
		out.Approval, err = o.store.GetOperationApprovalTx(ctx, tx, tenantID, request.ID)
		return err
	})
	return out, err
}
