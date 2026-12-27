// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventOutboxUncertainDeliveryReleased records that an operator released one
// outbox row whose outcome stayed unknown: the markers it names are cleared and
// each agent attempt it names is abandoned. It carries who asked, who approved,
// why, the tenant's reference for the row, the destination and exactly what was
// released, and it consumes the single-use approval that authorized it.
const EventOutboxUncertainDeliveryReleased = "outbox.uncertain_delivery.released"

// Uncertain-delivery approval identity: what a reviewer approves.
const (
	UncertainDeliveryApprovalKind   = "uncertain_delivery"
	UncertainDeliveryApprovalAction = "release"
)

// UncertainDeliveryAcknowledgment is the sentence the requester must repeat.
const UncertainDeliveryAcknowledgment = "the remote system may have completed this work"

// UncertainDeliveryResourceID names the release of one row by the tenant's reference.
func UncertainDeliveryResourceID(ref int64) string {
	return "uncertain-delivery:" + strconv.FormatInt(ref, 10)
}

// UncertainDeliverySetState is the approval's from-state: the digest of the
// exact marker and attempt set the reviewer saw.
func UncertainDeliverySetState(digest string) string { return "set:" + digest }

// OutboxUncertainDeliveryReleased is the payload. OutboxRef is the tenant's
// reference for the row (EventOutboxRef), never the deployment-wide row ID.
type OutboxUncertainDeliveryReleased struct {
	ID          string `json:"id"`
	OutboxRef   int64  `json:"outbox_ref"`
	Destination string `json:"destination"`
	ReleasedBy  string `json:"released_by"`
	// Approvers are the principals who approved the request; SoleOperator marks
	// that one of them was the requester under the tenant's single-operator mode.
	Approvers    []string `json:"approvers"`
	SoleOperator bool     `json:"sole_operator"`
	Reason       string   `json:"reason"`
	// Markers are the released outcome-uncertain tokens; Attempts the abandoned
	// agent attempts. Set is the digest the approval was bound to.
	Markers    []string                    `json:"markers"`
	Attempts   []int                       `json:"attempts"`
	Set        string                      `json:"set"`
	ReleasedAt time.Time                   `json:"released_at"`
	Approval   *store.OperationApprovalUse `json:"approval"`
}

// ValidateOutboxUncertainDeliveryReleased checks the payload is exactly one
// well-formed release.
func ValidateOutboxUncertainDeliveryReleased(p OutboxUncertainDeliveryReleased) error {
	if !canonicalUUID(p.ID) || p.OutboxRef <= 0 || p.Destination == "" || p.ReleasedBy == "" || p.Reason == "" ||
		p.Set == "" || p.ReleasedAt.IsZero() || (len(p.Markers) == 0 && len(p.Attempts) == 0) {
		return errors.New("an uncertain-delivery release needs an ID, a row reference, a destination, who released it, why, the reviewed set and what was released")
	}
	if !sort.StringsAreSorted(p.Markers) || !sort.IntsAreSorted(p.Attempts) {
		return errors.New("an uncertain-delivery release lists its markers and attempts in order")
	}
	for _, m := range p.Markers {
		if _, err := uuid.Parse(m); err != nil {
			return errors.New("an uncertain-delivery release names a marker that is not a token")
		}
	}
	for _, a := range p.Attempts {
		if a <= 0 {
			return errors.New("an uncertain-delivery release names an invalid agent attempt")
		}
	}
	a := p.Approval
	if a == nil || a.ResourceKind != UncertainDeliveryApprovalKind || a.Action != UncertainDeliveryApprovalAction ||
		!strings.HasPrefix(a.ResourceID, "uncertain-delivery:") || a.FromState != UncertainDeliverySetState(p.Set) ||
		a.RequiredApprovals < 1 || !canonicalUUID(a.RequestID) || a.Requester != p.ReleasedBy || len(p.Approvers) == 0 {
		return errors.New("an uncertain-delivery release needs the single-use approval of exactly this set")
	}
	if p.SoleOperator && !slices.Contains(p.Approvers, p.ReleasedBy) {
		return errors.New("a sole-operator release names the requester as its approver")
	}
	return nil
}

func (p *Projector) applyUncertainDeliveryReleasedTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventOutboxUncertainDeliveryReleased {
		return false, nil
	}
	var released OutboxUncertainDeliveryReleased
	if err := decode(e, &released); err != nil {
		return true, err
	}
	if err := ValidateOutboxUncertainDeliveryReleased(released); err != nil {
		return true, err
	}
	if e.ID != released.ID {
		return true, errors.New("uncertain-delivery release source ID differs")
	}
	row, ok := OutboxRowAt(e.TenantID, e.Type, e.SchemaVersion, released.OutboxRef)
	if !ok {
		return true, errors.New("uncertain-delivery release names a row this deployment did not make a reference for")
	}
	if err := validateApprovalActor(e, released.ReleasedBy); err != nil {
		return true, err
	}
	if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *released.Approval, e.ID, e.Time); err != nil {
		return true, err
	}
	return true, p.store.ApplyUncertainDeliveryReleasedTx(ctx, tx, store.UncertainDeliveryRelease{
		TenantID: e.TenantID, ReleaseID: e.ID, OutboxID: row, Destination: released.Destination,
		Markers: released.Markers, Attempts: released.Attempts, At: released.ReleasedAt,
	})
}

// The people and the reason can be erased without changing what was released.
func addUncertainDeliveryPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	opaque := events.PrivacyFieldOpaqueExact
	clear := events.PrivacyFieldFreeTextClear
	exact := events.PrivacyFieldIdentityExact
	policies[privacyEventPolicyKey{EventOutboxUncertainDeliveryReleased, 1}] = privacyRules(
		privacyRule("/id", opaque), privacyRule("/outbox_ref", opaque), privacyRule("/destination", opaque),
		privacyRule("/released_by", exact), privacyRule("/approvers/*", exact), privacyRule("/sole_operator", opaque),
		privacyRule("/reason", clear), privacyRule("/markers/*", opaque), privacyRule("/attempts/*", opaque),
		privacyRule("/set", opaque), privacyRule("/released_at", opaque),
		privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs", opaque),
		privacyRule("/approval/issuance", opaque),
	)
	policies[privacyEventPolicyKey{EventOutboxUncertainDeliverySettled, 1}] = privacyRules(
		privacyRule("/outbox_ref", opaque), privacyRule("/destination", opaque),
		privacyRule("/markers/*", opaque), privacyRule("/because", opaque),
	)
}

func addUncertainDeliveryPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventOutboxUncertainDeliveryReleased, 1}] = privacyPayloadShape[OutboxUncertainDeliveryReleased]()
	shapes[privacyEventPolicyKey{EventOutboxUncertainDeliverySettled, 1}] = privacyPayloadShape[OutboxUncertainDeliverySettled]()
}
