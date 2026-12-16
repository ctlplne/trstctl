// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var (
	ErrExpiryResponder = errors.New("only the current designated responder may decide this notice")
	ErrExpiryState     = errors.New("this delivery is no longer awaiting that decision")
	ErrExpiryBackup    = errors.New("no eligible backup remains in the attested chain")
)

// RespondToExpiry takes the actor from the authenticated request. No caller
// can supply an address or choose a different recipient for the handoff.
func (o *Orchestrator) RespondToExpiry(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, subject string, handoff bool) error {
	if subject == "" {
		return ErrExpiryResponder
	}
	return o.decideExpiry(ctx, tenant, id, owners, privacyref.SubjectRef(tenant, subject), handoff, time.Time{})
}

// EscalateExpiryResponses uses the persisted deadline, including when the
// original email failed. One blocked delivery must not block the next case.
func (o *Orchestrator) EscalateExpiryResponses(ctx context.Context, tenant string, owners *notify.ExpiryOwners, now time.Time) error {
	if owners == nil {
		return nil
	}
	ids, err := o.store.DueExpiryResponses(ctx, tenant, now)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := o.decideExpiry(ctx, tenant, id, owners, "", false, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Lock the original delivery before checking the command. The timer and
// manual commands share one canonical event ID. A second decision is only
// possible when the person who accepted later requests a handoff.
func (o *Orchestrator) decideExpiry(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, actor string, handoff bool, now time.Time) error {
	if owners == nil || o.outbox == nil || o.log == nil {
		return ErrExpiryState
	}
	automatic := actor == ""
	var conflict error
	err := o.withTenantCommand(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
		row, err := o.store.LockExpiryNoticeTx(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		var a notify.Alert
		if row.Destination != notify.DestinationExpiryOwner || json.Unmarshal(row.Payload, &a) != nil || a.Response == nil ||
			a.Kind != notify.KindCertificateExpiry || a.TenantID != tenant || a.Recipient == nil || a.Response.ResponderRef != row.ResponderRef {
			return ErrExpiryState
		}
		if !automatic {
			if row.ResponderRef != actor {
				return ErrExpiryResponder
			}
			// Serialize with offboarding before we recheck active membership.
			if err := o.store.LockTenantMemberSubjectRefTx(ctx, tx, tenant, actor); err != nil {
				return err
			}
			now = time.Now().UTC()
		} else if row.ExpiryDue == nil || row.ExpiryDue.After(now) || row.OutboxStatus == "processing" {
			return nil
		}
		afterAccept := row.Decision == "accepted" && handoff
		if !automatic && row.ExpiryDue == nil && !afterAccept {
			return ErrExpiryState
		}
		eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("expiry-response/v1\x00%s\x00%s\x00%t", tenant, row.IdempotencyKey, afterAccept))).String()
		ev, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		if !found {
			d := store.ExpiryDecision{NoticeKey: row.IdempotencyKey, CertificateID: a.CertificateID, OwnerID: a.OwnerID, At: now.UTC(), ActorRef: actor}
			current, next, valid, err := owners.TargetsTx(ctx, tx, a, now)
			if err != nil {
				return err
			}
			if !automatic {
				if !valid || current == nil {
					return ErrExpiryResponder
				}
				if row.OutboxStatus != "delivered" || (!afterAccept && !now.Before(a.Response.DueAt)) {
					return ErrExpiryState
				}
				if handoff && (next == nil || !next.Request.DueAt.After(now)) {
					return ErrExpiryBackup
				}
			}
			switch {
			case !automatic && !handoff:
				d.State = "accepted"
			case !valid:
				d.State = "changed"
			case next == nil || !next.Request.DueAt.After(now):
				d.State = "exhausted"
				d.NextKey = "expiry-unanswered:" + a.CertificateID
			default:
				d.State = "escalated"
				if handoff {
					d.State = "handed_off"
				}
				d.NextPosition = next.Request.Position
				d.NextKey = fmt.Sprintf("expiry-backup:%s:%d", a.CertificateID, d.NextPosition)
				d.NextRef = next.Request.ResponderRef
				d.NextBinding = next.Recipient.Subject
				d.NextDue = &next.Request.DueAt
			}
			raw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			ev, err = o.log.Append(ctx, events.Event{TenantID: tenant, ID: eventID, Type: projections.EventExpiryResponse, Data: raw})
			if err != nil {
				return err
			}
		}
		// Recover an append whose database transaction was interrupted, even
		// if a different command won the race. Report conflicts after commit.
		var d store.ExpiryDecision
		if ev.Type != projections.EventExpiryResponse || ev.ID != eventID || ev.TenantID != tenant || json.Unmarshal(ev.Data, &d) != nil ||
			d.NoticeKey != row.IdempotencyKey || d.CertificateID != a.CertificateID || d.OwnerID != a.OwnerID {
			return store.ErrIdempotencyConflict
		}
		if !automatic && (actor != d.ActorRef || (handoff && d.State != "handed_off") || (!handoff && d.State != "accepted")) {
			conflict = ErrExpiryState
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if d.NextKey != "" {
			if err := o.queueExpiryFollowup(ctx, tx, a, d); err != nil {
				return err
			}
		}
		return o.store.CompleteExpiryResponseTx(ctx, tx, tenant, id)
	})
	if err != nil {
		return err
	}
	return conflict
}

func (o *Orchestrator) queueExpiryFollowup(ctx context.Context, tx pgx.Tx, a notify.Alert, d store.ExpiryDecision) error {
	dest := notify.DestinationExpiryOwner
	if d.State == "exhausted" {
		dest = notify.DestinationExpiry
		a.Response = nil
		a.Recipient = nil
		a.ThresholdDays = nil
		a.Detail = "Nobody accepted the expiry warning. The backup list is exhausted. Contact the current owner and assign a responder now."
	} else {
		a.Response = &notify.ExpiryRequest{ResponderRef: d.NextRef, Position: d.NextPosition, DueAt: *d.NextDue, Assignment: a.Response.Assignment}
		a.Recipient = &notify.AlertRecipient{Kind: "certificate_backup", Subject: d.NextBinding}
		a.Detail = notify.ExpiryInstructions(d.NextPosition, true, *d.NextDue)
	}
	payload, err := json.Marshal(a)
	if err != nil {
		return err
	}
	inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: a.TenantID, Destination: dest, IdempotencyKey: d.NextKey, Payload: payload})
	if err != nil {
		return err
	}
	if inserted && a.Response != nil {
		return o.store.ScheduleExpiryResponseTx(ctx, tx, a.TenantID, d.NextKey, d.NextRef, *d.NextDue)
	}
	return nil
}
