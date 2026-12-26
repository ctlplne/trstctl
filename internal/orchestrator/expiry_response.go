// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var (
	ErrExpiryResponder    = errors.New("only the current designated responder may decide this notice")
	ErrExpiryState        = errors.New("this delivery is no longer awaiting that decision")
	ErrExpiryBackup       = errors.New("no eligible backup remains in the attested chain")
	ErrExpirySiteClosed   = fmt.Errorf("%w: the site was taken out of service, so this warning needs no answer", ErrExpiryState)
	ErrExpiryBackupAccess = errors.New("handoff refused. The current responder is unchanged. Ask an administrator to check the backup's notification permissions for reading and responding, then try again")
)

// RespondToExpiry takes the actor from the authenticated request. No caller
// can supply an address or choose a different recipient for the handoff.
func (o *Orchestrator) RespondToExpiry(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, subject string, handoff bool) error {
	var roles *authz.Registry
	if handoff {
		roles = authz.NewRegistry()
	}
	return o.RespondToExpiryWithRoles(ctx, tenant, id, owners, subject, handoff, roles)
}

// RespondToExpiryWithRoles uses the same registered grants as the caller's
// authorization layer. Only manual handoffs require a verified successor.
// Automatic warnings still follow the attested contacts and their timers.
func (o *Orchestrator) RespondToExpiryWithRoles(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, subject string, handoff bool, roles *authz.Registry) error {
	if subject == "" {
		return ErrExpiryResponder
	}
	return o.decideExpiry(ctx, tenant, id, owners, privacyref.SubjectRef(tenant, subject), handoff, roles, time.Time{})
}

// EscalateExpiryResponses uses the persisted deadline, including when the
// original email failed. One blocked delivery must not block the next case.
func (o *Orchestrator) EscalateExpiryResponses(ctx context.Context, tenant string, owners *notify.ExpiryOwners, now time.Time) error {
	return o.EscalateExpiryResponsesWithRoles(ctx, tenant, owners, now, authz.NewRegistry())
}

// EscalateExpiryResponsesWithRoles rechecks accepted work with the same
// registered roles used when a signed-in operator makes a decision.
func (o *Orchestrator) EscalateExpiryResponsesWithRoles(ctx context.Context, tenant string, owners *notify.ExpiryOwners, now time.Time, roles *authz.Registry) error {
	if owners == nil {
		return nil
	}
	ids, err := o.store.DueExpiryResponses(ctx, tenant, now)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := o.decideExpiry(ctx, tenant, id, owners, "", false, nil, now); err != nil {
			errs = append(errs, err)
		}
	}
	transfers, err := o.store.PendingExpiryTransfers(ctx, tenant, now)
	if err != nil {
		errs = append(errs, err)
	}
	for _, id := range transfers {
		if err := o.decideExpiry(ctx, tenant, id, owners, "", false, roles, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Do not pass solely on a valid mailbox. Fail closed for an unresolved
// directory role, unless other known grants already cover both actions.
func (o *Orchestrator) requireExpiryBackupTx(ctx context.Context, tx pgx.Tx, tenant string, next *notify.ExpiryTarget, roles *authz.Registry) error {
	if roles == nil {
		return ErrExpiryBackupAccess
	}
	grants, err := o.store.LockExpiryBackupRolesTx(ctx, tx, tenant, next.Request.ResponderRef, next.MemberSequence)
	if err != nil {
		return err
	}
	if !notify.ExpiryPermissions(roles, grants) {
		return ErrExpiryBackupAccess
	}
	return nil
}

// Distinguish an explicit revocation from missing or unsettled
// membership. A federated account can rely on session claims alone.
func (o *Orchestrator) expiryResponderLostAccessTx(ctx context.Context, tx pgx.Tx, tenant string, row store.NotificationOutboxRecord, roles *authz.Registry) (bool, error) {
	seq, offboarded, err := o.store.LockAcceptedResponderTx(ctx, tx, tenant, row.ResponderRef, row.IdempotencyKey)
	if err != nil || offboarded || seq == 0 || roles == nil {
		return offboarded, err
	}
	grants, err := o.store.LockExpiryBackupRolesTx(ctx, tx, tenant, row.ResponderRef, seq)
	if err != nil || len(grants) == 0 {
		return false, err
	}
	return !notify.ExpiryPermissions(roles, grants), nil
}

// Lock the original delivery before checking the command. The timer and
// manual commands share one canonical event ID. A second decision is only
// possible on handoff, verified ownership transfer or loss of responder access.
func (o *Orchestrator) decideExpiry(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, actor string, handoff bool, roles *authz.Registry, now time.Time) error {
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
		if row.SiteClosed {
			// Nothing is asked of anybody about a closed site, so its timer ends without
			// passing the request on.
			if !automatic {
				return ErrExpirySiteClosed
			}
			if row.ExpiryDue != nil {
				return o.store.CompleteExpiryResponseTx(ctx, tx, tenant, id)
			}
			return o.store.DeferAcceptedExpiryTransferTx(ctx, tx, tenant, id, now)
		}
		if !automatic {
			if row.ResponderRef != actor || row.ExpiryTransferred {
				return ErrExpiryResponder
			}
			// Serialize with offboarding before we recheck active membership.
			if err := o.store.LockTenantMemberSubjectRefTx(ctx, tx, tenant, actor); err != nil {
				return err
			}
			now = time.Now().UTC()
		} else if row.OutboxStatus == "processing" {
			return nil
		} else if row.ExpiryDue == nil {
			if row.AwaitingTransfer {
				if !row.ExpiryTransferred {
					return nil
				}
			} else if row.Decision != "accepted" || row.NextNoticeID != nil || row.OutboxStatus != "delivered" {
				return nil
			}
		} else if row.ExpiryDue.After(now) && !row.ExpiryTransferred {
			return nil
		}
		if row.ExpiryRecovery != nil && row.ExpiryRecovery.State == "resolved" {
			if automatic {
				return nil
			}
			return ErrExpiryState
		}
		// A crash after projection can leave the original timer armed.
		// Recover its original decision before attempting a new transfer.
		resumeTransfer := automatic && row.AwaitingTransfer && row.ExpiryDue == nil
		afterAccept := row.Decision == "accepted" && (handoff || automatic)
		if !automatic && row.ExpiryDue == nil && !afterAccept {
			return ErrExpiryState
		}
		eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("expiry-response/v1\x00%s\x00%s\x00%t", tenant, row.IdempotencyKey, afterAccept))).String()
		if resumeTransfer {
			// The decision retiring the original link is immutable. A different
			// event links its eventual replacement once, including on append retry.
			eventID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("expiry-transfer-ready/v1\x00"+tenant+"\x00"+row.IdempotencyKey)).String()
		}
		ev, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		limited := false
		if !found {
			d := store.ExpiryDecision{NoticeKey: row.IdempotencyKey, CertificateID: a.CertificateID, OwnerID: a.OwnerID, At: now.UTC(), ActorRef: actor}
			lostAccess := false
			if automatic && afterAccept && !row.ExpiryTransferred {
				lostAccess, err = o.expiryResponderLostAccessTx(ctx, tx, tenant, row, roles)
				if err != nil {
					return err
				}
				if !lostAccess {
					return o.store.DeferAcceptedExpiryTransferTx(ctx, tx, tenant, id, now)
				}
			}
			plan, err := owners.PlanTx(ctx, tx, a, now, row)
			if err != nil {
				return err
			}
			next := plan.Next
			limited = next != nil && next.Request.LimitedByExpiry
			waitingForOwner := plan.ReplacementOwner != "" && (next == nil || !next.Request.DueAt.After(now))
			if automatic && (afterAccept || resumeTransfer) && (!plan.Valid || waitingForOwner || (plan.ReplacementOwner == "" && !lostAccess)) {
				// Keep the original record until the new owner has a usable
				// contact. No event or delivery is warranted on a failed check.
				return o.store.DeferAcceptedExpiryTransferTx(ctx, tx, tenant, id, now)
			}
			if !automatic {
				if !plan.Valid || plan.Current == nil {
					return ErrExpiryResponder
				}
				if row.OutboxStatus != "delivered" || (!afterAccept && !now.Before(a.Response.DueAt)) {
					return ErrExpiryState
				}
				if handoff {
					if next == nil || !next.Request.DueAt.After(now) {
						return ErrExpiryBackup
					}
					if err := o.requireExpiryBackupTx(ctx, tx, tenant, next, roles); err != nil {
						return err
					}
				}
			}
			// Keep follow-up keys for a later chain distinct from backups and
			// final warnings that an earlier owner already received.
			suffix := ""
			if ref := a.Response.AssignmentRef(tenant); ref != "" {
				suffix = ":owner:" + ref
			}
			switch {
			case !automatic && !handoff:
				d.State = "accepted"
			case plan.ReplacementOwner != "":
				d.State = "changed"
				if next != nil && next.Request.DueAt.After(now) {
					d.Transfer = &store.ExpiryTransfer{FromInterim: a.Response.Ownership != nil && a.Response.Ownership.Interim, OwnerID: plan.ReplacementOwner, Assignment: next.Request.Assignment, Ownership: *next.Request.Ownership}
					d.NextKey = "expiry-transfer:" + a.CertificateID + ":" + eventID
					d.NextPosition, d.NextRef = next.Request.Position, next.Request.ResponderRef
					d.NextBinding, d.NextDue = next.Recipient.Subject, &next.Request.DueAt
				}
			case !plan.Valid:
				d.State = "changed"
			case next == nil || !next.Request.DueAt.After(now):
				d.State = "exhausted"
				d.NextKey = "expiry-unanswered:" + a.CertificateID + suffix
			default:
				d.State = "escalated"
				if handoff {
					d.State = "handed_off"
				}
				d.NextPosition = next.Request.Position
				d.NextKey = fmt.Sprintf("expiry-backup:%s:%d", a.CertificateID, d.NextPosition) + suffix
				d.NextRef = next.Request.ResponderRef
				d.NextBinding = next.Recipient.Subject
				d.NextDue = &next.Request.DueAt
			}
			if row.RecoveryResponse() && d.NextRef != "" {
				d.NextKey = store.ExpiryRecoveryRequestPrefix + a.CertificateID + ":" + eventID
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
			if err := o.queueExpiryFollowup(ctx, tx, a, d, afterAccept, limited); err != nil {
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

// queueExpiryFollowup queues what follows a decision. limited says that the
// deadline of the next person is short because the certificate ends first.
func (o *Orchestrator) queueExpiryFollowup(ctx context.Context, tx pgx.Tx, a notify.Alert, d store.ExpiryDecision, afterAccept, limited bool) error {
	dest := notify.DestinationExpiryOwner
	if d.State == "exhausted" {
		dest = notify.DestinationExpiry
		interim := a.Response != nil && a.Response.Ownership != nil && a.Response.Ownership.Interim
		a.Response = nil
		a.Recipient = nil
		a.ThresholdDays = nil
		a.Detail = "Nobody accepted the latest request before its deadline. The backup list is exhausted. Contact the current owner and assign a responder now."
		if afterAccept {
			a.Detail = "The person who accepted can no longer respond. The backup list is exhausted. Check permissions and assign a responder now."
		}
		if interim {
			a.OwnerID = ""
			a = a.WithoutUnassignedContacts()
			cause := "Nobody accepted the latest request before its deadline."
			if afterAccept {
				cause = "The person who accepted can no longer respond."
			}
			a.Detail = cause + " The backup list is exhausted. This certificate has no permanent owner. Assign an owner and verify a responder now."
		}
	} else {
		a.Response = &notify.ExpiryRequest{ResponderRef: d.NextRef, Position: d.NextPosition, DueAt: *d.NextDue, Assignment: a.Response.Assignment, Ownership: a.Response.Ownership,
			LimitedByExpiry: limited}
		a.Recipient = &notify.AlertRecipient{Kind: "certificate_backup", Subject: d.NextBinding}
		a.Detail = notify.InstructionsFor(a.Detail, notify.ExpiryInstructions(d.NextPosition, true, *d.NextDue))
		if afterAccept && d.State == "escalated" {
			a.Detail = "The person who accepted can no longer respond. " + a.Detail
		}
		if transfer := d.Transfer; transfer != nil {
			a.OwnerID = transfer.OwnerID
			a.Response.Assignment, a.Response.Ownership = transfer.Assignment, &transfer.Ownership
			if d.NextPosition == 0 {
				a.Recipient.Kind = "certificate_owner"
			}
			a.Detail = "Certificate ownership changed. " + a.Detail
		}
		if a.Response.Ownership != nil && a.Response.Ownership.Interim {
			a.Detail = notify.InterimExpiryInstructions(d.NextPosition, *d.NextDue)
		}
		if strings.HasPrefix(d.NextKey, store.ExpiryRecoveryRequestPrefix) {
			a.ThresholdDays = nil
			a.Detail = "An expiry warning reopened. Verify the current replacement on every server. " + a.Detail
		}
		a.Detail += a.Response.ShortDeadlineNote(a.NotAfter)
	}
	payload, err := json.Marshal(a)
	if err != nil {
		return err
	}
	inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: a.TenantID, Destination: dest, IdempotencyKey: d.NextKey, Payload: payload})
	if err != nil {
		return err
	}
	if inserted && d.State == "exhausted" {
		return o.store.TrackUnansweredExpiryTx(ctx, tx, a.TenantID, d)
	}
	if inserted && a.Response != nil {
		return o.store.ScheduleExpiryResponseTx(ctx, tx, a.TenantID, d.NextKey, d.NextRef, *d.NextDue, a.CertificateID, a.Response.Ownership)
	}
	return nil
}
