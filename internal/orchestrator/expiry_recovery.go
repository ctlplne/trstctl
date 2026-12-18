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

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var ErrExpiryUnverified = errors.New("the replacement is not confirmed for this warning. Refresh the notice and check the current certificate and every reviewed server")

// ExpirySelection describes what the operator reviewed. The server obtains
// the signed observations itself. Never accept success counts from the client.
type ExpirySelection struct {
	IdentityID      string `json:"identity_id"`
	SuccessorID     string `json:"successor_id"`
	ReviewID        string `json:"review_id"`
	Fingerprint     string `json:"expected_fingerprint"`
	PreviousVersion string `json:"previous_version,omitempty"`
}

func (o *Orchestrator) ResolveExpiry(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, subject string, selection ExpirySelection) error {
	if subject == "" || owners == nil {
		return ErrExpiryResponder
	}
	return o.observeExpiryRecovery(ctx, tenant, id, owners, privacyref.SubjectRef(tenant, subject), selection, time.Time{})
}

// RecheckExpiryRecoveries checks bounded batches even after the old
// certificate has left the active inventory. A failed read is not proof
// of regression. Keep it visible to the scheduler for the next pass.
func (o *Orchestrator) RecheckExpiryRecoveries(ctx context.Context, tenant string, now time.Time) error {
	ids, err := o.store.ResolvedExpiryNotices(ctx, tenant)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), errors.Join(errs...))
		}
		if err := o.observeExpiryRecovery(ctx, tenant, id, nil, "", ExpirySelection{}, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (o *Orchestrator) observeExpiryRecovery(ctx context.Context, tenant string, id int64, owners *notify.ExpiryOwners, actor string, selection ExpirySelection, now time.Time) error {
	automatic := actor == ""
	if o.log == nil || o.outbox == nil {
		return ErrExpiryState
	}
	var conflict error
	snapshot, visible, err := o.store.ExpiryRecoverySnapshot(ctx, tenant, id, actor)
	if err != nil {
		return err
	}
	err = o.withTenantCommand(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
		row, err := o.store.LockExpiryNoticeTx(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		prior := row.ExpiryRecovery
		if automatic && (prior == nil || prior.State != "resolved") {
			return nil
		}
		if !automatic && (row.ResponderRef != actor || row.ExpiryTransferred) {
			return ErrExpiryResponder
		}
		var a notify.Alert
		if row.Destination != notify.DestinationExpiryOwner || row.Decision != "accepted" || row.ExpiryAcceptedAt == nil ||
			row.NextNoticeID != nil || row.OutboxStatus != "delivered" || row.ExpiryDue != nil || json.Unmarshal(row.Payload, &a) != nil ||
			a.TenantID != tenant || a.Kind != notify.KindCertificateExpiry || a.Response == nil || a.Recipient == nil || a.CertificateID == "" ||
			a.Response.ResponderRef != row.ResponderRef {
			return ErrExpiryState
		}
		prev := ""
		if prior != nil {
			prev = prior.Version
		}
		if !automatic {
			if selection.PreviousVersion != prev || prior != nil && prior.State != "reopened" {
				return ErrExpiryState
			}
			if err := o.store.LockTenantMemberSubjectRefTx(ctx, tx, tenant, actor); err != nil {
				return err
			}
			now = time.Now().UTC()
			eligible, err := owners.RecoveryResponderTx(ctx, tx, a, now)
			if err != nil {
				return err
			}
			if !eligible {
				return ErrExpiryResponder
			}
		}
		eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("expiry-recovery/v1\x00%s\x00%s\x00%s", tenant, row.IdempotencyKey, prev))).String()
		ev, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		if !found {
			facts, available, err := o.store.ExpiryRecoveryFactsTx(ctx, tx, tenant, a.CertificateID)
			if err != nil {
				return err
			}
			proof, verified := cbom.ExpiryRecovery(now, *row.ExpiryAcceptedAt, tenant, a.CertificateID, facts)
			earlier, confirmed := cbom.ExpiryRecovery(now, *row.ExpiryAcceptedAt, tenant, a.CertificateID, snapshot)
			if visible != available || verified != confirmed || proof != earlier {
				if automatic {
					return o.store.DeferAcceptedExpiryTransferTx(ctx, tx, tenant, id, now)
				}
				return ErrExpiryUnverified
			}
			var recovery store.ExpiryRecovery
			if automatic {
				if available && verified && !row.ExpiryTransferred && proof.IdentityID == prior.IdentityID && proof.SuccessorID == prior.SuccessorID && proof.ReviewID == prior.ReviewID && proof.Servers == prior.Servers {
					return o.store.DeferAcceptedExpiryTransferTx(ctx, tx, tenant, id, now)
				}
				recovery = *prior
				recovery.State, recovery.Version, recovery.ReopenedAt = "reopened", eventID, &now
			} else {
				if !available || !verified || selection.IdentityID != proof.IdentityID || selection.SuccessorID != proof.SuccessorID ||
					selection.ReviewID != proof.ReviewID || !strings.EqualFold(selection.Fingerprint, facts.Current.Fingerprint) {
					return ErrExpiryUnverified
				}
				recovery = store.ExpiryRecovery{State: "resolved", Version: eventID, IdentityID: proof.IdentityID, SuccessorID: proof.SuccessorID,
					ReviewID: proof.ReviewID, Servers: proof.Servers, EvidenceSHA256: proof.EvidenceSHA256, ResolvedAt: now}
			}
			d := store.ExpiryDecision{NoticeKey: row.IdempotencyKey, CertificateID: a.CertificateID, OwnerID: a.OwnerID, At: now.UTC(), ActorRef: actor, State: recovery.State, Recovery: &recovery}
			raw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			ev, err = o.log.Append(ctx, events.Event{TenantID: tenant, ID: eventID, Type: projections.EventExpiryResponse, Data: raw})
			if err != nil {
				return err
			}
		}
		var d store.ExpiryDecision
		if ev.Type != projections.EventExpiryResponse || ev.ID != eventID || ev.TenantID != tenant || json.Unmarshal(ev.Data, &d) != nil ||
			d.Recovery == nil || d.Recovery.Version != eventID || d.NoticeKey != row.IdempotencyKey || d.CertificateID != a.CertificateID || d.OwnerID != a.OwnerID ||
			d.ActorRef != actor || automatic != (d.State == "reopened") {
			return store.ErrIdempotencyConflict
		}
		if !automatic && (d.Recovery.SuccessorID != selection.SuccessorID || d.Recovery.ReviewID != selection.ReviewID || d.Recovery.IdentityID != selection.IdentityID) {
			conflict = ErrExpiryState
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if automatic {
			recipient := a.Recipient
			a.Response, a.Recipient, a.ThresholdDays = nil, nil, nil
			a.Detail = "Expiry warning reopened. The replacement is no longer confirmed on every reviewed server. Check the certificate, ownership and current server readings before resolving it again."
			payload, err := json.Marshal(a)
			if err != nil {
				return err
			}
			_, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenant, Destination: notify.DestinationExpiry, IdempotencyKey: notify.ExpiryTeamReopeningPrefix + a.CertificateID + ":" + eventID, Payload: payload})
			if err != nil {
				return err
			}
			// Bind only the original opaque contact. Mailbox eligibility and
			// the current decision are rechecked on every delivery attempt.
			if !row.ExpiryTransferred {
				a.Recipient = recipient
				personal, err := json.Marshal(a)
				if err != nil {
					return err
				}
				if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenant, Destination: notify.DestinationExpiryOwner, IdempotencyKey: notify.ExpiryReopeningPrefix + eventID, Payload: personal}); err != nil {
					return err
				}
			}
		}
		return o.store.CompleteExpiryResponseTx(ctx, tx, tenant, id)
	})
	if err != nil {
		return err
	}
	return conflict
}
