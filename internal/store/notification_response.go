// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExpiryTransfer records the independent, freshly resolved owner and
// attestation for a replacement notice. It carries no mailbox or username.
type ExpiryTransfer struct {
	// A newly claimed discovery can inherit the identity's original (version
	// zero) native owner, without ever having had an explicit override.
	FromInterim bool             `json:"from_interim,omitempty"`
	OwnerID     string           `json:"owner_id"`
	Assignment  string           `json:"assignment"`
	Ownership   ExpiryAssignment `json:"ownership"`
}

// ExpiryDecision is the immutable decision for a single personal delivery.
// The next recipient is a tenant-bound reference, never a delivery address.
// Queue metadata can be reconstructed after a lost transaction from this
// decision and the original personal notice.
type ExpiryDecision struct {
	Recovery      *ExpiryRecovery `json:"recovery,omitempty"`
	NoticeKey     string          `json:"notice_key"`
	CertificateID string          `json:"certificate_id"`
	OwnerID       string          `json:"owner_id"`
	State         string          `json:"state"`
	At            time.Time       `json:"at"`
	ActorRef      string          `json:"actor_ref,omitempty"`
	NextKey       string          `json:"next_key,omitempty"`
	NextPosition  int             `json:"next_position,omitempty"`
	NextBinding   string          `json:"next_binding,omitempty"`
	NextRef       string          `json:"next_ref,omitempty"`
	NextDue       *time.Time      `json:"next_due,omitempty"`
	Transfer      *ExpiryTransfer `json:"transfer,omitempty"`
}

func (s *Store) ApplyExpiryDecisionTx(ctx context.Context, tx pgx.Tx, tenant string, d ExpiryDecision, seq uint64) error {
	if d.NoticeKey == "" || d.CertificateID == "" || d.OwnerID == "" || d.At.IsZero() || seq == 0 {
		return errors.New("store: incomplete certificate response")
	}
	if d.Recovery != nil {
		return s.applyExpiryRecoveryTx(ctx, tx, tenant, d, seq)
	}
	switch d.State {
	case "accepted", "handed_off":
		if d.ActorRef == "" {
			return errors.New("store: missing certificate responder")
		}
	case "escalated", "exhausted", "changed":
		if d.ActorRef != "" {
			return errors.New("store: automated transition attributed to a person")
		}
	default:
		return errors.New("store: unknown certificate response")
	}
	forwarded := d.State == "escalated" || d.State == "handed_off"
	if forwarded && (d.NextDue == nil || !d.NextDue.After(d.At) || d.NextPosition < 1 || d.NextPosition > 32 || d.NextBinding == "" || d.NextRef == "") {
		return errors.New("store: incomplete backup destination")
	}
	if t := d.Transfer; t != nil {
		nativeClaim := t.FromInterim && !t.Ownership.Interim && t.Ownership.IdentityID != "" && t.Ownership.Sequence == 0
		if d.State != "changed" || t.OwnerID == "" || t.Assignment == "" || (!nativeClaim && t.Ownership.Sequence <= 0) ||
			d.NextDue == nil || !d.NextDue.After(d.At) || d.NextPosition < 0 || d.NextPosition > 32 ||
			d.NextBinding == "" || d.NextRef == "" || d.NextKey == d.NoticeKey {
			return errors.New("store: incomplete replacement certificate responder")
		}
	}
	if (forwarded || d.State == "exhausted" || d.Transfer != nil) != (d.NextKey != "") {
		return errors.New("store: inconsistent certificate response destination")
	}
	_, err := tx.Exec(ctx, `INSERT INTO notification_responses
  (tenant_id,notice_key,certificate_id,owner_id,state,decided_at,actor_ref,next_key,last_event_sequence,accepted_at)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,CASE WHEN $5::text='accepted' THEN $6::timestamptz END)
  ON CONFLICT (tenant_id,notice_key) DO UPDATE SET
  recovery=NULL, recovery_sequence=NULL, state=EXCLUDED.state, decided_at=EXCLUDED.decided_at, actor_ref=EXCLUDED.actor_ref,
  next_key=EXCLUDED.next_key, last_event_sequence=EXCLUDED.last_event_sequence,
  accepted_at=coalesce(notification_responses.accepted_at,
    CASE WHEN notification_responses.state='accepted' THEN notification_responses.decided_at END,
    EXCLUDED.accepted_at)
  WHERE notification_responses.tenant_id=$1 AND notification_responses.last_event_sequence<EXCLUDED.last_event_sequence`,
		tenant, d.NoticeKey, d.CertificateID, d.OwnerID, d.State, d.At, d.ActorRef, d.NextKey, seq)
	return err
}

// A transfer makes a pending request due on the next sweep. The same
// predicate retires the UI action immediately and is checked again under
// lock before deciding. Existing deliveries predate the binding columns.
// Their original keys include the certificate UUID as the second field.
// An identity assignment is relevant only until a direct owner takes over.
const expiryTransferredSQL = `(o.destination='notification.expiry_owner' AND ` + expiryAssignmentChangedSQL + `)`

// Also used by the final team warning, which carries the exact binding
// of the unanswered personal notice. Re-attestation alone is not a move.
// Only an interim notice follows changes to the tenant's on-call choice.
// A direct owner or the latest discovery claim overrides it even when
// the same person answers both roles or the claim predates this shift.
const expiryAssignmentChangedSQL = `(CASE WHEN o.expiry_interim THEN
 NOT EXISTS (SELECT 1 FROM expiry_interim_responders ir
   WHERE ir.tenant_id=o.tenant_id AND ir.responder_id IS NOT NULL
     AND ir.last_event_sequence=o.expiry_owner_since_seq)
 OR EXISTS (SELECT 1 FROM certificates binding_cert
   WHERE binding_cert.tenant_id=o.tenant_id AND binding_cert.id=o.expiry_certificate_id
    AND (binding_cert.owner_id IS NOT NULL OR (binding_cert.fingerprint<>'' AND
      (SELECT claimed.owner_id FROM discovery_findings finding
       JOIN identities claimed ON claimed.tenant_id=finding.tenant_id AND claimed.id=finding.managed_identity_id
       WHERE finding.tenant_id=binding_cert.tenant_id AND finding.fingerprint=binding_cert.fingerprint
       ORDER BY finding.discovered_at DESC LIMIT 1) IS NOT NULL)))
 ELSE EXISTS (
 SELECT 1 FROM ownership_assignments a
 WHERE a.tenant_id=o.tenant_id
   AND a.inventory_id IN (
     'certificate/' || coalesce(o.expiry_certificate_id::text,split_part(o.idempotency_key,':',2)),
     'identity/' || o.expiry_identity_id::text)
   AND (CASE WHEN o.expiry_owner_since_seq IS NULL THEN a.assigned_at > o.created_at AND a.owner_since_seq IS DISTINCT FROM 0
             ELSE coalesce(a.owner_since_seq,a.last_event_seq) > o.expiry_owner_since_seq END)
) END)`

// ScheduleExpiryResponseTx arms a timer on the same outbox transaction as the notice.
// The timer stays armed until both the decision and any follow-up intent commit.
func (s *Store) ScheduleExpiryResponseTx(ctx context.Context, tx pgx.Tx, tenant, key, ref string, due time.Time, certificate string, binding *ExpiryAssignment) error {
	if due.IsZero() || ref == "" || certificate == "" {
		return errors.New("store: missing deadline or recipient")
	}
	var identity string
	var seq *int64
	if binding != nil {
		identity, seq = binding.IdentityID, &binding.Sequence
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox SET expiry_due_at=$3,expiry_responder_ref=$4,
    expiry_certificate_id=$5,expiry_identity_id=nullif($6,'')::uuid,expiry_owner_since_seq=$7,expiry_interim=$8
  WHERE tenant_id=$1 AND destination='notification.expiry_owner' AND idempotency_key=$2
  AND expiry_responder_ref IS NULL`, tenant, key, due, ref, certificate, identity, seq, binding != nil && binding.Interim)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("store: missing personal expiry delivery")
	}
	return err
}

func (s *Store) CompleteExpiryResponseTx(ctx context.Context, tx pgx.Tx, tenant string, id int64) error {
	_, err := tx.Exec(ctx, `UPDATE outbox SET expiry_due_at=NULL,expiry_contact_checked_at=NULL WHERE tenant_id=$1 AND id=$2 AND destination='notification.expiry_owner'`, tenant, id)
	return err
}

func (s *Store) LockExpiryNoticeTx(ctx context.Context, tx pgx.Tx, tenant string, id int64) (NotificationOutboxRecord, error) {
	var locked int64
	if err := tx.QueryRow(ctx, `SELECT id FROM outbox WHERE tenant_id=$1 AND id=$2 AND destination LIKE 'notification.%' FOR UPDATE`, tenant, id).Scan(&locked); err != nil {
		return NotificationOutboxRecord{}, err
	}
	return s.getNotificationOutboxTx(ctx, tx, tenant, locked)
}

const acceptedResponderChanged = `(m.status='offboarded' OR m.last_event_sequence>d.last_event_sequence OR EXISTS (
 SELECT 1 FROM tenant_custom_roles r
 WHERE r.tenant_id=m.tenant_id AND r.name=ANY(m.roles) AND r.event_sequence>d.last_event_sequence))`

// LockAcceptedResponderTx repeats the directory change check under the
// membership lock. An uncommitted or unrelated change is not grounds to
// notify another person. No directory names or addresses leave this lookup.
func (s *Store) LockAcceptedResponderTx(ctx context.Context, tx pgx.Tx, tenant, ref, key string) (int64, bool, error) {
	if err := s.LockTenantMemberSubjectRefTx(ctx, tx, tenant, ref); err != nil {
		return 0, false, err
	}
	var sequence int64
	var offboarded bool
	err := tx.QueryRow(ctx, `SELECT m.last_event_sequence,m.status='offboarded'
 FROM tenant_members m JOIN notification_responses d ON d.tenant_id=m.tenant_id AND d.actor_ref=m.subject_ref
 WHERE m.tenant_id=$1 AND m.subject_ref=$2 AND d.notice_key=$3 AND d.state='accepted'
 AND `+acceptedResponderChanged+` FOR SHARE OF m`, tenant, ref, key).Scan(&sequence, &offboarded)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return sequence, offboarded, err
}

// ExpiryRecoveryRequestPrefix identifies personal follow-ups to a reopened
// incident. Its event ID is independent of ordinary expiry and backup keys.
const ExpiryRecoveryRequestPrefix = "expiry-recovery:"

// RecoveryResponse is used after locking the original outbox row. Only an
// accepted reopening or its own subsequent requests can follow an old leaf.
func (r NotificationOutboxRecord) RecoveryResponse() bool {
	return r.Destination == "notification.expiry_owner" && ((r.Decision == "accepted" && r.ExpiryRecovery != nil && r.ExpiryRecovery.State == "reopened") ||
		strings.HasPrefix(r.IdempotencyKey, ExpiryRecoveryRequestPrefix))
}

// RecoveryDeliveryTx binds a follow-up to the recorded decision, recipient
// and exact outbox bytes. A supplied key alone cannot revive an old warning.
func (s *Store) RecoveryDeliveryTx(ctx context.Context, tx pgx.Tx, tenant, key, cert, ref string, payload []byte) (bool, error) {
	var current bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM outbox o JOIN notification_responses d
 ON d.tenant_id=o.tenant_id AND d.certificate_id=o.expiry_certificate_id AND d.next_key=o.idempotency_key
 WHERE o.tenant_id=$1 AND o.idempotency_key=$2 AND o.destination='notification.expiry_owner'
 AND o.expiry_certificate_id=$3 AND o.expiry_responder_ref=$4 AND o.payload=$5
 AND o.expiry_due_at IS NOT NULL AND d.state IN ('changed','escalated','handed_off'))`, tenant, key, cert, ref, payload).Scan(&current)
	return current, err
}

// A transfer can retire a pending notice before its replacement is
// eligible. A changed decision with no successor keeps that obligation
// open, even across an upgrade. Only actual assignment changes can
// revive it. Directory access changes matter for accepted decisions only.
const expiryTransferFrom = ` FROM notification_responses d
 JOIN outbox o ON o.tenant_id=d.tenant_id AND o.idempotency_key=d.notice_key
 JOIN certificates c ON c.tenant_id=d.tenant_id AND c.id=d.certificate_id
 LEFT JOIN tenant_members m ON m.tenant_id=d.tenant_id AND m.subject_ref=d.actor_ref`
const expiryTransferFilter = `d.next_key='' AND o.expiry_due_at IS NULL
 AND ((d.state='accepted' AND o.status='delivered' AND o.expiry_responder_ref=d.actor_ref)
      OR (d.state='changed' AND o.status<>'processing'))
 AND (o.expiry_certificate_id=c.id OR (o.expiry_certificate_id IS NULL AND split_part(o.idempotency_key,':',2)=c.id::text))
 AND ((` + endsInServiceSQL + ` AND c.not_after>$1) OR
      (c.status='superseded' AND c.not_after IS NOT NULL AND
        (d.recovery->>'state'='reopened' OR o.idempotency_key LIKE '` + ExpiryRecoveryRequestPrefix + `%')))
 AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
 AND o.destination='notification.expiry_owner' AND (` + expiryAssignmentChangedSQL + `
 OR (d.state='accepted' AND ` + acceptedResponderChanged + `))`

// Keep this batch separate from expiring deadlines. An assignment with
// no attested contact can wait for a correction without blocking other
// transfers, earlier alerts or the ordinary deadline queue.
func (s *Store) PendingExpiryTransfers(ctx context.Context, tenant string, now time.Time) ([]int64, error) {
	var ids []int64
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id`+expiryTransferFrom+`
 WHERE d.tenant_id=$2 AND `+expiryTransferFilter+`
 ORDER BY o.expiry_contact_checked_at NULLS FIRST,o.id LIMIT 100`, now, tenant)
		if err != nil {
			return err
		}
		var collectErr error
		ids, collectErr = pgx.CollectRows(rows, pgx.RowTo[int64])
		return collectErr
	})
	return ids, err
}

// This operational cursor only orders retries. It never changes a
// decision, recipient or delivery receipt.
func (s *Store) DeferAcceptedExpiryTransferTx(ctx context.Context, tx pgx.Tx, tenant string, id int64, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE outbox SET expiry_contact_checked_at=$3
 WHERE tenant_id=$1 AND id=$2 AND destination='notification.expiry_owner' AND expiry_due_at IS NULL`, tenant, id, now)
	return err
}

// One bounded batch per tenant and sweep. Read markers never stop a timer.
func (s *Store) DueExpiryResponses(ctx context.Context, tenant string, now time.Time) ([]int64, error) {
	var out []int64
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id FROM outbox o WHERE o.tenant_id=$1 AND o.expiry_due_at IS NOT NULL
    AND (o.expiry_due_at<=$2 OR `+expiryTransferredSQL+`)
    AND status<>'processing' ORDER BY expiry_due_at,id LIMIT 100`, tenant, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}

// NextExpiryReply finds the caller's earliest delivered, unanswered request
// independently of inbox pagination, read receipts and delivery status filters.
// The decision path locks and rechecks the same binding on accept or handoff.
func (s *Store) NextExpiryReply(ctx context.Context, tenantID, responderRef string) (*NotificationOutboxRecord, error) {
	if responderRef == "" {
		return nil, errors.New("store: missing expiry responder")
	}
	var result *NotificationOutboxRecord
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, notificationOutboxSelectSQL(`
			WHERE o.tenant_id = $1 AND o.expiry_responder_ref = $2
			  AND o.destination = 'notification.expiry_owner'
			  AND o.status = 'delivered' AND o.delivered_at IS NOT NULL
			  AND o.expiry_due_at > now() AND decision.notice_key IS NULL
			  AND responder.status = 'active' AND NOT `+expiryTransferredSQL+`
			ORDER BY o.expiry_due_at, o.id
			LIMIT 20`), tenantID, responderRef)
		if err != nil {
			return err
		}
		waiting, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (NotificationOutboxRecord, error) {
			return scanNotificationOutbox(row)
		})
		if err != nil {
			return err
		}
		if err := s.markClosedSitesTx(ctx, tx, tenantID, waiting); err != nil {
			return err
		}
		// A request about a closed site waits for no answer.
		for i := range waiting {
			if !waiting[i].SiteClosed {
				result = &waiting[i]
				break
			}
		}
		return nil
	})
	return result, err
}
