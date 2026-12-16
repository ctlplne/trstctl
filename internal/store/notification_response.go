// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExpiryDecision is the immutable decision for a single personal delivery.
// The next recipient is a tenant-bound reference, never a delivery address.
// Queue metadata can be reconstructed after a lost transaction from this
// decision and the original personal notice.
type ExpiryDecision struct {
	NoticeKey     string     `json:"notice_key"`
	CertificateID string     `json:"certificate_id"`
	OwnerID       string     `json:"owner_id"`
	State         string     `json:"state"`
	At            time.Time  `json:"at"`
	ActorRef      string     `json:"actor_ref,omitempty"`
	NextKey       string     `json:"next_key,omitempty"`
	NextPosition  int        `json:"next_position,omitempty"`
	NextBinding   string     `json:"next_binding,omitempty"`
	NextRef       string     `json:"next_ref,omitempty"`
	NextDue       *time.Time `json:"next_due,omitempty"`
}

func (s *Store) ApplyExpiryDecisionTx(ctx context.Context, tx pgx.Tx, tenant string, d ExpiryDecision, seq uint64) error {
	if d.NoticeKey == "" || d.CertificateID == "" || d.OwnerID == "" || d.At.IsZero() || seq == 0 {
		return errors.New("store: incomplete certificate response")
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
	if (forwarded || d.State == "exhausted") != (d.NextKey != "") {
		return errors.New("store: inconsistent certificate response destination")
	}
	_, err := tx.Exec(ctx, `INSERT INTO notification_responses
  (tenant_id,notice_key,certificate_id,owner_id,state,decided_at,actor_ref,next_key,last_event_sequence)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
  ON CONFLICT (tenant_id,notice_key) DO UPDATE SET
  state=EXCLUDED.state, decided_at=EXCLUDED.decided_at, actor_ref=EXCLUDED.actor_ref,
  next_key=EXCLUDED.next_key, last_event_sequence=EXCLUDED.last_event_sequence
  WHERE notification_responses.tenant_id=$1 AND notification_responses.last_event_sequence<EXCLUDED.last_event_sequence`,
		tenant, d.NoticeKey, d.CertificateID, d.OwnerID, d.State, d.At, d.ActorRef, d.NextKey, seq)
	return err
}

// ScheduleExpiryResponseTx arms a timer on the same outbox transaction as the notice.
// The timer stays armed until both the decision and any follow-up intent commit.
func (s *Store) ScheduleExpiryResponseTx(ctx context.Context, tx pgx.Tx, tenant, key, ref string, due time.Time) error {
	if due.IsZero() || ref == "" {
		return errors.New("store: missing deadline or recipient")
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox SET expiry_due_at=$3,expiry_responder_ref=$4
  WHERE tenant_id=$1 AND destination='notification.expiry_owner' AND idempotency_key=$2
  AND expiry_responder_ref IS NULL`, tenant, key, due, ref)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("store: missing personal expiry delivery")
	}
	return err
}

func (s *Store) CompleteExpiryResponseTx(ctx context.Context, tx pgx.Tx, tenant string, id int64) error {
	_, err := tx.Exec(ctx, `UPDATE outbox SET expiry_due_at=NULL WHERE tenant_id=$1 AND id=$2 AND destination='notification.expiry_owner'`, tenant, id)
	return err
}

func (s *Store) LockExpiryNoticeTx(ctx context.Context, tx pgx.Tx, tenant string, id int64) (NotificationOutboxRecord, error) {
	var locked int64
	if err := tx.QueryRow(ctx, `SELECT id FROM outbox WHERE tenant_id=$1 AND id=$2 AND destination LIKE 'notification.%' FOR UPDATE`, tenant, id).Scan(&locked); err != nil {
		return NotificationOutboxRecord{}, err
	}
	return getNotificationOutboxTx(ctx, tx, tenant, locked)
}

// One bounded batch per tenant and sweep. Read markers never stop a timer.
func (s *Store) DueExpiryResponses(ctx context.Context, tenant string, now time.Time) ([]int64, error) {
	var out []int64
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM outbox WHERE tenant_id=$1 AND expiry_due_at<=$2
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
