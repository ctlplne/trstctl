// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExpiryRecovery is independent of the original, personal acceptance.
// A reopened case retains who accepted it, the earlier proof and both times.
// Version identifies this exact transition without revealing stream offsets.
type ExpiryRecovery struct {
	State          string     `json:"state"`
	Version        string     `json:"version"`
	IdentityID     string     `json:"identity_id"`
	SuccessorID    string     `json:"successor_id"`
	ReviewID       string     `json:"review_id"`
	Servers        int        `json:"servers"`
	EvidenceSHA256 string     `json:"evidence_sha256"`
	ResolvedAt     time.Time  `json:"resolved_at"`
	ReopenedAt     *time.Time `json:"reopened_at,omitempty"`
}

func (s *Store) applyExpiryRecoveryTx(ctx context.Context, tx pgx.Tx, tenant string, d ExpiryDecision, seq uint64) error {
	r := d.Recovery
	if r == nil || r.State != d.State || r.IdentityID == "" || r.SuccessorID == "" || r.SuccessorID == d.CertificateID ||
		r.ReviewID == "" || r.Version == "" || r.Servers < 1 || r.Servers > MaxApplicationBackends || len(r.EvidenceSHA256) != 64 ||
		r.ResolvedAt.IsZero() || d.NextKey != "" || d.NextDue != nil || d.NextRef != "" || d.Transfer != nil || d.NextPosition != 0 || d.NextBinding != "" {
		return errors.New("store: incomplete expiry recovery evidence")
	}
	if _, err := hex.DecodeString(r.EvidenceSHA256); err != nil {
		return err
	}
	switch d.State {
	case "resolved":
		if d.ActorRef == "" || r.ReopenedAt != nil || !d.At.Equal(r.ResolvedAt) {
			return errors.New("store: invalid expiry resolution")
		}
	case "reopened":
		if d.ActorRef != "" || r.ReopenedAt == nil || !d.At.Equal(*r.ReopenedAt) || d.At.Before(r.ResolvedAt) {
			return errors.New("store: invalid automatic reopening")
		}
	default:
		return errors.New("store: unexpected expiry recovery state")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE notification_responses SET recovery=$6::jsonb,recovery_sequence=$7
 WHERE tenant_id=$1 AND notice_key=$2 AND certificate_id=$3 AND owner_id=$4
 AND state='accepted' AND last_event_sequence<$7 AND coalesce(recovery_sequence,0)<$7
 AND (( $5<>'' AND actor_ref=$5 AND (recovery IS NULL OR recovery->>'state'='reopened'))
   OR ($5='' AND recovery->>'state'='resolved'
     AND recovery-'version'-'state'=($6::jsonb-'version'-'reopened_at'-'state')))`,
		tenant, d.NoticeKey, d.CertificateID, d.OwnerID, d.ActorRef, raw, seq)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var replay bool
	if err := tx.QueryRow(ctx, `SELECT greatest(last_event_sequence,recovery_sequence)>=$3 FROM notification_responses
 WHERE tenant_id=$1 AND notice_key=$2`, tenant, d.NoticeKey, seq).Scan(&replay); err != nil {
		return err
	}
	if !replay {
		return errors.New("store: expiry recovery has no matching decision")
	}
	return nil
}

// Keep resolved notices in the scheduler after the old leaf is superseded.
// The outbox cursor only controls fairness and never changes the decision.
const resolvedExpiryFrom = ` FROM notification_responses d
 JOIN outbox o ON o.tenant_id=d.tenant_id AND o.idempotency_key=d.notice_key
 AND o.destination='notification.expiry_owner' AND o.status='delivered'
 AND d.state='accepted' AND d.recovery->>'state'='resolved'`

func (s *Store) ResolvedExpiryNotices(ctx context.Context, tenant string) ([]int64, error) {
	var ids []int64
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id`+resolvedExpiryFrom+` WHERE d.tenant_id=$1
 ORDER BY o.expiry_contact_checked_at NULLS FIRST,o.id LIMIT 100`, tenant)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[int64])
		return err
	})
	return ids, err
}

// ReopenedExpiryNoticeTx binds a reminder to the original accepted notice
// and the exact reopening. A retry after a later decision cannot send it.
func (s *Store) ReopenedExpiryNoticeTx(ctx context.Context, tx pgx.Tx, tenant, certificate, version string) (NotificationOutboxRecord, error) {
	var id int64
	if err := tx.QueryRow(ctx, `SELECT o.id FROM notification_responses d
 JOIN outbox o ON o.tenant_id=d.tenant_id AND o.idempotency_key=d.notice_key
 WHERE d.tenant_id=$1 AND d.certificate_id=$2 AND d.state='accepted' AND d.recovery->>'state'='reopened'
 AND d.recovery->>'version'=$3 AND o.destination='notification.expiry_owner'
 AND o.status='delivered' AND o.expiry_responder_ref=d.actor_ref FOR SHARE OF o,d`, tenant, certificate, version).Scan(&id); err != nil {
		return NotificationOutboxRecord{}, err
	}
	return getNotificationOutboxTx(ctx, tx, tenant, id)
}
