// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// NotificationChannelHealth is what the outbox says about one channel that has a notice waiting
// after a failed attempt. A channel that has nothing waiting has no row: it delivered, or it has
// nothing to deliver.
type NotificationChannelHealth struct {
	Channel string
	// Failures is the highest number of attempts any waiting notice of the channel has had.
	Failures int
	// Waiting is how many notices wait for the channel.
	Waiting int
	// Since is when the oldest of those notices was queued.
	Since time.Time
	// Class, Target and Detail come from the latest failed attempt.
	Class  string
	Target string
	Detail string
	// LastDeliveredAt is the channel's latest receipt, nil when it never delivered.
	LastDeliveredAt *time.Time
}

// NotificationChannelHealth lists the channels of a tenant whose notices wait after a failed
// attempt, the busiest first. It reads the outbox and the delivery receipts only. A notice from
// before the channel's last delivery says nothing about the channel now: one that was given up in an
// outage long ago stays in the queue. Neither does one that the mail server refused for one person's address.
func (s *Store) NotificationChannelHealth(ctx context.Context, tenantID string) ([]NotificationChannelHealth, error) {
	var out []NotificationChannelHealth
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
WITH waiting AS (
  SELECT o.id, o.attempts, o.created_at, f.value AS fact
    FROM outbox o, jsonb_array_elements(o.last_error_facts) f
   WHERE o.tenant_id = $1 AND o.destination LIKE 'notification.%'
     AND o.status IN ('pending', 'processing', 'failed')
     AND o.last_error IS NOT NULL AND o.last_error_facts IS NOT NULL
     AND coalesce(f.value->>'class', '') <> '`+NotificationMailRecipientRefused+`'
     AND NOT EXISTS (SELECT 1 FROM notification_delivery_receipts later
          WHERE later.tenant_id = $1 AND later.channel = f.value->>'channel' AND later.delivered_at > o.created_at))
SELECT w.channel, w.failures, w.waiting, w.since,
       coalesce(latest.fact->>'class', ''), coalesce(latest.fact->>'target', ''), coalesce(latest.fact->>'detail', ''),
       (SELECT max(r.delivered_at) FROM notification_delivery_receipts r
         WHERE r.tenant_id = $1 AND r.channel = w.channel)
  FROM (SELECT fact->>'channel' AS channel, max(attempts) AS failures, count(*) AS waiting, min(created_at) AS since
          FROM waiting GROUP BY 1) w
  JOIN LATERAL (SELECT fact FROM waiting WHERE fact->>'channel' = w.channel ORDER BY attempts DESC, id DESC LIMIT 1) latest ON true
 ORDER BY w.waiting DESC, w.channel`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h NotificationChannelHealth
			if err := rows.Scan(&h.Channel, &h.Failures, &h.Waiting, &h.Since, &h.Class, &h.Target, &h.Detail, &h.LastDeliveredAt); err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}
