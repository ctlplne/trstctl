// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// NotificationChannel is the tenant-scoped read model for notification channel
// configuration. It stores only endpoint metadata and credential references,
// never credential values.
type NotificationChannel struct {
	TenantID    string
	ID          string
	ChannelType string
	Label       string
	EndpointURL string
	// EndpointURLSealed is the full endpoint sealed under the tenant key. When
	// set, EndpointURL holds only the redacted form. Rows projected before
	// C0294 have it empty and EndpointURL is the clear URL.
	EndpointURLSealed []byte
	CredentialRef     string
	ConfiguredBy      string
	ConfiguredByRef   string
	Enabled           bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// ListNotificationChannels returns one tenant's authored notification channels.
// The tenant_id predicate is intentionally in SQL and RLS enforces isolation.
func (s *Store) ListNotificationChannels(ctx context.Context, tenantID string) ([]NotificationChannel, error) {
	var out []NotificationChannel
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, id, channel_type, label, endpoint_url, endpoint_url_sealed, credential_ref, configured_by, configured_by_ref, enabled, created_at, updated_at
			   FROM notification_channels
			  WHERE tenant_id = $1
			  ORDER BY label, id`,
			tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ch NotificationChannel
			if err := scanNotificationChannel(rows, &ch); err != nil {
				return err
			}
			out = append(out, ch)
		}
		return rows.Err()
	})
	return out, err
}

// GetNotificationChannel loads one tenant-scoped notification channel.
func (s *Store) GetNotificationChannel(ctx context.Context, tenantID, id string) (NotificationChannel, error) {
	var out NotificationChannel
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanNotificationChannel(tx.QueryRow(ctx,
			`SELECT tenant_id::text, id, channel_type, label, endpoint_url, endpoint_url_sealed, credential_ref, configured_by, configured_by_ref, enabled, created_at, updated_at
			   FROM notification_channels
			  WHERE tenant_id = $1 AND id = $2`,
			tenantID, id), &out)
	})
	return out, err
}

// ApplyNotificationChannelUpsertedTx projects a notification.channel.upserted
// event. Replays are idempotent.
func (s *Store) ApplyNotificationChannelUpsertedTx(ctx context.Context, tx pgx.Tx, ch NotificationChannel) error {
	if ch.TenantID == "" || ch.ID == "" || ch.ChannelType == "" || ch.Label == "" {
		return errors.New("store: notification channel requires tenant, id, type, and label")
	}
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = time.Now().UTC()
	}
	if ch.UpdatedAt.IsZero() {
		ch.UpdatedAt = ch.CreatedAt
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO notification_channels (
		     tenant_id, id, channel_type, label, endpoint_url, endpoint_url_sealed, credential_ref, configured_by, configured_by_ref, enabled, created_at, updated_at
		 )
		 VALUES ($1, $2, $3, $4, $5, $12, $6, $7, $8, $9, $10, $11)
		 ON CONFLICT (tenant_id, id) DO UPDATE
		      SET channel_type = EXCLUDED.channel_type,
		          label = EXCLUDED.label,
		          endpoint_url = EXCLUDED.endpoint_url,
		          endpoint_url_sealed = EXCLUDED.endpoint_url_sealed,
		          credential_ref = EXCLUDED.credential_ref,
		          configured_by = EXCLUDED.configured_by,
		          configured_by_ref = EXCLUDED.configured_by_ref,
		          enabled = EXCLUDED.enabled,
		          updated_at = EXCLUDED.updated_at`,
		ch.TenantID, ch.ID, ch.ChannelType, ch.Label, ch.EndpointURL, ch.CredentialRef, ch.ConfiguredBy, ch.ConfiguredByRef, ch.Enabled, ch.CreatedAt.UTC(), ch.UpdatedAt.UTC(), sealedOrEmpty(ch.EndpointURLSealed))
	if err != nil || !ch.Enabled {
		return err
	}
	// Notices that wait for a channel go out now, not at their next look.
	_, err = tx.Exec(ctx,
		`UPDATE outbox SET next_attempt_at = now()
		  WHERE tenant_id = $1 AND status = 'pending' AND last_error = $2 AND destination LIKE 'notification.%'`,
		ch.TenantID, "notification_receiver_not_configured")
	return err
}

// DeleteNotificationChannelTx projects a notification.channel.deleted event.
// Deleting an already-missing channel is replay-safe.
func (s *Store) DeleteNotificationChannelTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	if tenantID == "" || id == "" {
		return errors.New("store: notification channel delete requires tenant and id")
	}
	_, err := tx.Exec(ctx,
		`DELETE FROM notification_channels
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id)
	return err
}

func scanNotificationChannel(row rowScanner, ch *NotificationChannel) error {
	return row.Scan(
		&ch.TenantID,
		&ch.ID,
		&ch.ChannelType,
		&ch.Label,
		&ch.EndpointURL,
		&ch.EndpointURLSealed,
		&ch.CredentialRef,
		&ch.ConfiguredBy,
		&ch.ConfiguredByRef,
		&ch.Enabled,
		&ch.CreatedAt,
		&ch.UpdatedAt,
	)
}

func sealedOrEmpty(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// AnyNotificationChannelEnabled reports whether any tenant has an enabled
// notification channel that it added in the console.
func (s *Store) AnyNotificationChannelEnabled(ctx context.Context) (bool, error) {
	var found bool
	err := s.SystemPool().QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the start asks whether any tenant has a channel before it says that warnings reach no one; it reads one boolean and no tenant, label or address.
		`SELECT EXISTS (SELECT 1 FROM notification_channels WHERE enabled)`).Scan(&found)
	return found, err
}
