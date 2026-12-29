// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/tenantview"
)

// ExpiryReopeningInactive is a local refusal before any receiver was contacted.
const ExpiryReopeningInactive = "notification_expiry_reopening_inactive"

// OutboxCanceled is the stored end state of a command that was not sent on purpose, and
// NotificationCanceled is what a person reads for a notice that ended so.
const (
	OutboxCanceled       = "cancelled"
	NotificationCanceled = "canceled"
)

// NotificationNoChannelExpired is how a notice ends that waited two weeks for a notification channel.
const NotificationNoChannelExpired = "notification_no_channel_expired"

var ErrExpiryReopeningInactive = errors.New("this expiry reminder is no longer current. Review the latest certificate decision")

// ErrNotificationSiteClosed refuses to send a warning about a site that was taken out of service.
var ErrNotificationSiteClosed = errors.New("the site was taken out of service, so this warning is not sent")

func InactiveExpiryReminder(destination, key, reason string) bool {
	return reason == ExpiryReopeningInactive && (destination == "notification.expiry_owner" && strings.HasPrefix(key, "expiry-reopened-owner:") ||
		destination == "notification.expiry" && strings.HasPrefix(key, "expiry-reopened:"))
}

// NotificationRetry is the immutable part of a manual delivery request.
// The event envelope records the authenticated operator and clock. The
// notification ID is the very same tenant-visible number as the inbox.
type NotificationRetry struct {
	NotificationID   string `json:"notification_id"`
	PreviousAttempts int    `json:"previous_attempts"`
	FailureClass     string `json:"failure_class"`
	DeliveryDigest   string `json:"delivery_digest"`
	PreviousRetry    string `json:"previous_retry,omitempty"`
}

// The closed classes of a notification mail that did not reach the relay's
// mailbox. They say where the exchange stopped; the relay's own words never
// become one.
const (
	NotificationMailUnreachable      = "notification_mail_unreachable"
	NotificationMailNameNotFound     = "notification_mail_name_not_found"
	NotificationMailTLSRefused       = "notification_mail_tls_refused"
	NotificationMailSignInRefused    = "notification_mail_sign_in_refused"
	NotificationMailRecipientRefused = "notification_mail_recipient_refused"
	NotificationMailRefused          = "notification_mail_refused"
)

// The closed classes of a notice that did not reach a chat, ticket, webhook or
// collector channel. Like the mail classes they say where the exchange stopped;
// the receiver's address, credential and answer never become one.
const (
	NotificationChannelUnreachable   = "notification_channel_unreachable"
	NotificationChannelNameNotFound  = "notification_channel_name_not_found"
	NotificationChannelTLSRefused    = "notification_channel_tls_refused"
	NotificationChannelSignInRefused = "notification_channel_sign_in_refused"
	NotificationChannelRefused       = "notification_channel_refused"
)

// NotificationFailureClass limits provider errors to known delivery categories
// before they enter audit or MCP evidence. Older rows can contain private text.
func NotificationFailureClass(raw string) string {
	switch raw {
	case "notification_receiver_not_configured", NotificationNoChannelExpired, "notification_destination_blocked",
		"notification_expiry_contact_changed", "notification_test_destination_changed",
		"notification_receipt_binding_conflict", "notification_approval_inactive", "external_delivery_timeout", ClosedSiteNotification,
		"external_delivery_canceled", "delivery_deferred",
		NotificationMailUnreachable, NotificationMailNameNotFound, NotificationMailTLSRefused,
		NotificationMailSignInRefused, NotificationMailRecipientRefused, NotificationMailRefused,
		NotificationChannelUnreachable, NotificationChannelNameNotFound, NotificationChannelTLSRefused,
		NotificationChannelSignInRefused, NotificationChannelRefused:
		return raw
	default:
		return "external_delivery_failed"
	}
}

// LockNotificationRetryTx reads the prior failure under the same row lock
// as the dispatcher. Pending requests are harmless no-ops.
func (s *Store) LockNotificationRetryTx(ctx context.Context, tx pgx.Tx, tenant string, id int64) (NotificationRetry, bool, error) {
	return s.lockNotificationRetryTx(ctx, tx, tenant, id, nil)
}

// LockNotificationRetryCommandTx also returns the original destination,
// key and payload for checks against live state. A replay must only apply
// the immutable retry event and must never repeat those live checks.
func (s *Store) LockNotificationRetryCommandTx(ctx context.Context, tx pgx.Tx, tenant string, id int64) (NotificationRetry, NotificationOutboxRecord, bool, error) {
	var target NotificationOutboxRecord
	request, eligible, err := s.lockNotificationRetryTx(ctx, tx, tenant, id, &target)
	return request, target, eligible, err
}

func (s *Store) lockNotificationRetryTx(ctx context.Context, tx pgx.Tx, tenant string, id int64, target *NotificationOutboxRecord) (NotificationRetry, bool, error) {
	var r NotificationRetry
	var status, destination, key, reason string
	var payload []byte
	err := tx.QueryRow(ctx, `SELECT status,destination,idempotency_key,payload,attempts,coalesce(last_error,''),coalesce(notification_retry_id,'')
 FROM outbox WHERE tenant_id=$1 AND id=$2 AND destination LIKE 'notification.%' FOR UPDATE`, tenant, id).Scan(&status, &destination, &key, &payload, &r.PreviousAttempts, &reason, &r.PreviousRetry)
	if err != nil {
		return r, false, err
	}
	if InactiveExpiryReminder(destination, key, reason) {
		return r, false, ErrExpiryReopeningInactive
	}
	if reason == ClosedSiteNotification {
		return r, false, ErrNotificationSiteClosed
	}
	if destination == "notification.test" && reason == "notification_test_destination_changed" {
		return r, false, ErrNotificationTestChanged
	}
	switch status {
	case "pending":
		return r, false, nil
	case "processing":
		return r, false, ErrNotificationAlreadyProcessing
	case "failed":
	default:
		return r, false, ErrNotificationNotDead
	}
	masked := tenantview.MaskID(tenant, tenantview.OutboxID, id)
	if masked <= 0 || r.PreviousAttempts < 0 {
		return r, false, ErrIdempotencyConflict
	}
	r.NotificationID = strconv.FormatInt(masked, 10)
	r.FailureClass = NotificationFailureClass(reason)
	// PostgreSQL text cannot contain a NUL. Keep the delivery key, message
	// and destination out of the event while binding all three to this row.
	r.DeliveryDigest = crypto.SHA256Hex([]byte(tenant + "\x00" + destination + "\x00" + key + "\x00" + crypto.SHA256Hex(payload)))
	if target != nil {
		*target = NotificationOutboxRecord{ID: id, TenantID: tenant, Destination: destination, IdempotencyKey: key, Payload: payload}
	}
	return r, true, nil
}

// ApplyNotificationRetryTx advances exactly one generation of an existing
// outbox command. Never recreate a pruned delivery or refund a later failure,
// even when two consecutive cycles stop with identical errors and counts.
func (s *Store) ApplyNotificationRetryTx(ctx context.Context, tx pgx.Tx, tenant, eventID string, r NotificationRetry) error {
	masked, err := strconv.ParseInt(r.NotificationID, 10, 64)
	id, ok := tenantview.UnmaskID(tenant, tenantview.OutboxID, masked)
	if err != nil || !ok || id <= 0 || eventID == "" || eventID == r.PreviousRetry || r.PreviousAttempts < 0 || r.FailureClass != NotificationFailureClass(r.FailureClass) || len(r.DeliveryDigest) != 64 {
		return fmt.Errorf("store: invalid notification retry")
	}
	current, eligible, err := s.LockNotificationRetryTx(ctx, tx, tenant, id)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotificationNotDead) || errors.Is(err, ErrExpiryReopeningInactive) || errors.Is(err, ErrNotificationSiteClosed) || errors.Is(err, ErrNotificationTestChanged) || errors.Is(err, ErrNotificationAlreadyProcessing) {
		return nil
	}
	if err != nil {
		return err
	}
	if !eligible || current.PreviousRetry != r.PreviousRetry {
		return nil
	}
	if current != r {
		return ErrIdempotencyConflict
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox SET status='pending',attempts=0,next_attempt_at=now(),worker_id=NULL,lease_until=NULL,notification_retry_id=$3
 WHERE tenant_id=$1 AND id=$2 AND status='failed' AND destination LIKE 'notification.%' AND coalesce(notification_retry_id,'')=$4`, tenant, id, eventID, r.PreviousRetry)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrIdempotencyConflict
	}
	return err
}
