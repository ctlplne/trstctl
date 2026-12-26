// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Notification inbox conflict sentinels are mapped by the REST layer to 409.
var (
	ErrNotificationNotDead           = errors.New("store: notification is not dead")
	ErrNotificationAlreadyProcessing = errors.New("store: notification is already processing")
	ErrNotificationTestChanged       = errors.New("the destination changed, review the channel and queue a new test")
)

// NotificationOutboxRecord is the tenant-visible notification inbox projection.
// The delivery attempt state is read from outbox (AN-6); ReadAt is the
// event-sourced operator read receipt projection.
type NotificationOutboxRecord struct {
	ID             int64
	TenantID       string
	Destination    string
	Payload        []byte
	IdempotencyKey string
	Status         string
	OutboxStatus   string
	Attempts       int
	LastError      string
	// FailureChannel, FailureTarget and FailureDetail say which channel failed, the host and port
	// it was set to reach and the short code the receiver answered with.
	FailureChannel    string
	FailureTarget     string
	FailureDetail     string
	HasRetryHistory   bool
	CreatedAt         time.Time
	DeliveredAt       *time.Time
	ReadAt            *time.Time
	ExpiryDue         *time.Time
	ResponderRef      string
	Responder         string
	Decision          string
	DecidedAt         *time.Time
	DecidedBy         string
	NextNoticeID      *int64
	AwaitingTransfer  bool
	ExpiryTransferred bool
	ExpiryAcceptedAt  *time.Time
	ExpiryRecovery    *ExpiryRecovery
	// CertificateRenewed is true for an expiry notice whose certificate a newer one has replaced
	// wherever it was served.
	CertificateRenewed bool
	// IncidentEnded is true for a notice whose trouble has ended: a failed renewal whose identity
	// was deployed again afterward, or a wrong-certificate alert whose endpoint was checked and
	// found right.
	IncidentEnded bool
	// SiteClosed is true for a warning about a site that was taken out of service.
	SiteClosed bool
}

// NotificationReadReceipt is the payload projected from notification.read.
type NotificationReadReceipt struct {
	TenantID string
	OutboxID int64
	ReadAt   time.Time
}

// ListNotificationOutboxPage returns notification.* outbox rows for one tenant,
// decorated with their read receipt projection. status is the REST status
// vocabulary: pending, sent, dead, read, or empty for all.
func (s *Store) ListNotificationOutboxPage(ctx context.Context, tenantID string, afterID int64, limit int, status string) ([]NotificationOutboxRecord, error) {
	return s.ListNotificationOutboxPageWithOrder(ctx, tenantID, afterID, limit, status, false)
}

// ListNotificationOutboxPageWithOrder uses the same stable ID cursor in either
// direction. Newest-first starts at zero and continues strictly below the last ID.
func (s *Store) ListNotificationOutboxPageWithOrder(ctx context.Context, tenantID string, afterID int64, limit int, status string, newestFirst bool) ([]NotificationOutboxRecord, error) {
	return s.ListNotificationOutboxCasePage(ctx, tenantID, afterID, limit, status, newestFirst, "")
}

// ListNotificationOutboxCasePage is ListNotificationOutboxPageWithOrder limited,
// when expiryCase names a certificate, to that certificate's expiry case: every
// notice whose key is expiry[-kind]:<certificate>[:...] (B3-05). The caller
// passes a canonical UUID, so the pattern holds no other metacharacters.
func (s *Store) ListNotificationOutboxCasePage(ctx context.Context, tenantID string, afterID int64, limit int, status string, newestFirst bool, expiryCase string) ([]NotificationOutboxRecord, error) {
	comparison, direction := "o.id > $2", "ASC"
	if newestFirst {
		comparison, direction = "($2 = 0 OR o.id < $2)", "DESC"
	}
	var out []NotificationOutboxRecord
	status = normalizeNotificationInboxStatus(status)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, notificationOutboxSelectSQL(`
			  WHERE o.tenant_id = $1
			    AND o.destination LIKE 'notification.%'
			    AND `+comparison+`
			    AND ($3 = '' OR `+notificationStatusExpr()+` = $3)
			    AND ($5 = '' OR o.idempotency_key ~ ('^expiry(-[a-z-]+)?:' || $5 || '(:|$)'))
			  ORDER BY o.id `+direction+`
			  LIMIT $4`),
			tenantID, afterID, status, limit, expiryCase)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanNotificationOutbox(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return s.markClosedSitesTx(ctx, tx, tenantID, out)
	})
	return out, err
}

// GetNotificationOutbox returns one tenant-scoped notification.* outbox row.
func (s *Store) GetNotificationOutbox(ctx context.Context, tenantID string, id int64) (NotificationOutboxRecord, error) {
	var out NotificationOutboxRecord
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		r, err := s.getNotificationOutboxTx(ctx, tx, tenantID, id)
		if err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

// ApplyNotificationReadTx projects a notification.read event. Replays are
// idempotent and keep the latest read timestamp.
func (s *Store) ApplyNotificationReadTx(ctx context.Context, tx pgx.Tx, rec NotificationReadReceipt) error {
	if rec.TenantID == "" || rec.OutboxID <= 0 {
		return fmt.Errorf("store: notification read receipt requires tenant and outbox id")
	}
	if rec.ReadAt.IsZero() {
		rec.ReadAt = time.Now().UTC()
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO notification_reads (tenant_id, outbox_id, read_at)
		      VALUES ($1, $2, $3)
		 ON CONFLICT (tenant_id, outbox_id) DO UPDATE
		      SET read_at = GREATEST(notification_reads.read_at, EXCLUDED.read_at)`,
		rec.TenantID, rec.OutboxID, rec.ReadAt.UTC())
	return err
}

func (s *Store) getNotificationOutboxTx(ctx context.Context, tx pgx.Tx, tenantID string, id int64) (NotificationOutboxRecord, error) {
	row := tx.QueryRow(ctx, notificationOutboxSelectSQL(`
		  WHERE o.tenant_id = $1
		    AND o.id = $2
		    AND o.destination LIKE 'notification.%'`),
		tenantID, id)
	record, err := scanNotificationOutbox(row)
	if err != nil {
		return record, err
	}
	records := []NotificationOutboxRecord{record}
	err = s.markClosedSitesTx(ctx, tx, tenantID, records)
	return records[0], err
}

type notificationOutboxScanner interface {
	Scan(dest ...any) error
}

func scanNotificationOutbox(row notificationOutboxScanner) (NotificationOutboxRecord, error) {
	var r NotificationOutboxRecord
	err := row.Scan(&r.ID, &r.TenantID, &r.Destination, &r.Payload, &r.IdempotencyKey,
		&r.Status, &r.OutboxStatus, &r.Attempts, &r.LastError, &r.FailureChannel, &r.FailureTarget, &r.FailureDetail, &r.HasRetryHistory, &r.CreatedAt, &r.DeliveredAt, &r.ReadAt, &r.ExpiryDue, &r.ResponderRef, &r.Responder, &r.Decision, &r.DecidedAt, &r.DecidedBy, &r.NextNoticeID, &r.AwaitingTransfer, &r.ExpiryTransferred, &r.ExpiryAcceptedAt, &r.ExpiryRecovery, &r.CertificateRenewed, &r.IncidentEnded)
	return r, err
}

// endpointRecoveredSQL is true when the endpoint that a verification alert in o names was
// observed again after the alert, from the same vantage, and served the right certificate.
const endpointRecoveredSQL = `EXISTS (SELECT 1 FROM endpoint_verifications v
	 WHERE v.tenant_id = o.tenant_id AND v.reached AND v.mismatch = '' AND v.last_checked_at > o.created_at
	   AND v.address = convert_from(o.payload, 'UTF8')::jsonb->>'endpoint_address'
	   AND v.vantage = convert_from(o.payload, 'UTF8')::jsonb->>'vantage')`

// renewalRecoveredSQL is true when the identity that a renewal-failure notice in o names was
// deployed again after the notice. The transitions are read by their primary key.
const renewalRecoveredSQL = `EXISTS (SELECT 1 FROM identity_transitions t
	 WHERE t.tenant_id = o.tenant_id AND t.to_state = 'deployed' AND t.occurred_at >= o.created_at
	   AND t.identity_id = (convert_from(o.payload, 'UTF8')::jsonb->>'identity_id')::uuid)`

// certificateSupersededSQL is true when the certificate that an expiry notice in o names has
// been replaced by a newer one, and no endpoint still serves it. Use it only where o is an
// expiry notice, whose payload is JSON.
const certificateSupersededSQL = `EXISTS (SELECT 1 FROM certificates c
	 WHERE c.tenant_id = o.tenant_id AND c.status = 'superseded' AND NOT ` + servedThoughReplacedSQL + `
	   AND c.id::text = convert_from(o.payload, 'UTF8')::jsonb->>'certificate_id')`

func notificationOutboxSelectSQL(where string) string {
	return `SELECT o.id,
	              o.tenant_id::text,
	              o.destination,
	              o.payload,
	              o.idempotency_key,
	              ` + notificationStatusExpr() + ` AS notification_status,
	              o.status,
	              o.attempts,
	              COALESCE(o.last_error, ''),
	              CASE WHEN o.last_error IS NULL THEN '' ELSE COALESCE(o.last_error_facts->0->>'channel', '') END,
	              CASE WHEN o.last_error IS NULL THEN '' ELSE COALESCE(o.last_error_facts->0->>'target', '') END,
	              CASE WHEN o.last_error IS NULL THEN '' ELSE COALESCE(o.last_error_facts->0->>'detail', '') END,
	              o.notification_retry_id IS NOT NULL,
	              o.created_at,
	              o.delivered_at,
	              nr.read_at, o.expiry_due_at, coalesce(o.expiry_responder_ref,''),
                  CASE WHEN responder.display_name LIKE '%@%' THEN '' ELSE coalesce(responder.display_name,'') END, coalesce(decision.state,''),decision.decided_at,CASE WHEN actor.display_name LIKE '%@%' THEN '' ELSE coalesce(actor.display_name,'') END,following.id,
                  coalesce(decision.state='changed' AND decision.next_key='',false),
                  ` + expiryTransferredSQL + `,
                  coalesce(decision.accepted_at,CASE WHEN decision.state='accepted' THEN decision.decided_at END),decision.recovery,
                  coalesce(CASE WHEN o.destination IN ('notification.expiry','notification.expiry_owner') THEN ` + certificateSupersededSQL + ` END,false),
                  coalesce(CASE o.destination WHEN 'notification.renewal_failure' THEN ` + renewalRecoveredSQL + `
                       WHEN 'notification.verification' THEN ` + endpointRecoveredSQL + ` END,false)
             FROM outbox o
        LEFT JOIN notification_responses decision
               ON decision.tenant_id=o.tenant_id AND decision.notice_key=o.idempotency_key
              AND o.destination='notification.expiry_owner'
        LEFT JOIN tenant_members responder
               ON responder.tenant_id=o.tenant_id AND responder.subject_ref=o.expiry_responder_ref
        LEFT JOIN tenant_members actor
               ON actor.tenant_id=o.tenant_id AND actor.subject_ref=nullif(decision.actor_ref,'')
        LEFT JOIN outbox following
               ON following.tenant_id=o.tenant_id AND following.idempotency_key=nullif(decision.next_key,'')
              AND following.destination IN ('notification.expiry_owner','notification.expiry')
	    LEFT JOIN notification_reads nr
	           ON nr.tenant_id = o.tenant_id
	          AND nr.outbox_id = o.id` + where
}

// Always expose exhausted deliveries in the retry queue, even if an
// operator read the alert before the last attempt. Keep read_at as evidence.
func notificationStatusExpr() string {
	return `CASE
	           WHEN o.status = 'failed' THEN 'dead'
	           WHEN o.status = 'cancelled' THEN 'canceled'
	           WHEN nr.read_at IS NOT NULL THEN 'read'
	           WHEN o.status = 'delivered' THEN 'sent'
	           WHEN o.status = 'processing' THEN 'pending'
	           ELSE o.status
	       END`
}

func normalizeNotificationInboxStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "sent", "dead", "read", NotificationCanceled:
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return ""
	}
}
