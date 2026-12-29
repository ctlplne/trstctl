-- A notice that was not sent on purpose (its approval was answered first, its
-- site was closed, or its reminder was overtaken) ends like any other command
-- that was withdrawn, not as failed. Rows that older versions ended as failed move to the same state, so
-- they are no longer counted as delivery failures.
UPDATE outbox
   SET status = 'cancelled'
 WHERE status = 'failed'
   AND destination LIKE 'notification.%'
   AND (last_error = 'notification_site_closed'
        OR (destination = 'notification.approval' AND last_error = 'notification_approval_inactive')
        OR (last_error = 'notification_expiry_reopening_inactive'
            AND ((destination = 'notification.expiry_owner' AND idempotency_key LIKE 'expiry-reopened-owner:%')
              OR (destination = 'notification.expiry' AND idempotency_key LIKE 'expiry-reopened:%'))));
