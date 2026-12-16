// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ExpiryContact is a candidate selected from the owner's ordered contacts.
// Keep the directory data in memory. Sequence changes invalidate queued notices.
type ExpiryContact struct {
	Position       int
	Subject, Email string
	Sequence       int64
}

// ExpiryContacts matches the owner's mailbox followed by at most 32 explicit
// backups. A backup can be a subject or an email. Neither a shared mailbox
// nor a subject that also names somebody else's mailbox identifies one person.
// An offboard command denies delivery even before its event is projected.
func (s *Store) ExpiryContacts(ctx context.Context, tenantID, primary string, backups []string) ([]ExpiryContact, error) {
	if len(backups) > 32 {
		return nil, errors.New("store: too many expiry contacts")
	}
	var out []ExpiryContact
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH active AS (
 SELECT m.subject,m.email,m.last_event_sequence,
        count(*) OVER (PARTITION BY lower(trim(m.email))) AS mailbox_users,
        NOT EXISTS (SELECT 1 FROM tenant_member_offboard_commands c
                    WHERE c.tenant_id=$1 AND c.subject_ref=m.subject_ref AND c.status='pending') AS eligible
 FROM tenant_members m
 WHERE m.tenant_id=$1 AND m.status='active'
 ), matches AS (
 SELECT wanted.ord, a.*, count(*) OVER (PARTITION BY wanted.ord) AS choices
 FROM unnest($2::text[]) WITH ORDINALITY AS wanted(ref,ord)
 JOIN active a ON (lower(trim(a.email))=lower(wanted.ref) OR
                    (wanted.ord>1 AND a.subject=wanted.ref))
 WHERE wanted.ref<>''
 )
 SELECT ord-1,subject,email,last_event_sequence FROM matches
 WHERE choices=1 AND mailbox_users=1 AND eligible AND email<>''
 ORDER BY ord LIMIT 33`, tenantID, append([]string{primary}, backups...))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ExpiryContact
			if err := rows.Scan(&item.Position, &item.Subject, &item.Email, &item.Sequence); err != nil {
				return err
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}
