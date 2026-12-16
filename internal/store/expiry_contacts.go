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

// ExpiryContactsTx matches the owner's mailbox followed by at most 32 explicit
// backups. A backup can be a subject or an email. Neither a shared mailbox
// nor a subject that also names somebody else's mailbox identifies one person.
// An offboard command denies delivery even before its event is projected.
func (s *Store) ExpiryContactsTx(ctx context.Context, tx pgx.Tx, tenantID, primary string, backups []string) ([]ExpiryContact, error) {
	if len(backups) > 32 {
		return nil, errors.New("store: too many expiry contacts")
	}
	var out []ExpiryContact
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
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var item ExpiryContact
		if err := rows.Scan(&item.Position, &item.Subject, &item.Email, &item.Sequence); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ExpirySubjectTx rechecks the live certificate and its binding before a
// response or dispatch. Lock the certificate, assignment and owner until
// the decision has been recorded. Discovery claims follow the same ordering
// as CertificateOwnerIDViaClaim.
func (s *Store) ExpirySubjectTx(ctx context.Context, tx pgx.Tx, tenant, certificate string) (Certificate, Owner, error) {
	var c Certificate
	var o Owner
	err := scanCertificate(tx.QueryRow(ctx, `SELECT `+certificateColumns+` FROM certificates WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenant, certificate), &c)
	if err != nil {
		return c, o, err
	}
	id := ""
	if c.OwnerID != nil {
		id = *c.OwnerID
	}
	if id == "" {
		if c.Fingerprint == "" {
			return c, o, pgx.ErrNoRows
		}
		err = tx.QueryRow(ctx, `SELECT coalesce(i.owner_id::text,'') FROM discovery_findings f
 JOIN identities i ON i.tenant_id=f.tenant_id AND i.id=f.managed_identity_id
 WHERE f.tenant_id=$1 AND f.fingerprint=$2 AND f.managed_identity_id IS NOT NULL
 ORDER BY f.discovered_at DESC LIMIT 1 FOR SHARE OF f,i`, tenant, c.Fingerprint).Scan(&id)
		if err != nil {
			return c, o, err
		}
		if id == "" {
			return c, o, pgx.ErrNoRows
		}
	}
	err = scanOwnerRecord(tx.QueryRow(ctx, ownerByIDQuery+" FOR SHARE", tenant, id), &o)
	return c, o, err
}
