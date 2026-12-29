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
	// Private directory context for the owner editor. Never copy roles into a notification.
	Roles []string `json:"-"`
}

// LockExpiryBackupRolesTx pins the exact membership selected by the
// contact lookup, and its current tenant-defined roles, through the
// manual handoff. A pending membership change or stale address binding
// must not let the sender relinquish an actionable case. Registered roles
// are resolved by the caller and take precedence over custom definitions.
func (s *Store) LockExpiryBackupRolesTx(ctx context.Context, tx pgx.Tx, tenant, ref string, sequence int64) (map[string][]string, error) {
	rows, err := tx.Query(ctx, `WITH candidate AS (
 SELECT m.roles FROM tenant_members m
 WHERE m.tenant_id=$1 AND m.subject_ref=$2 AND m.last_event_sequence=$3 AND m.status='active'
 AND NOT EXISTS (SELECT 1 FROM tenant_member_offboard_commands c
                 WHERE c.tenant_id=$1 AND c.subject_ref=$2 AND c.status='pending')
 AND NOT EXISTS (SELECT 1 FROM tenant_member_upsert_commands u
                 WHERE u.tenant_id=$1 AND u.subject_ref=$2 AND u.status='pending')
 FOR SHARE OF m
 )
 SELECT btrim(r.name), d.permissions
 FROM candidate m CROSS JOIN LATERAL unnest(m.roles) AS r(name)
 LEFT JOIN LATERAL (
    SELECT t.permissions FROM tenant_custom_roles t
    WHERE t.tenant_id=$1 AND t.name=btrim(r.name) AND t.deleted_at IS NULL
    FOR SHARE OF t
 ) AS d ON true`, tenant, ref, sequence)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := make(map[string][]string)
	for rows.Next() {
		var name string
		var perms []string
		if err := rows.Scan(&name, &perms); err != nil {
			return nil, err
		}
		if name != "" {
			roles[name] = perms
		}
	}
	return roles, rows.Err()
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
 SELECT m.subject,m.email,m.last_event_sequence,m.roles,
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
 SELECT ord-1,subject,email,last_event_sequence,roles FROM matches
 WHERE choices=1 AND mailbox_users=1 AND eligible AND email<>''
 ORDER BY ord LIMIT 33`, tenantID, append([]string{primary}, backups...))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var item ExpiryContact
		if err := rows.Scan(&item.Position, &item.Subject, &item.Email, &item.Sequence, &item.Roles); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ExpiryAssignment identifies the ownership in effect when a personal
// notice was addressed. Interim coverage stays separate from both kinds of ownership.
type ExpiryAssignment struct {
	Interim    bool   `json:"interim,omitempty"`
	IdentityID string `json:"identity_id,omitempty"`
	Sequence   int64  `json:"sequence"`
}

// ExpirySubjectTx rechecks the live certificate and its binding before a
// response or dispatch. Lock the certificate, assignment and owner until
// the decision has been recorded. Discovery claims follow the same ordering
// as CertificateOwnerIDViaClaim.
func (s *Store) ExpirySubjectTx(ctx context.Context, tx pgx.Tx, tenant, certificate string) (Certificate, Owner, ExpiryAssignment, error) {
	var binding ExpiryAssignment
	var c Certificate
	var o Owner
	err := scanCertificate(tx.QueryRow(ctx, `SELECT `+certificateColumns+` FROM certificates WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenant, certificate), &c)
	if err != nil {
		return c, o, binding, err
	}
	id := ""
	if c.OwnerID != nil {
		id = *c.OwnerID
	}
	if id == "" && c.Fingerprint != "" {
		err = tx.QueryRow(ctx, `SELECT coalesce(i.owner_id::text,''),i.id::text FROM discovery_findings f
 JOIN identities i ON i.tenant_id=f.tenant_id AND i.id=f.managed_identity_id
 WHERE f.tenant_id=$1 AND f.fingerprint=$2 AND f.managed_identity_id IS NOT NULL
 ORDER BY f.discovered_at DESC LIMIT 1 FOR SHARE OF f,i`, tenant, c.Fingerprint).Scan(&id, &binding.IdentityID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return c, o, binding, err
		}
	}
	if id == "" {
		// A missing or expired attestation on an assigned asset does not
		// authorize the interim contact to take over that owner's case.
		err = tx.QueryRow(ctx, `SELECT responder_id::text,last_event_sequence FROM expiry_interim_responders
  WHERE tenant_id=$1 AND responder_id IS NOT NULL FOR SHARE`, tenant).Scan(&id, &binding.Sequence)
		if err != nil {
			return c, o, binding, err
		}
		binding.Interim = true
		err = scanOwnerRecord(tx.QueryRow(ctx, ownerByIDQuery+" FOR SHARE", tenant, id), &o)
		return c, o, binding, err
	}
	// The certificate or identity row above is locked against reassignment
	// for the rest of this transaction. Do not lock the override first.
	inventory := "certificate/" + certificate
	if binding.IdentityID != "" {
		inventory = "identity/" + binding.IdentityID
	}
	err = tx.QueryRow(ctx, `SELECT coalesce(owner_since_seq,last_event_seq) FROM ownership_assignments
 WHERE tenant_id=$1 AND inventory_id=$2`, tenant, inventory).Scan(&binding.Sequence)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return c, o, binding, err
	}
	err = scanOwnerRecord(tx.QueryRow(ctx, ownerByIDQuery+" FOR SHARE", tenant, id), &o)
	return c, o, binding, err
}

// NamedMember is a member record that one name of an owner record points at, whatever its
// status, with the facts that decide whether the person can be asked.
type NamedMember struct {
	Subject         string
	DisplayName     string
	Email           string
	Status          string
	Roles           []string
	OffboardPending bool
	MailboxUsers    int
}

// NamedMembersTx finds, for each name of an owner record (the owner's mailbox first, then the
// backups), the member records it points at in any status. It matches as ExpiryContactsTx does:
// every name matches an address, and a backup also matches an account name. The result is
// indexed by position. It explains a missing contact; it never decides who is one.
func (s *Store) NamedMembersTx(ctx context.Context, tx pgx.Tx, tenantID string, names []string) (map[int][]NamedMember, error) {
	if len(names) > 33 {
		return nil, errors.New("store: too many expiry contacts")
	}
	rows, err := tx.Query(ctx, `
 SELECT wanted.ord-1, m.subject, m.display_name, m.email, m.status, m.roles,
        EXISTS (SELECT 1 FROM tenant_member_offboard_commands c
                 WHERE c.tenant_id=$1 AND c.subject_ref=m.subject_ref AND c.status='pending'),
        (SELECT count(*) FROM tenant_members o WHERE o.tenant_id=$1 AND o.status='active'
                 AND lower(trim(o.email))=lower(trim(m.email)))
 FROM unnest($2::text[]) WITH ORDINALITY AS wanted(ref,ord)
 JOIN tenant_members m ON m.tenant_id=$1 AND wanted.ref<>'' AND
      ((m.email<>'' AND lower(trim(m.email))=lower(wanted.ref)) OR (wanted.ord>1 AND m.subject=wanted.ref))
 ORDER BY wanted.ord, m.subject`, tenantID, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int][]NamedMember)
	for rows.Next() {
		var position int
		var m NamedMember
		if err := rows.Scan(&position, &m.Subject, &m.DisplayName, &m.Email, &m.Status, &m.Roles, &m.OffboardPending, &m.MailboxUsers); err != nil {
			return nil, err
		}
		out[position] = append(out[position], m)
	}
	return out, rows.Err()
}
