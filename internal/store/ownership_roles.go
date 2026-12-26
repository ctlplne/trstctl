// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OwnerRoleAnswer is the current standing of one person in one role of an owner record. The
// events keep every request and answer; this row keeps the latest.
type OwnerRoleAnswer struct {
	OwnerID    string
	Role       string
	PersonRef  string
	State      string
	AskedAt    time.Time
	AskedByRef string
	RemindedAt *time.Time
	AnsweredAt *time.Time
	Reason     string
}

// ApplyOwnerRoleAskedTx projects ownership.role_asked. A first request opens the row; a later
// one records the reminder and never takes back an answer.
func (s *Store) ApplyOwnerRoleAskedTx(ctx context.Context, tx pgx.Tx, tenantID, ownerID, role, personRef, askedByRef string, at time.Time, reminder bool, seq uint64) error {
	sequence := int64(seq) // #nosec G115 -- event sequences fit PostgreSQL bigint
	_, err := tx.Exec(ctx, `
		INSERT INTO ownership_role_answers (tenant_id, owner_id, role, person_ref, state, asked_at, asked_by_ref, reminded_at, last_event_seq)
		SELECT $1, $2, $3, $4, 'asked', $5::timestamptz, $8::text, CASE WHEN $6::boolean THEN $5::timestamptz END, $7::bigint
		  FROM owners WHERE tenant_id = $1 AND id = $2
		ON CONFLICT (tenant_id, owner_id, role, person_ref) DO UPDATE
		   SET reminded_at = CASE WHEN $6::boolean THEN EXCLUDED.asked_at ELSE ownership_role_answers.reminded_at END,
		       last_event_seq = EXCLUDED.last_event_seq
		 WHERE ownership_role_answers.last_event_seq < EXCLUDED.last_event_seq`,
		tenantID, ownerID, role, personRef, at, reminder, sequence, askedByRef)
	return err
}

// ApplyOwnerRoleAnsweredTx projects ownership.role_answered. The latest answer wins, so a
// person who declined can still accept later, and the other way round.
func (s *Store) ApplyOwnerRoleAnsweredTx(ctx context.Context, tx pgx.Tx, tenantID, ownerID, role, personRef, answer, reason string, at time.Time, seq uint64) error {
	sequence := int64(seq) // #nosec G115 -- event sequences fit PostgreSQL bigint
	_, err := tx.Exec(ctx, `
		INSERT INTO ownership_role_answers (tenant_id, owner_id, role, person_ref, state, asked_at, answered_at, reason, last_event_seq)
		SELECT $1, $2, $3, $4, $5::text, $6::timestamptz, $6::timestamptz, $7::text, $8::bigint
		  FROM owners WHERE tenant_id = $1 AND id = $2
		ON CONFLICT (tenant_id, owner_id, role, person_ref) DO UPDATE
		   SET state = EXCLUDED.state, answered_at = EXCLUDED.answered_at, reason = EXCLUDED.reason,
		       last_event_seq = EXCLUDED.last_event_seq
		 WHERE ownership_role_answers.last_event_seq < EXCLUDED.last_event_seq`,
		tenantID, ownerID, role, personRef, answer, at, reason, sequence)
	return err
}

// ListOwnerRoleAnswersTx returns the answers of one owner record, or of every owner record
// when ownerID is empty.
func (s *Store) ListOwnerRoleAnswersTx(ctx context.Context, tx pgx.Tx, tenantID, ownerID string) ([]OwnerRoleAnswer, error) {
	rows, err := tx.Query(ctx, `
		SELECT owner_id::text, role, person_ref, state, asked_at, asked_by_ref, reminded_at, answered_at, reason
		  FROM ownership_role_answers
		 WHERE tenant_id = $1 AND ($2 = '' OR owner_id = $2::uuid)
		 ORDER BY owner_id, role, person_ref LIMIT 5000`, tenantID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OwnerRoleAnswer
	for rows.Next() {
		var a OwnerRoleAnswer
		if err := rows.Scan(&a.OwnerID, &a.Role, &a.PersonRef, &a.State, &a.AskedAt, &a.AskedByRef, &a.RemindedAt, &a.AnsweredAt, &a.Reason); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OwnerResponsibility says what an owner record answers for: how many sites and certificates by
// name, how many other assets, and the first few names for a message that says what it is about.
type OwnerResponsibility struct {
	Certificates int
	Assets       int
	Names        []string
}

// Total is every asset the owner record answers for.
func (r OwnerResponsibility) Total() int { return r.Certificates + r.Assets }

// OwnerResponsibilityTx counts what is in use and names the owner record. A site and the
// certificate that it serves have one name and count once; what was closed, revoked or replaced
// needs nobody any more. The other assets come from the assignments that name neither.
func (s *Store) OwnerResponsibilityTx(ctx context.Context, tx pgx.Tx, tenantID, ownerID string) (OwnerResponsibility, error) {
	var r OwnerResponsibility
	err := tx.QueryRow(ctx, `
		WITH named AS (
		  SELECT name FROM identities
		   WHERE tenant_id = $1 AND owner_id = $2::uuid AND status NOT IN ('revoked', 'retired', 'handed_over') AND name <> ''
		  UNION
		  SELECT regexp_replace(subject, '^CN=([^,]+).*$', '\1') FROM certificates
		   WHERE tenant_id = $1 AND owner_id = $2::uuid AND status = 'active' AND subject <> ''
		)
		SELECT (SELECT count(*) FROM named),
		       (SELECT count(*) FROM ownership_assignments WHERE tenant_id = $1 AND owner_id = $2::uuid AND source NOT IN ('certificate', 'identity')),
		       ARRAY(SELECT name FROM named ORDER BY name LIMIT 3)`,
		tenantID, ownerID).Scan(&r.Certificates, &r.Assets, &r.Names)
	return r, err
}

// MemberLabelTx is what to call a member in a message: the name, else the address, else the
// account. It is empty when the account is unknown.
func (s *Store) MemberLabelTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) (label, email string, err error) {
	var name string
	err = tx.QueryRow(ctx, `SELECT display_name, email FROM tenant_members WHERE tenant_id = $1 AND subject = $2`,
		tenantID, subject).Scan(&name, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	label = strings.TrimSpace(name)
	if label == "" {
		label = strings.TrimSpace(email)
	}
	if label == "" {
		label = subject
	}
	return label, email, err
}

// MemberByRefTx finds a member by the reference that events hold for them.
func (s *Store) MemberByRefTx(ctx context.Context, tx pgx.Tx, tenantID, ref string) (label, email string, found bool, err error) {
	var name, subject string
	err = tx.QueryRow(ctx, `SELECT subject, display_name, email FROM tenant_members
		 WHERE tenant_id = $1 AND subject_ref = $2 AND status = 'active'`, tenantID, ref).Scan(&subject, &name, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	label = strings.TrimSpace(name)
	if label == "" {
		label = subject
	}
	return label, email, true, nil
}

// TenantsWithUnansweredRoles lists the tenants that have a request older than the cutoff that
// was never reminded.
func (s *Store) TenantsWithUnansweredRoles(ctx context.Context, cutoff time.Time) ([]string, error) {
	//trstctl:system-query — scheduler tenant enumeration is intentionally cross-tenant; each returned tenant is processed through WithTenant and FORCE RLS.
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT tenant_id::text FROM ownership_role_answers
		 WHERE state = 'asked' AND reminded_at IS NULL AND asked_at <= $1 ORDER BY 1`, cutoff.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tenants []string
	for rows.Next() {
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			return nil, err
		}
		tenants = append(tenants, tenant)
	}
	return tenants, rows.Err()
}

// OwnersWithUnansweredRolesTx lists up to limit owner records after afterID, in the order of their
// IDs, that hold a request older than the cutoff that was never reminded. A request counts only
// while the person is still named by the owner record and holds an active account with an address:
// nobody can be reminded who is not, and such a request must not take the place of one that can.
func (s *Store) OwnersWithUnansweredRolesTx(ctx context.Context, tx pgx.Tx, tenantID string, cutoff time.Time, afterID string, limit int) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT a.owner_id::text
		  FROM ownership_role_answers a
		  JOIN owners o ON o.tenant_id = a.tenant_id AND o.id = a.owner_id
		  JOIN tenant_members m ON m.tenant_id = a.tenant_id AND m.subject_ref = a.person_ref
		 WHERE a.tenant_id = $1 AND a.state = 'asked' AND a.reminded_at IS NULL AND a.asked_at <= $2
		   AND a.owner_id > $3::uuid
		   AND m.status = 'active' AND trim(m.email) <> ''
		   AND `+roleIsNamedSQL+`
		 ORDER BY 1 LIMIT $4`, tenantID, cutoff.UTC(), afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var owners []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		owners = append(owners, id)
	}
	return owners, rows.Err()
}

// Standing of an owner record's acceptance, in the order that decides which one speaks for the
// record.
const (
	AcceptanceAccepted    = "accepted"
	AcceptanceDeclined    = "declined"
	AcceptanceNotAnswered = "not_answered"
	AcceptanceOffboarded  = "offboarded"
	AcceptanceNotAsked    = "not_asked"
)

// roleIsNamedSQL holds when the owner record o names the member m in the role of the answer a, as
// NamedMembersTx does: the owner by address, a backup by address or account.
const roleIsNamedSQL = `CASE a.role
         WHEN 'owner' THEN m.email <> '' AND lower(trim(m.email)) = lower(trim(o.email))
         ELSE EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE jsonb_typeof(o.escalation_chain) WHEN 'array' THEN o.escalation_chain ELSE '[]'::jsonb END) AS named(ref)
                 WHERE (m.email <> '' AND lower(trim(m.email)) = lower(trim(named.ref))) OR m.subject = trim(named.ref)) END`

// acceptanceSQL is the standing of the owner record whose row is o. The responsible person
// speaks for it, and for a record that names none (a team) its deputies do. Only the answers of
// people whom the record names now count: it matches them as NamedMembersTx does, so the answer of
// a person who was replaced says nothing about the one who followed. It reads the read model only,
// so it cannot tell a person nobody can ask from one nobody asked; the owner page reads the live
// record.
const acceptanceSQL = `coalesce((
  SELECT CASE
      WHEN bool_or(m.status = 'active' AND a.state = 'accepted') THEN 'accepted'
      WHEN bool_or(m.status = 'active' AND a.state = 'declined') THEN 'declined'
      WHEN bool_or(m.status = 'active') THEN 'not_answered'
      ELSE 'offboarded' END
    FROM ownership_role_answers a
    JOIN tenant_members m ON m.tenant_id = a.tenant_id AND m.subject_ref = a.person_ref
   WHERE a.tenant_id = o.tenant_id AND a.owner_id = o.id
     AND a.role = CASE WHEN o.kind = 'user' THEN 'owner' ELSE 'backup' END
     AND ` + roleIsNamedSQL + `
  HAVING count(*) > 0), 'not_asked')`

// namesPeopleSQL holds when the owner record o can name a person, as Owner.NamesPeople has it.
const namesPeopleSQL = `(o.kind = 'user' OR (jsonb_typeof(o.escalation_chain) = 'array' AND jsonb_array_length(o.escalation_chain) > 0))`

// OwnerAcceptanceTx gives the standing of each of the owner records that can name a person. A
// record with no answer at all is not_asked; one that names nobody is left out.
func (s *Store) OwnerAcceptanceTx(ctx context.Context, tx pgx.Tx, tenantID string, ownerIDs []string) (map[string]string, error) {
	out := make(map[string]string, len(ownerIDs))
	if len(ownerIDs) == 0 {
		return out, nil
	}
	question := ownerAcceptanceRead(tenantID, ownerIDs, out)
	rows, err := tx.Query(ctx, question.sql, question.args...)
	if err != nil {
		return nil, err
	}
	return out, question.read(rows)
}

func ownerAcceptanceRead(tenantID string, ownerIDs []string, out map[string]string) readStep {
	return readStep{TenantRead{sql: `SELECT o.id::text, ` + acceptanceSQL + ` FROM owners o
		 WHERE o.tenant_id = $1 AND o.id = ANY($2::uuid[]) AND ` + namesPeopleSQL, args: []any{tenantID, ownerIDs}},
		eachRow(func(id, state string) { out[id] = state })}
}

// ListOwnersNotAcceptedPage returns up to limit owner records after afterID that can name a person
// and whose responsible person has not accepted: asked and unanswered, declined, left, or never asked.
func (s *Store) ListOwnersNotAcceptedPage(ctx context.Context, tenantID, afterID string, limit int) ([]Owner, error) {
	var out []Owner
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+ownerColumns+` FROM owners o
			 WHERE o.tenant_id = $1 AND o.id > $2 AND `+namesPeopleSQL+` AND `+acceptanceSQL+` <> 'accepted'
			 ORDER BY o.id LIMIT $3`, tenantID, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o Owner
			if err := scanOwnerRecord(rows, &o); err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	return out, err
}

// ListOwnerRolesOfPersonTx lists what the person was asked and has not answered.
func (s *Store) ListOwnerRolesOfPersonTx(ctx context.Context, tx pgx.Tx, tenantID, personRef string) ([]OwnerRoleAnswer, error) {
	rows, err := tx.Query(ctx, `
		SELECT owner_id::text, role, person_ref, state, asked_at, asked_by_ref, reminded_at, answered_at, reason
		  FROM ownership_role_answers
		 WHERE tenant_id = $1 AND person_ref = $2 AND state = 'asked'
		 ORDER BY asked_at, owner_id LIMIT 100`, tenantID, personRef)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OwnerRoleAnswer
	for rows.Next() {
		var a OwnerRoleAnswer
		if err := rows.Scan(&a.OwnerID, &a.Role, &a.PersonRef, &a.State, &a.AskedAt, &a.AskedByRef, &a.RemindedAt, &a.AnsweredAt, &a.Reason); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
