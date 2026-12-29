// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// KeyCompromisedCertificate is a certificate revoked because its key was compromised.
type KeyCompromisedCertificate struct {
	ID, OwnerID, Subject, Serial, Location string
	RevokedAt                              time.Time
	// ReplacementSerial is empty while no successor is recorded.
	ReplacementSerial string
	// ActAt is when the owner's first certificate of the same act was revoked, and
	// OfAct how many of the owner's certificates the act has revoked so far.
	ActAt time.Time
	OfAct int
}

// KeyCompromiseNoticePrefix starts the outbox key of a personal notice about a
// compromised key, followed by the certificate's ID and the person.
const KeyCompromiseNoticePrefix = "key-compromise:"

// compromiseReasonsSQL are the revocation reasons that say a key was compromised.
const compromiseReasonsSQL = `('keyCompromise', 'cACompromise', 'aACompromise')`

// compromiseActGapSQL ends an act: revocations for compromise that follow each other faster
// are one act, however many there are and however long they take together.
const compromiseActGapSQL = `interval '10 minutes'`

// compromiseActsLookBack is read before the time asked for, so that an act keeps its first
// revocation, and with it its name, while the window moves over it.
const compromiseActsLookBack = 24 * time.Hour

// otherCompromisesSQL is every agent certificate, SSH certificate and signing key that a
// person gave up as compromised. Their reason is typed, so case and spacing do not count.
const otherCompromisesSQL = `(
	-- One revocation of an agent's certificate is a row for its serial and one for its
	-- fingerprint.
	SELECT tenant_id, 'agent' AS kind, max(reason) AS reason, revoked_at, coalesce(nullif(max(agent_name), ''), agent_id::text) AS name
	  FROM agent_cert_revocations GROUP BY tenant_id, agent_id, revoked_at
	UNION ALL SELECT tenant_id, 'ssh', reason, revoked_at, CASE WHEN serial <> '' THEN 'serial ' || serial ELSE 'named by key ID' END FROM ssh_certificate_revocations
	UNION ALL SELECT tenant_id, 'signing_key', reason, changed_at, key_id FROM code_signing_key_states WHERE disabled
) o`

const typedCompromiseSQL = ` lower(regexp_replace(o.reason, '[^A-Za-z]', '', 'g')) IN ('keycompromise', 'cacompromise', 'aacompromise')`

// authorityCompromiseSQL is the same question about a CA authority, whose revocation names
// its reason as the ceremony does, such as ca_compromise.
const authorityCompromiseSQL = ` lower(regexp_replace(revocation_reason, '[^A-Za-z]', '', 'g')) IN ('keycompromise', 'cacompromise', 'aacompromise')`

// CompromiseAct is one declaration of compromise: the certificates revoked for
// one reason in one go, one CA authority, or the other credentials of one kind
// given up in one go.
type CompromiseAct struct {
	// Kind is empty for certificates and authorities, else "agent", "ssh" or "signing_key".
	Kind   string
	Reason string
	// At is when the first was revoked.
	At time.Time
	// Certificates counts the revoked certificates; it is zero for an authority.
	Certificates int
	// Example is one certificate's subject, or the authority's name.
	Example     string
	AuthorityID string
}

// CompromiseActs lists the declarations of compromise since the given time.
func (s *Store) CompromiseActs(ctx context.Context, tenantID string, since time.Time) ([]CompromiseAct, error) {
	var out []CompromiseAct
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH recent AS (
			  SELECT revocation_reason, revoked_at, coalesce(nullif(subject, ''), sans[1], serial) AS subject, id,
			         revoked_at - lag(revoked_at) OVER (PARTITION BY revocation_reason ORDER BY revoked_at, id) AS gap
			    FROM certificates
			   WHERE tenant_id = $1 AND status = 'revoked' AND revocation_reason IN `+compromiseReasonsSQL+` AND revoked_at >= $3
			), acts AS (
			  SELECT revocation_reason, revoked_at, subject,
			         count(*) FILTER (WHERE gap IS NULL OR gap > `+compromiseActGapSQL+`) OVER (PARTITION BY revocation_reason ORDER BY revoked_at, id) AS act
			    FROM recent
			)
			SELECT '', revocation_reason, min(revoked_at), count(*)::int, min(subject), ''
			  FROM acts GROUP BY revocation_reason, act HAVING min(revoked_at) >= $2
			UNION ALL
			SELECT '', revocation_reason, revoked_at, 0, common_name, id::text FROM ca_authorities
			 WHERE tenant_id = $1 AND`+authorityCompromiseSQL+` AND revoked_at >= $2
			UNION ALL
			SELECT kind, min(reason), min(revoked_at), count(*)::int, min(name), ''
			  FROM (SELECT kind, reason, revoked_at, name,
			               count(*) FILTER (WHERE gap IS NULL OR gap > `+compromiseActGapSQL+`) OVER (PARTITION BY kind ORDER BY revoked_at, name) AS act
			          FROM (SELECT o.*, revoked_at - lag(revoked_at) OVER (PARTITION BY kind ORDER BY revoked_at, name) AS gap
			                  FROM `+otherCompromisesSQL+`
			                 WHERE o.tenant_id = $1 AND o.revoked_at >= $3 AND`+typedCompromiseSQL+`) g) n
			 GROUP BY kind, act HAVING min(revoked_at) >= $2
			 ORDER BY 3, 1, 2`, tenantID, since, since.Add(-compromiseActsLookBack))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CompromiseAct, error) {
			var a CompromiseAct
			err := row.Scan(&a.Kind, &a.Reason, &a.At, &a.Certificates, &a.Example, &a.AuthorityID)
			return a, err
		})
		return err
	})
	return out, err
}

// TenantsWithKeyCompromise lists the tenants with a certificate revoked for key
// compromise since the given time.
func (s *Store) TenantsWithKeyCompromise(ctx context.Context, since time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep asks which tenants have a fresh key compromise, then reads each under RLS
		`SELECT tenant_id::text FROM certificates
		  WHERE status = 'revoked' AND revocation_reason IN `+compromiseReasonsSQL+` AND revoked_at >= $1
		 UNION SELECT tenant_id::text FROM ca_authorities
		  WHERE`+authorityCompromiseSQL+` AND revoked_at >= $1
		 UNION SELECT o.tenant_id::text FROM `+otherCompromisesSQL+`
		  WHERE o.revoked_at >= $1 AND`+typedCompromiseSQL+` ORDER BY 1`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// KeyCompromisePosition is the place of a certificate in the order of the untold.
type KeyCompromisePosition struct {
	RevokedAt     time.Time
	CertificateID string
}

// UntoldKeyCompromises lists the certificates with an owner, revoked for key
// compromise since the given time, about which nobody has been told, after a
// position or from the first when after is nil.
func (s *Store) UntoldKeyCompromises(ctx context.Context, tenantID string, since time.Time, after *KeyCompromisePosition, limit int) ([]KeyCompromisedCertificate, error) {
	var revokedAt *time.Time
	var certificate *string
	if after != nil {
		revokedAt, certificate = &after.RevokedAt, &after.CertificateID
	}
	var out []KeyCompromisedCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH recent AS (
			  SELECT id, owner_id, coalesce(nullif(subject, ''), sans[1], serial) AS subject, serial, deployment_location, revoked_at,
			         revoked_at - lag(revoked_at) OVER (PARTITION BY owner_id ORDER BY revoked_at, id) AS gap
			    FROM certificates
			   WHERE tenant_id = $1 AND status = 'revoked' AND revocation_reason IN `+compromiseReasonsSQL+`
			     AND revoked_at >= $7 AND owner_id IS NOT NULL
			), numbered AS (
			  SELECT *, count(*) FILTER (WHERE gap IS NULL OR gap > `+compromiseActGapSQL+`) OVER (PARTITION BY owner_id ORDER BY revoked_at, id) AS act
			    FROM recent
			), acts AS (
			  SELECT *, min(revoked_at) OVER (PARTITION BY owner_id, act) AS act_at, count(*) OVER (PARTITION BY owner_id, act) AS of_act
			    FROM numbered
			)
			SELECT c.id::text, c.owner_id::text, c.subject, coalesce(c.serial, ''), coalesce(c.deployment_location, ''), c.revoked_at,
			       coalesce((SELECT n.serial FROM certificates n WHERE n.tenant_id = $1 AND n.replaces_id = c.id
			                  ORDER BY n.created_at DESC LIMIT 1), ''), c.act_at, c.of_act::int
			  FROM acts c
			 WHERE c.act_at >= $2
			   AND c.id::text NOT IN (SELECT split_part(o.idempotency_key, ':', 2) FROM outbox o
			        WHERE o.tenant_id = $1 AND o.idempotency_key LIKE $3)
			   AND (c.owner_id::text || ':' || floor(extract(epoch FROM c.act_at))::bigint::text)
			       NOT IN (SELECT split_part(o.idempotency_key, ':', 3) || ':' || split_part(o.idempotency_key, ':', 4) FROM outbox o
			        WHERE o.tenant_id = $1 AND o.idempotency_key LIKE $3 AND split_part(o.idempotency_key, ':', 2) = 'act')
			   AND ($5::timestamptz IS NULL OR (c.revoked_at, c.id) > ($5::timestamptz, $6::uuid))
			 ORDER BY c.revoked_at, c.id LIMIT $4`, tenantID, since, KeyCompromiseNoticePrefix+"%", limit, revokedAt, certificate, since.Add(-compromiseActsLookBack))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (KeyCompromisedCertificate, error) {
			var c KeyCompromisedCertificate
			err := row.Scan(&c.ID, &c.OwnerID, &c.Subject, &c.Serial, &c.Location, &c.RevokedAt, &c.ReplacementSerial, &c.ActAt, &c.OfAct)
			return c, err
		})
		return err
	})
	return out, err
}

// RevokedSuccessorOfRetiredTx reports whether a certificate that a recovery was
// confirmed with has since been revoked while the original is in service
// nowhere. Such a revocation says nothing about the original's warning.
func (s *Store) RevokedSuccessorOfRetiredTx(ctx context.Context, tx pgx.Tx, tenantID, originalID string, successorIDs []string) (bool, error) {
	original := Certificate{ID: originalID, TenantID: tenantID}
	if err := tx.QueryRow(ctx, `SELECT status FROM certificates WHERE tenant_id = $1 AND id = $2`,
		tenantID, originalID).Scan(&original.Status); err != nil {
		return false, err
	}
	if ends, err := s.CertificateEndsInServiceTx(ctx, tx, original); err != nil || ends {
		return false, err
	}
	var revoked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates
		 WHERE tenant_id = $1 AND id::text = ANY($2) AND status = 'revoked')`, tenantID, successorIDs).Scan(&revoked)
	return revoked, err
}
