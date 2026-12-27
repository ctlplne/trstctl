// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// HomeCount is a number of things and the end that comes first among them.
type HomeCount struct {
	Count int
	// FirstEndsAt is the earliest end among them, when there is one.
	FirstEndsAt *time.Time
}

// HomeAttention is what will hurt first, as the counts behind the lines of Home. Every count
// is of what is true now, taken from the same rules as the list that the line leads to.
type HomeAttention struct {
	// EndedServed counts sites whose endpoint was last proved to serve a certificate that ended.
	EndedServed HomeCount
	// RenewalsFailed counts sites whose renewal failed, and RenewalsHeld those whose renewal is on hold.
	RenewalsFailed int
	RenewalsHeld   int
	// Unconfirmed counts sites whose installed certificate no check has found yet.
	Unconfirmed int
	// RevokedServed counts sites that still serve a revoked certificate that needs replacing.
	RevokedServed int
	// OwnersLapsed counts owner records whose confirmation ended, and LapsedSites the sites in
	// service that they stand for.
	OwnersLapsed int
	LapsedSites  int
	// RevocationListsFailed counts certificate authorities whose newest revocation list could not
	// be published and will not be tried again.
	RevocationListsFailed int
}

// revocationListsFailedSQL counts, by CA, a publication that failed for good after the CA's last
// successful one. The CA is the third part of the command's key.
const revocationListsFailedSQL = `SELECT count(*) FROM (
	SELECT max(id) FILTER (WHERE status = 'failed') AS failed, coalesce(max(id) FILTER (WHERE status = 'delivered'), 0) AS delivered
	  FROM outbox WHERE tenant_id = $1 AND destination = $2 GROUP BY split_part(idempotency_key, ':', 3)) ca
	WHERE ca.failed > ca.delivered`

// The kinds of sites that a line of Home counts and the list behind it shows. One clause says
// each, so the number and the list cannot disagree. $2 is the time and $3 the number of seconds
// that a confirmation of an owner record lasts.
const (
	HomeEnded   = "ended"
	HomeFailed  = "failed"
	HomeHeld    = "held"
	HomeRevoked = "revoked"
	HomeLapsed  = "lapsed"

	HomeUnconfirmed = "unconfirmed"
)

const homeSiteSQL = servedEndpointSQL + ` AND ` + notHandedOverSQL

var homeAttentionClauses = map[string]string{
	HomeEnded: homeSiteSQL + ` AND EXISTS (SELECT 1 FROM certificates c
		 WHERE c.tenant_id = i.tenant_id AND c.fingerprint = ` + lastServedFingerprintSQL + ` AND c.status <> 'revoked'
		   AND c.not_after < $2 AND ` + lastingSQL("c") + `)`,
	HomeFailed:      homeSiteSQL + ` AND i.status = 'renewal_failed'`,
	HomeHeld:        homeSiteSQL + ` AND i.status <> 'renewal_failed' AND coalesce(i.attributes->'renewal_paused', '{}'::jsonb) <> '{}'::jsonb`,
	HomeUnconfirmed: homeSiteSQL + ` AND ` + unconfirmedFingerprintSQL + ` IS NOT NULL`,
	HomeRevoked:     homeSiteSQL + ` AND EXISTS (SELECT 1 FROM certificates c WHERE c.tenant_id = i.tenant_id AND ` + revokedButServedSQL + `)`,
	HomeLapsed: `i.status IN ('deployed', 'renewing', 'renewal_failed') AND EXISTS (SELECT 1 FROM owners o
		 WHERE o.tenant_id = i.tenant_id AND o.id = i.owner_id AND o.ownership_verified_at IS NOT NULL
		   AND o.ownership_verified_at + make_interval(secs => $3) <= $2)`,
}

// HomeAttentionKnown reports whether kind names a line of Home.
func HomeAttentionKnown(kind string) bool { _, ok := homeAttentionClauses[kind]; return ok }

// ListIdentitiesPageForAttention lists the sites that one line of Home counts.
func (s *Store) ListIdentitiesPageForAttention(ctx context.Context, tenantID, kind string, now time.Time, cadence time.Duration, afterID string, limit int) ([]Identity, error) {
	clause, ok := homeAttentionClauses[kind]
	if !ok {
		return nil, fmt.Errorf("store: unknown home line %q", kind)
	}
	var out []Identity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT i.id::text, i.tenant_id::text, i.kind, i.name, i.owner_id::text, i.issuer_id::text,
			        i.status, i.not_before, i.not_after, i.attributes, i.created_at
			   FROM identities i
			  WHERE i.tenant_id = $1 AND ($4::text = '' OR i.id > NULLIF($4::text, '')::uuid) AND $2::timestamptz IS NOT NULL AND $3::int >= 0 AND `+clause+`
			  ORDER BY i.id LIMIT $5`,
			tenantID, now.UTC(), int(cadence/time.Second), afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				it    Identity
				kind  string
				attrs []byte
			)
			if err := rows.Scan(&it.ID, &it.TenantID, &kind, &it.Name, &it.OwnerID, &it.IssuerID,
				&it.Status, &it.NotBefore, &it.NotAfter, &attrs, &it.CreatedAt); err != nil {
				return err
			}
			it.Kind = IdentityKind(kind)
			it.Attributes = attrs
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

// homeAttentionSQL counts in one pass over the sites: Home asks for it every half minute, and what a
// site was last proved to serve is a lookup for each. Its conditions are those of homeAttentionClauses,
// which TestHomeAttentionCountsWhatItsListShows holds together.
var homeAttentionSQL = `WITH site AS MATERIALIZED (
	  SELECT i.status, i.attributes, ` + lastServedFingerprintSQL + ` AS fingerprint,
	         ` + unconfirmedFingerprintSQL + ` IS NOT NULL AS unconfirmed
	    FROM identities i WHERE i.tenant_id = $1 AND ` + homeSiteSQL + `),
	seen AS (
	  SELECT site.status, coalesce(site.attributes->'renewal_paused', '{}'::jsonb) <> '{}'::jsonb AS held, c.not_after,
	         site.unconfirmed, c.status <> 'revoked' AND c.not_after < $2 AND ` + lastingSQL("c") + ` AS ended, ` + replacedWhenRevokedSQL + ` AS revoked
	    FROM site LEFT JOIN certificates c ON c.tenant_id = $1 AND c.fingerprint = site.fingerprint)
	SELECT count(*) FILTER (WHERE ended), min(not_after) FILTER (WHERE ended),
	       count(*) FILTER (WHERE status = 'renewal_failed'),
	       count(*) FILTER (WHERE status <> 'renewal_failed' AND held),
	       count(*) FILTER (WHERE revoked),
	       count(*) FILTER (WHERE unconfirmed)
	  FROM seen`

// HomeAttention reads the counts in one tenant transaction. cadence is how long a confirmation
// of an owner record lasts.
func (s *Store) HomeAttention(ctx context.Context, tenantID string, now time.Time, cadence time.Duration, withOwners bool) (HomeAttention, error) {
	var out HomeAttention
	now = now.UTC()
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, homeAttentionSQL, tenantID, now).Scan(&out.EndedServed.Count, &out.EndedServed.FirstEndsAt,
			&out.RenewalsFailed, &out.RenewalsHeld, &out.RevokedServed, &out.Unconfirmed); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, revocationListsFailedSQL, tenantID, CertificateCRLPublicationDestination).Scan(&out.RevocationListsFailed); err != nil {
			return err
		}
		if !withOwners {
			return nil
		}
		return tx.QueryRow(ctx, `SELECT count(*), count(DISTINCT i.owner_id) FROM identities i WHERE i.tenant_id = $1 AND `+homeAttentionClauses[HomeLapsed],
			tenantID, now, int(cadence/time.Second)).Scan(&out.LapsedSites, &out.OwnersLapsed)
	})
	return out, err
}
