// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"
)

// RenewalHealth counts, over every tenant, the managed certificates whose
// renewal needs attention. It is measured on the certificate each endpoint
// serves, not on the newest one in the inventory: a renewal that was signed and
// never installed leaves the old certificate in service.
type RenewalHealth struct {
	Failing int64 // the last renewal failed
	Overdue int64 // under a sixth of its life is left, or it was revoked, and nothing replaced it
	Expired int64 // it has expired
	// Uninstalled counts installations that failed: the new certificate is not there.
	Uninstalled int64
}

// RenewalHealth reads the counts as of now. The scheduler starts a renewal in
// the last third of a certificate's life or earlier, so one with under a sixth
// left has missed half of that time, whatever its lifetime is.
func (s *Store) RenewalHealth(ctx context.Context, now time.Time) (RenewalHealth, error) {
	var out RenewalHealth
	err := s.SystemPool().QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: three platform-wide counts for monitoring; no tenant, identity or certificate leaves the query
		`SELECT count(*) FILTER (WHERE i.status = 'renewal_failed'),
		        count(*) FILTER (WHERE served.needed AND served.not_after > $1
		          AND (served.revoked OR served.not_after - (served.not_after - served.not_before) / 6 <= $1)),
		        count(*) FILTER (WHERE served.needed AND served.not_after <= $1)
		   FROM identities i
		   LEFT JOIN LATERAL (
		     SELECT c.not_before, c.not_after, c.status = 'revoked' AS revoked,
		            c.status <> 'revoked' OR `+replacedWhenRevokedSQL+` AS needed
		       FROM connector_delivery_receipts r
		       JOIN certificates c ON c.tenant_id = r.tenant_id AND c.fingerprint = r.fingerprint
		      WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id
		        AND c.not_before IS NOT NULL AND c.not_after IS NOT NULL AND `+confirmedServeSQL+`
		      ORDER BY r.updated_at DESC, r.id LIMIT 1) served ON true
		  WHERE i.kind = 'x509_certificate' AND i.status IN ('deployed', 'renewing', 'renewal_failed')
		    AND NOT EXISTS (SELECT 1 FROM identities replacement
		      WHERE replacement.tenant_id = i.tenant_id
		        AND replacement.attributes->>'endpoint_replaces_identity_id' = i.id::text
		        AND replacement.status IN ('issued', 'deployed', 'renewing', 'renewal_failed'))`, now.UTC()).
		Scan(&out.Failing, &out.Overdue, &out.Expired)
	if err != nil {
		return out, err
	}
	out.Uninstalled, err = s.countFailedInstallations(ctx)
	return out, err
}
