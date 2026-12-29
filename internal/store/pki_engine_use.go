// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"
)

// PKIEngineUse is what an organization got from the secret store's PKI engine
// without a certificate rule, so that an upgrade can say which clients need one.
type PKIEngineUse struct {
	TenantID     string
	Organization string
	Rules        []string // the organization's certificate rules; none means nothing changes for it
	Names        []string // common names issued, at most ten
	Certificates int
}

// PKIEngineUseWithoutRule lists what the engine issued under no rule since the
// given time, one entry for each organization.
func (s *Store) PKIEngineUseWithoutRule(ctx context.Context, since time.Time) ([]PKIEngineUse, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the upgrade preflight and the first start tell the deployment operator which organizations' clients need a certificate rule; public certificate names only.
		`SELECT c.tenant_id::text, coalesce(t.name, c.tenant_id::text), count(DISTINCT c.id)::int,
		        (array_agg(DISTINCT c.subject ORDER BY c.subject))[1:10],
		        coalesce((SELECT array_agg(p.name ORDER BY p.name) FROM certificate_profiles p
		                   WHERE p.tenant_id = c.tenant_id AND p.active), '{}')
		   FROM certificates c
		   -- The engine's own leaves: minted by the issuing CA's ledger event, under
		   -- no rule and no issuance command of another path.
		   JOIN ca_issued_certs i ON i.tenant_id = c.tenant_id AND i.serial = c.serial
		                         AND i.issuance_event_type = 'ca.certificate.issued'
		   LEFT JOIN tenants t ON t.tenant_id = c.tenant_id
		  WHERE c.source = 'issued' AND c.issuance_profile = ''
		    AND coalesce(c.issuance_idempotency_key, '') = '' AND c.created_at >= $1
		  GROUP BY c.tenant_id, t.name
		  ORDER BY 2`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PKIEngineUse
	for rows.Next() {
		var use PKIEngineUse
		if err := rows.Scan(&use.TenantID, &use.Organization, &use.Certificates, &use.Names, &use.Rules); err != nil {
			return nil, err
		}
		out = append(out, use)
	}
	return out, rows.Err()
}
