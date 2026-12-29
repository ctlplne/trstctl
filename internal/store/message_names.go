// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ThingName is what a message calls a thing that it would otherwise name by its ID.
type ThingName struct {
	Name string
	// SANs are the names of a certificate; Certificate says that the thing is one.
	SANs        []string
	Certificate bool
}

// ThingNames returns the names of the records that ids are the IDs of. Every id is a
// UUID; one that names nothing is left out. A privileged session is named, to follow the
// word "session", by who it is for (the sign-in subject) and its target.
func (s *Store) ThingNames(ctx context.Context, tenantID string, ids []string) (map[string]ThingName, error) {
	out := map[string]ThingName{}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.tenantQuery(ctx, tenantID, `
		SELECT id::text, name, '{}'::text[], false FROM identities WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, subject, sans, true FROM certificates WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, name, '{}', false FROM deployment_targets WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, name, '{}', false FROM agents WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, name, '{}', false FROM owners WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, name, '{}', false FROM issuers WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, common_name, '{}', false FROM ca_authorities WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, name, '{}', false FROM honey_tokens WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, name, '{}', false FROM discovery_sources WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, 'of ' || subject || ' on ' || target_type || '/' || target_id, '{}', false
		  FROM pam_sessions WHERE tenant_id = $1 AND id = ANY($2::uuid[])
		UNION ALL SELECT id::text, 'access key of ' || subject, '{}', false FROM api_tokens WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
		[]any{tenantID, ids}, func(rows pgx.Rows) error {
			for rows.Next() {
				var id string
				var thing ThingName
				if err := rows.Scan(&id, &thing.Name, &thing.SANs, &thing.Certificate); err != nil {
					return err
				}
				out[id] = thing
			}
			return rows.Err()
		})
	return out, err
}
