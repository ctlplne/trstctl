// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// GraphIdentity is the part of a lifecycle identity used by the credential graph.
type GraphIdentity struct {
	ID, Name, OwnerID, Status string
	Kind                      IdentityKind
	IssuerID                  *string
	ResourceRefs              []string
}

var singleResourceFields = []string{"deployment_target", "target", "resource", "location", "provenance"}
var multipleResourceFields = []string{"deployment_targets", "resources", "locations", "reachable_resources"}

func listGraphIdentitiesTx(ctx context.Context, tx pgx.Tx, tenantID string) ([]GraphIdentity, error) {
	// The graph uses only deployment attributes. Most identities have none.
	// Fetching the other attributes can copy entire CSRs for every graph read.
	fields := slices.Concat(singleResourceFields, multipleResourceFields)
	rows, err := tx.Query(ctx, `SELECT id::text, kind, name, owner_id::text, issuer_id::text, status,
        CASE WHEN jsonb_typeof(attributes) = 'object' AND attributes ?| $2::text[] THEN
            (SELECT jsonb_object_agg(field, attributes -> field)
             FROM unnest($2::text[]) AS fields(field) WHERE attributes ? field)
        END
        FROM identities WHERE tenant_id = $1 ORDER BY created_at, id`, tenantID, fields)
	if err != nil {
		return nil, err
	}
	identities := graphRows[GraphIdentity]{tail: []GraphIdentity{}}
	var identity GraphIdentity
	var attributes []byte
	_, err = pgx.ForEachRow(rows, []any{&identity.ID, &identity.Kind, &identity.Name, &identity.OwnerID,
		&identity.IssuerID, &identity.Status, &attributes}, func() error {
		if len(attributes) != 0 {
			refs, err := graphIdentityResourceRefs(attributes)
			if err != nil {
				return err
			}
			identity.ResourceRefs = refs
		}
		identities.add(identity)
		// The SQL NULL for a row with no deployment attributes must leave
		// its resource list empty, even after a row that supplied one.
		identity = GraphIdentity{}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return identities.rows(), nil
}

func graphIdentityResourceRefs(attributes []byte) ([]string, error) {
	var metadata map[string]any
	decoder := json.NewDecoder(bytes.NewReader(attributes))
	// An unrecognized array member, including an arbitrary-precision JSON
	// number, must not suppress the valid string references beside it.
	decoder.UseNumber()
	if err := decoder.Decode(&metadata); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var refs []string
	add := func(value any) {
		text, ok := value.(string)
		if !ok {
			return
		}
		ref := strings.TrimSpace(text)
		if ref != "" && !seen[ref] {
			refs = append(refs, ref)
			seen[ref] = true
		}
	}
	for _, field := range singleResourceFields {
		add(metadata[field])
	}
	for _, field := range multipleResourceFields {
		values, _ := metadata[field].([]any)
		for _, v := range values {
			add(v)
		}
	}
	return refs, nil
}
