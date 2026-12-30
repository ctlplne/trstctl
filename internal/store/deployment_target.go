// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// DeploymentTarget is a place credentials get deployed (a connector target),
// such as a Kubernetes cluster, a file path, a load balancer, or an SSH host.
type DeploymentTarget struct {
	ID              string
	TenantID        string
	Name            string
	Type            string          // connector name/kind, kept as "type" for the existing table.
	Config          json.RawMessage // connector configuration; non-secret
	RevisionID      string
	ConfiguredBy    string
	ConfiguredByRef string
	Enabled         bool
	// EnabledSet distinguishes an explicit disabled target from legacy callers
	// that predate execution readiness. Omitted legacy state defaults to enabled;
	// new API and event paths always set this marker explicitly.
	EnabledSet bool
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

func deploymentTargetEnabled(d DeploymentTarget) bool {
	if !d.EnabledSet {
		return true
	}
	return d.Enabled
}

// ApplyDeploymentTargetUpsertedTx projects a deployment_target.upserted event.
// createdAt is the event timestamp; updates keep the original created_at so a
// replay preserves when the target first appeared.
func (s *Store) ApplyDeploymentTargetUpsertedTx(ctx context.Context, tx pgx.Tx, d DeploymentTarget, revisionID string, createdAt time.Time) error {
	if revisionID == "" {
		return fmt.Errorf("store: deployment target revision id is required")
	}
	enabled := deploymentTargetEnabled(d)
	if _, err := tx.Exec(ctx,
		`INSERT INTO deployment_target_revisions
		        (tenant_id, target_id, revision_id, name, type, config, enabled, configured_by, configured_by_ref, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10)
		 ON CONFLICT (tenant_id, target_id, revision_id) DO NOTHING`,
		d.TenantID, d.ID, revisionID, d.Name, d.Type, jsonbOrEmpty(d.Config), enabled, d.ConfiguredBy, d.ConfiguredByRef, createdAt); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO deployment_targets
		        (id, tenant_id, name, type, config, revision_id, enabled, configured_by, configured_by_ref, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $10)
		 ON CONFLICT (id) DO UPDATE
		    SET name = EXCLUDED.name, type = EXCLUDED.type, config = EXCLUDED.config,
		        revision_id = EXCLUDED.revision_id, enabled = EXCLUDED.enabled,
		        configured_by = EXCLUDED.configured_by, configured_by_ref = EXCLUDED.configured_by_ref,
		        updated_at = EXCLUDED.updated_at
		  WHERE deployment_targets.tenant_id = EXCLUDED.tenant_id`,
		d.ID, d.TenantID, d.Name, d.Type, jsonbOrEmpty(d.Config), revisionID, enabled, d.ConfiguredBy, d.ConfiguredByRef, createdAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("store: deployment target id is already owned by another tenant")
	}
	// A saved destination is read again, and a permission given for another
	// address, profile or slot ends.
	_, err = tx.Exec(ctx, `UPDATE deployment_targets SET key_storage = '', key_storage_said = '', key_storage_why = '',
			key_storage_device = '', key_storage_binding = '', key_storage_object = '', key_storage_read_at = NULL,
			software_key_allowed_by = CASE WHEN software_key_address_sha256 = $3 THEN software_key_allowed_by ELSE '' END,
			software_key_approved_by = CASE WHEN software_key_address_sha256 = $3 THEN software_key_approved_by ELSE '' END,
			software_key_reason = CASE WHEN software_key_address_sha256 = $3 THEN software_key_reason ELSE '' END,
			software_key_allowed_at = CASE WHEN software_key_address_sha256 = $3 THEN software_key_allowed_at END,
			software_key_address_sha256 = CASE WHEN software_key_address_sha256 = $3 THEN software_key_address_sha256 ELSE '' END
		WHERE tenant_id = $1 AND id = $2`, d.TenantID, d.ID, TargetKeyAddress(d))
	return err
}

// ApplyDeploymentTargetDeletedTx projects deployment_target.deleted.
func (s *Store) ApplyDeploymentTargetDeletedTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	_, err := tx.Exec(ctx, `DELETE FROM deployment_targets WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	return err
}

// UpsertDeploymentTarget inserts or updates a target in its tenant context.
func (s *Store) UpsertDeploymentTarget(ctx context.Context, d DeploymentTarget) error {
	revisionID := "direct:" + uuid.NewString()
	createdAt := time.Now().UTC()
	return s.WithTenant(ctx, d.TenantID, func(tx pgx.Tx) error {
		return s.ApplyDeploymentTargetUpsertedTx(ctx, tx, d, revisionID, createdAt)
	})
}

// DeleteDeploymentTarget deletes a target in its tenant context.
func (s *Store) DeleteDeploymentTarget(ctx context.Context, tenantID, id string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM deployment_targets WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		return err
	})
}

// GetDeploymentTarget loads a target in its tenant context.
func (s *Store) GetDeploymentTarget(ctx context.Context, tenantID, id string) (DeploymentTarget, error) {
	var (
		d   DeploymentTarget
		cfg []byte
	)
	if !isUUIDText(id) {
		// Target ids are UUIDs, so any other text names no target. Asking the
		// database would answer an invalid-input error, not "not found".
		return d, pgx.ErrNoRows
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, name, type, config, revision_id, enabled, configured_by, configured_by_ref, created_at, updated_at
			   FROM deployment_targets WHERE tenant_id = $1 AND id = $2`, tenantID, id).
			Scan(&d.ID, &d.TenantID, &d.Name, &d.Type, &cfg, &d.RevisionID, &d.Enabled, &d.ConfiguredBy, &d.ConfiguredByRef, &d.CreatedAt, &d.UpdatedAt)
	})
	d.Config = cfg
	d.EnabledSet = err == nil
	return d, err
}

// ListDeploymentTargets returns all targets for a tenant.
func (s *Store) ListDeploymentTargets(ctx context.Context, tenantID string) ([]DeploymentTarget, error) {
	var out []DeploymentTarget
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, name, type, config, revision_id, enabled, configured_by, configured_by_ref, created_at, updated_at
			   FROM deployment_targets WHERE tenant_id = $1 ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				d   DeploymentTarget
				cfg []byte
			)
			if err := rows.Scan(&d.ID, &d.TenantID, &d.Name, &d.Type, &cfg, &d.RevisionID, &d.Enabled, &d.ConfiguredBy, &d.ConfiguredByRef, &d.CreatedAt, &d.UpdatedAt); err != nil {
				return err
			}
			d.Config = cfg
			d.EnabledSet = true
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// GetDeploymentTargetRevision loads immutable target metadata by the event ID
// pinned into an outbox intent. Ordinary edits can therefore never redirect a
// retry to a different endpoint or credential reference.
func (s *Store) GetDeploymentTargetRevision(ctx context.Context, tenantID, targetID, revisionID string) (DeploymentTarget, error) {
	var (
		d   DeploymentTarget
		cfg []byte
	)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT target_id::text, tenant_id::text, name, type, config, revision_id, enabled, configured_by, configured_by_ref, created_at
			   FROM deployment_target_revisions
			  WHERE tenant_id = $1 AND target_id = $2 AND revision_id = $3`,
			tenantID, targetID, revisionID).
			Scan(&d.ID, &d.TenantID, &d.Name, &d.Type, &cfg, &d.RevisionID, &d.Enabled, &d.ConfiguredBy, &d.ConfiguredByRef, &d.CreatedAt)
	})
	d.Config = cfg
	d.EnabledSet = err == nil
	d.UpdatedAt = d.CreatedAt
	return d, err
}

// LastDeploymentTarget is GetDeploymentTarget, and for a deleted destination how it was last.
// An identity keeps the ID of its destination, so a destination that is made again under the
// same ID gets the identity's certificates.
func (s *Store) LastDeploymentTarget(ctx context.Context, tenantID, id string) (DeploymentTarget, error) {
	target, err := s.GetDeploymentTarget(ctx, tenantID, id)
	if !IsNotFound(err) || !isUUIDText(id) {
		return target, err
	}
	var revision string
	if err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT revision_id FROM deployment_target_revisions
			WHERE tenant_id = $1 AND target_id = $2 ORDER BY created_at DESC, revision_id DESC LIMIT 1`, tenantID, id).Scan(&revision)
	}); err != nil {
		return target, err
	}
	return s.GetDeploymentTargetRevision(ctx, tenantID, id, revision)
}

// PredecessorCertificate is the certificate the current one replaced.
type PredecessorCertificate struct {
	Serial      string
	Fingerprint string
}

// ResolvePredecessorCertificate walks an identity's replacement chain to the
// certificate the current one replaced.
//
// Lives here rather than in one caller because two callers need it and for
// opposite reasons: the API resolves it when an OPERATOR asks for a rollback,
// and the agent channel resolves it when VERIFICATION decides one is warranted
// (D2). Two copies of a chain walk would drift, and the one that drifts is the
// automatic path — the one nobody watches.
//
// An empty value rather than an error when there is no predecessor: "this is
// the first credential on this target" is an ordinary state, and a 500 for a
// target that has simply never been renewed would be wrong.
func (s *Store) ResolvePredecessorCertificate(ctx context.Context, tenantID, identityID string) PredecessorCertificate {
	if strings.TrimSpace(identityID) == "" {
		return PredecessorCertificate{}
	}
	identity, err := s.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return PredecessorCertificate{}
	}
	certs, err := s.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
	if err != nil || len(certs) == 0 {
		return PredecessorCertificate{}
	}
	current := certs[len(certs)-1]
	if current.ReplacesID == nil || strings.TrimSpace(*current.ReplacesID) == "" {
		return PredecessorCertificate{}
	}
	previous, err := s.GetCertificate(ctx, tenantID, *current.ReplacesID)
	if err != nil {
		return PredecessorCertificate{}
	}
	return PredecessorCertificate{Serial: previous.Serial, Fingerprint: previous.Fingerprint}
}

// ResolvePredecessorCertificateForFingerprint follows the replacement edge
// from the exact certificate a deploy attempted. The automatic wrong-SAN path
// must use this form: a malformed successor whose SAN omits the identity name
// is intentionally absent from ListActiveIssuedCertificatesForIdentity, and
// that is precisely the certificate whose predecessor must be recoverable.
func (s *Store) ResolvePredecessorCertificateForFingerprint(ctx context.Context, tenantID, currentFingerprint string) PredecessorCertificate {
	currentFingerprint = strings.TrimSpace(currentFingerprint)
	if currentFingerprint == "" {
		return PredecessorCertificate{}
	}
	current, err := s.GetCertificateByFingerprint(ctx, tenantID, currentFingerprint)
	if err != nil || current.ReplacesID == nil || strings.TrimSpace(*current.ReplacesID) == "" {
		return PredecessorCertificate{}
	}
	previous, err := s.GetCertificate(ctx, tenantID, *current.ReplacesID)
	if err != nil {
		return PredecessorCertificate{}
	}
	return PredecessorCertificate{Serial: previous.Serial, Fingerprint: previous.Fingerprint}
}

// DeploymentTargetSummary excludes the target's name, configuration and
// revision. A paged reader should not have to load any of these fields.
type DeploymentTargetSummary struct {
	ID, Connector string
	Enabled       bool
}

// DeploymentTargetWindow uses the same immutable order as ListDeploymentTargets.
// The window includes the anchor (if any) and one lookahead row. Reading both
// in one statement avoids a check-then-delete race between two store calls.
// An absent or foreign anchor gives an empty window, never the first page.
func (s *Store) DeploymentTargetWindow(ctx context.Context, tenantID, anchor string, limit int) ([]DeploymentTargetSummary, error) {
	if limit < 1 || limit > 100 {
		return nil, fmt.Errorf("store: invalid deployment target window size")
	}
	take := limit + 1
	if anchor != "" {
		take++
	}
	var out []DeploymentTargetSummary
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, type, enabled
			FROM deployment_targets WHERE tenant_id = $1
			AND ($2::text = '' OR (created_at, id) >= (
				SELECT created_at, id FROM deployment_targets
				WHERE tenant_id = $1 AND id = NULLIF($2::text, '')::uuid
			))
			ORDER BY created_at, id LIMIT $3`, tenantID, anchor, take)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row DeploymentTargetSummary
			if err := rows.Scan(&row.ID, &row.Connector, &row.Enabled); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}

// SiteDestination carries only the coordinates a close may remove. The
// retirement event records the exact owner and revision through its internal
// command key. Closing without permission never records a removal key.
type SiteDestination struct {
	IdentityID, OwnerID, ID, Name, RevisionID string
	RetiredBy                                 string
}

// RemovalKey uses the reserved internal key namespace. Every coordinate
// except the final revision is a canonical UUID read from PostgreSQL.
func (d SiteDestination) RemovalKey(tenantID string) string {
	return "close-site-destination:" + crypto.SHA256Hex([]byte(strings.Join(
		[]string{tenantID, d.IdentityID, d.OwnerID, d.ID, d.RevisionID}, "\x00")))
}

// DestinationsUsedOnlyBy maps each of the named identities to its deployment target, when no other
// identity that is in service uses the target: closing the named ones leaves it without a use.
func (s *Store) DestinationsUsedOnlyBy(ctx context.Context, tenantID string, identityIDs []string) (map[string]SiteDestination, error) {
	out := map[string]SiteDestination{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH used_elsewhere AS (
			  SELECT DISTINCT attributes->>'deployment_target_id' AS target_id FROM identities
			   WHERE tenant_id = $1 AND status NOT IN ('retired','handed_over') AND attributes ? 'deployment_target_id' AND NOT (id = ANY($2::uuid[])))
			SELECT i.id::text, i.owner_id::text, t.id::text, t.name, t.revision_id,
                      coalesce((SELECT tr.idempotency_key FROM identity_transitions tr
                          WHERE tr.tenant_id = $1 AND tr.identity_id = i.id AND tr.event_type = 'identity.retired'
                          ORDER BY tr.seq DESC LIMIT 1), '')
                  FROM identities i
			  JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
			 WHERE i.tenant_id = $1 AND i.id = ANY($2::uuid[]) AND t.id::text NOT IN (SELECT target_id FROM used_elsewhere)`, tenantID, identityIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var target SiteDestination
			if err := rows.Scan(&target.IdentityID, &target.OwnerID, &target.ID, &target.Name, &target.RevisionID, &target.RetiredBy); err != nil {
				return err
			}
			out[target.IdentityID] = target
		}
		return rows.Err()
	})
	return out, err
}

var ErrSiteDestinationChanged = errors.New("site destination changed or is still in use")

// LockClosedSiteDestinationTx guards both the first removal and a retry.
// Serialize with enrollment on the target first. Use a fresh statement
// after taking the lock so a binding committed while we waited is visible.
// Even another site named in the same batch must have finished retiring.
func (s *Store) LockClosedSiteDestinationTx(ctx context.Context, tx pgx.Tx, tenantID string, d SiteDestination) error {
	if err := s.LockTargetBindingTx(ctx, tx, tenantID, d.ID); err != nil {
		return err
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT i.id::text FROM identities i
        JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = i.attributes->>'deployment_target_id'
        JOIN identity_transitions tr ON tr.tenant_id = $1 AND tr.identity_id = i.id
           AND tr.event_type = 'identity.retired' AND tr.idempotency_key = $6
        WHERE i.tenant_id = $1 AND i.id = $2 AND i.owner_id = $3 AND i.status = 'retired'
          AND t.id = $4 AND t.revision_id = $5
          AND NOT EXISTS (SELECT 1 FROM identities other
               WHERE other.tenant_id = $1 AND other.attributes->>'deployment_target_id' = t.id::text
                 AND other.status NOT IN ('retired','handed_over'))
        FOR UPDATE OF i`, tenantID, d.IdentityID, d.OwnerID, d.ID, d.RevisionID, d.RemovalKey(tenantID)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSiteDestinationChanged
	}
	return err
}
