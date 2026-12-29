// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// IdentityEndpointIssuer records the authority explicitly reviewed for an
// endpoint enrollment. It contains public metadata, never CA credentials.
type IdentityEndpointIssuer struct {
	// Profile is the certificate profile an identity that has none takes when it
	// is put under management; empty leaves the identity's policy as it is.
	Profile             string `json:"profile_name,omitempty"`
	SubjectKeyAlgorithm string `json:"subject_key_algorithm,omitempty"`
	OwnerID             string `json:"owner_id"`
	Source              string `json:"source"`
	ID                  string `json:"id"`
	Name                string `json:"name"`
	PreviewFingerprint  string `json:"preview_fingerprint"`
	// WildcardAcknowledged records that somebody accepted the reach of a
	// wildcard name.
	WildcardAcknowledged bool `json:"wildcard_blast_radius_acknowledged,omitempty"`
}

// AddWildcardAttributes writes what a wildcard identity must say about itself:
// that its reach was accepted, and that it is proven through DNS.
func (i IdentityEndpointIssuer) AddWildcardAttributes(attributes map[string]any) {
	if i.WildcardAcknowledged {
		attributes["wildcard_blast_radius_acknowledged"], attributes["validation_method"] = true, "dns-01"
	}
}

// CertificateNameCovers reports whether a listener that is checked under
// serverName proves a certificate for name: the same name, or one label under a
// wildcard.
func CertificateNameCovers(name, serverName string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	serverName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(serverName)), ".")
	if name == serverName {
		return true
	}
	suffix, wildcard := strings.CutPrefix(name, "*")
	if !wildcard || !strings.HasPrefix(suffix, ".") {
		return false
	}
	label, under := strings.CutSuffix(serverName, suffix)
	return under && label != "" && !strings.ContainsAny(label, ".*")
}

var ErrIdentityEnrollmentConflict = errors.New("identity cannot be enrolled with this owner and issuer")

// ValidateEndpointReplacementSource requires the exact managed listener. A
// replacement retains the DNS name but is a separate credential lifecycle. unconfirmed says
// that the identity still reads issued although its certificate is installed.
func ValidateEndpointReplacementSource(identity Identity, name, targetID string, unconfirmed bool) error {
	if (identity.Kind != KindX509Certificate && identity.Kind != "x509") ||
		(identity.Status != "deployed" && identity.Status != "renewal_failed" && identity.Status != "revoked" &&
			(identity.Status != "issued" || !unconfirmed)) {
		return fmt.Errorf("%w: replacement requires an X.509 identity that is deployed, renewal_failed, revoked or installed and not confirmed", ErrIdentityEnrollmentConflict)
	}
	var attrs struct {
		TargetID string `json:"deployment_target_id"`
	}
	if json.Unmarshal(identity.Attributes, &attrs) != nil || targetID == "" || attrs.TargetID != targetID || identity.Name != name {
		return fmt.Errorf("%w: replacement must name the original identity's exact DNS name and destination", ErrIdentityEnrollmentConflict)
	}
	return nil
}

// ActiveEndpointReplacement reads the current successor for an operator preview.
// Execution must recheck with ActiveEndpointReplacementTx under the original's lock.
func (s *Store) ActiveEndpointReplacement(ctx context.Context, tenantID, originalID string) (string, error) {
	var id string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		id, err = s.ActiveEndpointReplacementTx(ctx, tx, tenantID, originalID)
		return err
	})
	return id, err
}

// ActiveEndpointReplacementTx is read under the original identity's row lock
// by replacement creation and renewal. This serializes their decisions about
// the same original. Revocation of the original is always allowed.
func (s *Store) ActiveEndpointReplacementTx(ctx context.Context, tx pgx.Tx, tenantID, originalID string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM identities
		WHERE tenant_id = $1 AND attributes->>'endpoint_replaces_identity_id' = $2
		AND status IN ('issued', 'deployed', 'renewing', 'renewal_failed') ORDER BY created_at, id LIMIT 1`, tenantID, originalID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// ConflictingTargetBindings returns active identities that can write to the
// same configured destination. A reviewed replacement may coexist with its
// exact predecessor and its same-target replacement ancestors until the
// operator retires them; any unrelated writer is a conflict. Requested
// identities are included because issuance can still deploy after this read.
func (s *Store) ConflictingTargetBindings(ctx context.Context, tenantID, targetID, identityID, predecessorID string, includeRequested bool) ([]string, error) {
	var conflicts []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		conflicts, err = s.ConflictingTargetBindingsTx(ctx, tx, tenantID, targetID, identityID, predecessorID, includeRequested)
		return err
	})
	return conflicts, err
}

func (s *Store) ConflictingTargetBindingsTx(ctx context.Context, tx pgx.Tx, tenantID, targetID, identityID, predecessorID string, includeRequested bool) ([]string, error) {
	if targetID == "" {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `WITH RECURSIVE predecessors(id) AS (
		SELECT $4::text WHERE $4 <> ''
		UNION
		SELECT parent.id::text FROM identities current
		JOIN predecessors ON current.id::text = predecessors.id
		JOIN identities parent ON parent.tenant_id = $1
		  AND parent.id::text = current.attributes->>'endpoint_replaces_identity_id'
		  AND parent.attributes->>'deployment_target_id' = $2
		WHERE current.tenant_id = $1 AND current.attributes->>'deployment_target_id' = $2
	)
	SELECT id::text FROM identities
		WHERE tenant_id = $1 AND kind IN ('x509_certificate', 'x509')
		AND attributes->>'deployment_target_id' = $2
		AND id::text <> $3 AND id::text NOT IN (SELECT id FROM predecessors)
		AND (status IN ('issued', 'deployed', 'renewing', 'renewal_failed')
		  OR ($5 AND status = 'requested'))
		ORDER BY id LIMIT 20`, tenantID, targetID, identityID, predecessorID, includeRequested)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var conflicts []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		conflicts = append(conflicts, id)
	}
	return conflicts, rows.Err()
}

// LockTargetBindingTx serializes competing enrollment and renewal decisions
// for one physical destination. Call before ConflictingTargetBindingsTx in a
// mutating command so two requests cannot both observe an empty destination.
func (s *Store) LockTargetBindingTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string) error {
	var id string
	return tx.QueryRow(ctx, `SELECT id::text FROM deployment_targets
		WHERE tenant_id = $1 AND id::text = $2 FOR UPDATE`, tenantID, targetID).Scan(&id)
}

// EndpointReplacementWorkPendingTx refuses to start while earlier issuance,
// renewal, deployment, or rollback can still write to the listener. Payload
// identity_id and target lanes are public routing metadata, outside key seals.
func (s *Store) EndpointReplacementWorkPendingTx(ctx context.Context, tx pgx.Tx, tenantID, originalID, targetID string) (bool, error) {
	var pending bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox
		WHERE tenant_id = $1 AND status IN ('pending', 'processing')
		AND (effect_lane = $3 OR CASE WHEN destination IN
		('ca.issue', 'ca.renew', 'endpoint.renew', 'connector.deploy', 'connector.rollback')
		THEN convert_from(payload, 'UTF8')::jsonb->>'identity_id' = $2 ELSE false END))`, tenantID, originalID, ConnectorTargetLanePrefix+targetID).Scan(&pending)
	return pending, err
}

// ValidateIdentityEndpointIssuer runs on the command before append. An
// enrollment may pin an unconfigured requested identity, but cannot repurpose an
// already managed identity or silently replace its owner or authority.
func ValidateIdentityEndpointIssuer(identity Identity, issuer IdentityEndpointIssuer) error {
	if err := validateEndpointIssuerFields(issuer); err != nil {
		return err
	}
	// The served identity API also accepts the historical "x509" spelling.
	if x509 := identity.Kind == KindX509Certificate || identity.Kind == "x509"; x509 && identity.Status != "requested" {
		return fmt.Errorf("%w: %s is set up already as identity %s (%s). Open it under Machine identities. To change its owner, CA, rule or key, replace that managed certificate on the Destinations page; to serve the same name from another host, add a server there; a plain renewal needs neither",
			ErrIdentityEnrollmentConflict, identity.Name, identity.ID, identity.Status)
	}
	if (identity.Kind != KindX509Certificate && identity.Kind != "x509") || identity.Status != "requested" || identity.OwnerID != issuer.OwnerID {
		return fmt.Errorf("%w: existing identity %s has kind %s, status %s and owner %s; enrollment requires a requested X.509 identity with the selected owner", ErrIdentityEnrollmentConflict, identity.ID, identity.Kind, identity.Status, identity.OwnerID)
	}
	var attributes map[string]json.RawMessage
	if len(identity.Attributes) > 0 {
		if err := json.Unmarshal(identity.Attributes, &attributes); err != nil {
			return fmt.Errorf("%w: invalid existing issuer metadata", ErrIdentityEnrollmentConflict)
		}
	}
	for key, want := range map[string]string{"issuing_authority_source": issuer.Source, "issuing_authority_id": issuer.ID} {
		if raw, exists := attributes[key]; exists {
			var got string
			if json.Unmarshal(raw, &got) != nil || (strings.TrimSpace(got) != "" && got != want) {
				return fmt.Errorf("%w: existing identity %s is pinned to a different issuer; create a separate replacement identity before changing CA", ErrIdentityEnrollmentConflict, identity.ID)
			}
		}
	}
	if issuer.SubjectKeyAlgorithm != "" {
		if raw, exists := attributes["subject_key_algorithm"]; exists {
			var got string
			if json.Unmarshal(raw, &got) != nil || (got != "" && got != issuer.SubjectKeyAlgorithm) {
				return fmt.Errorf("%w: existing subject algorithm differs; create a separate replacement before changing algorithms", ErrIdentityEnrollmentConflict)
			}
		}
	}
	return nil
}

// ValidateEndpointSubjectAlgorithm names the explicit host generators; omission
// retains the historical/default choice. It never maps one algorithm to another.
func ValidateEndpointSubjectAlgorithm(algorithm string) error {
	switch algorithm {
	case "", "ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return nil
	default:
		return fmt.Errorf("%w: unsupported subject_key_algorithm %q; no algorithm substitution is authorized", ErrIdentityEnrollmentConflict, algorithm)
	}
}

func validateEndpointIssuerFields(issuer IdentityEndpointIssuer) error {
	if err := ValidateEndpointSubjectAlgorithm(issuer.SubjectKeyAlgorithm); err != nil {
		return err
	}
	if issuer.OwnerID == "" || issuer.ID == "" || issuer.Name == "" ||
		(issuer.Source != "platform" && issuer.Source != "private" && issuer.Source != "external") {
		return fmt.Errorf("%w: an exact owner and issuer are required", ErrIdentityEnrollmentConflict)
	}
	return nil
}

// BindIdentityEndpointIssuerTx replays accepted public authority metadata.
// Validate the immutable payload, not today's lifecycle: inline application may
// have already issued or revoked the identity before background catch-up reads
// the original binding event. New commands still validate owner, status, and CA
// under the identity lock before appending that event.
func (s *Store) BindIdentityEndpointIssuerTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, issuer IdentityEndpointIssuer) error {
	if err := validateEndpointIssuerFields(issuer); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE identities
		SET attributes = attributes || jsonb_build_object(
			'issuing_authority_source', $3::text, 'issuing_authority_id', $4::text,
			'issuing_authority_name', $5::text, 'endpoint_preview_sha256', $6::text)
            || CASE WHEN $7::text = '' THEN '{}'::jsonb ELSE jsonb_build_object('subject_key_algorithm', $7::text) END
            || CASE WHEN $8::text = '' OR jsonb_exists(attributes, 'profile_name') THEN '{}'::jsonb ELSE jsonb_build_object('profile_name', $8::text) END
            || CASE WHEN $9::boolean THEN jsonb_build_object('wildcard_blast_radius_acknowledged', true, 'validation_method', 'dns-01') ELSE '{}'::jsonb END
		WHERE tenant_id = $1 AND id = $2`, tenantID, identityID, issuer.Source, issuer.ID, issuer.Name, issuer.PreviewFingerprint, issuer.SubjectKeyAlgorithm, issuer.Profile, issuer.WildcardAcknowledged)
	return err
}

// IdentityHoldingCertificateOnTarget names the active identity bound to
// targetID whose issued or delivered certificate carries fingerprint: the
// predecessor a post-quantum replacement on the same destination succeeds
// (A41, B5-2). The replacement itself is excluded. Empty when no active
// identity on the target owns that leaf, which leaves the conflict rule to
// treat every other writer as a conflict.
func (s *Store) IdentityHoldingCertificateOnTarget(ctx context.Context, tenantID, targetID, excludeIdentityID, fingerprint string) (string, error) {
	if targetID == "" || fingerprint == "" {
		return "", nil
	}
	var holder string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM identities
			WHERE tenant_id = $1 AND kind IN ('x509_certificate', 'x509')
			AND attributes->>'deployment_target_id' = $2 AND id::text <> $3
			AND status IN ('issued', 'deployed', 'renewing', 'renewal_failed')
			ORDER BY created_at, id LIMIT 20`, tenantID, targetID, excludeIdentityID)
		if err != nil {
			return err
		}
		candidates := make([]string, 0, 4)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			candidates = append(candidates, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range candidates {
			owns, err := s.IdentityOwnsCertificateFingerprintTx(ctx, tx, tenantID, id, fingerprint)
			if err != nil {
				return err
			}
			if owns {
				holder = id
				return nil
			}
		}
		return nil
	})
	return holder, err
}

// ApplyIdentityProfileChangedTx makes profile the one the identity's issuance and
// renewals follow.
func (s *Store) ApplyIdentityProfileChangedTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, profile string) error {
	if strings.TrimSpace(identityID) == "" || strings.TrimSpace(profile) == "" {
		return fmt.Errorf("store: a profile change names an identity and a profile")
	}
	_, err := tx.Exec(ctx, `UPDATE identities
		SET attributes = (COALESCE(attributes, '{}'::jsonb) - 'profile') || jsonb_build_object('profile_name', $3::text)
		WHERE tenant_id = $1 AND id = $2`, tenantID, identityID, profile)
	return err
}

// IdentityRenewalPause records why automatic renewal of an identity on one
// target is held (B4-8): an operator rolled that target back, and until an
// operator resumes it the control plane must not redeploy there on its own.
type IdentityRenewalPause struct {
	PausedAt time.Time `json:"paused_at"`
	Reason   string    `json:"reason"`
}

// identityRenewalPausedAttribute is the attributes key holding the pauses, a
// JSON object keyed by target id. The identity's other targets keep renewing.
const identityRenewalPausedAttribute = "renewal_paused"

// IdentityRenewalPauses reads the pauses off an identity's attributes; a
// malformed or absent object reads as no pause, never as one.
func IdentityRenewalPauses(attributes json.RawMessage) map[string]IdentityRenewalPause {
	var attrs struct {
		Paused map[string]IdentityRenewalPause `json:"renewal_paused"`
	}
	if len(attributes) == 0 || json.Unmarshal(attributes, &attrs) != nil {
		return nil
	}
	return attrs.Paused
}

// PausedIdentityIDsOnTarget filters for active holds before listing IDs.
// A target may serve many more identities than the bounded rollback search.
// A failed read is not evidence that automatic renewal has resumed.
func (s *Store) PausedIdentityIDsOnTarget(ctx context.Context, tenantID, targetID string) ([]string, error) {
	var paused []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, attributes -> $3::text
    FROM identities
    WHERE tenant_id = $1 AND kind IN ('x509_certificate','x509')
      AND status IN ('issued','deployed','renewing','renewal_failed')
      AND attributes->>'deployment_target_id' = $2
      AND jsonb_exists(attributes -> $3::text, $2)
    ORDER BY id`, tenantID, targetID, identityRenewalPausedAttribute)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var holds map[string]IdentityRenewalPause
			if err := rows.Scan(&id, &holds); err != nil {
				return err
			}
			if _, exists := holds[targetID]; !exists {
				return fmt.Errorf("store: invalid target renewal pause")
			}
			paused = append(paused, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return paused, nil
}

// ApplyIdentityRenewalPauseTx projects identity.renewal_paused / resumed: the
// pause is added under its target id with the time and reason, or removed.
func (s *Store) ApplyIdentityRenewalPauseTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, targetID string, paused bool, reason string, at time.Time) error {
	if strings.TrimSpace(identityID) == "" || strings.TrimSpace(targetID) == "" {
		return fmt.Errorf("store: a renewal pause names an identity and a target")
	}
	if paused {
		_, err := tx.Exec(ctx, `UPDATE identities
			SET attributes = COALESCE(attributes, '{}'::jsonb) || jsonb_build_object($3::text,
			      COALESCE(attributes -> $3::text, '{}'::jsonb) || jsonb_build_object($4::text,
			        jsonb_build_object('paused_at', $5::timestamptz, 'reason', $6::text)))
			WHERE tenant_id = $1 AND id = $2`, tenantID, identityID, identityRenewalPausedAttribute, targetID, at.UTC(), reason)
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE identities
		SET attributes = COALESCE(attributes, '{}'::jsonb) || jsonb_build_object($3::text,
		      COALESCE(attributes -> $3::text, '{}'::jsonb) - $4::text)
		WHERE tenant_id = $1 AND id = $2`, tenantID, identityID, identityRenewalPausedAttribute, targetID)
	return err
}

// ReplacingIdentities names, for each of ids whose site now serves the certificate of an
// identity that replaced it, that successor (see handedOverSQL).
func (s *Store) ReplacingIdentities(ctx context.Context, tenantID string, ids []string) (map[string]string, error) {
	out := make(map[string]string)
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT attributes->>'endpoint_replaces_identity_id', id::text FROM identities
			WHERE tenant_id = $1 AND attributes->>'endpoint_replaces_identity_id' = ANY($2::text[])
			  AND status IN ('deployed', 'renewing', 'renewal_failed') ORDER BY created_at, id`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var old, successor string
			if err := rows.Scan(&old, &successor); err != nil {
				return err
			}
			out[old] = successor
		}
		return rows.Err()
	})
	return out, err
}
