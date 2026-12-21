// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Renewal key choices recorded with an installation check. Only an explicit
// host_generated choice lets the enrolled host replace a requester's key.
const (
	InstallationRenewalKeyUnchanged     = "unchanged"
	InstallationRenewalKeyHostGenerated = "host_generated"
)

// Installation check statuses.
const (
	InstallationCheckQueued   = "queued"
	InstallationCheckVerified = "verified"
	InstallationCheckFailed   = "failed"
)

// InstallationCheck records an observation. It contains no file paths and
// confers no signing or deployment authority. A verified host_generated row is
// the operator's recorded consent that the host may create the next key.
type InstallationCheck struct {
	TenantID, IdentityID, CheckID, CertificateID   string
	Fingerprint, TargetID, TargetRevision, AgentID string
	Connector, VerifyAddress, ServerName           string
	RenewalKey, RequestedBy                        string
	ReviewSHA256, RequestSHA256                    string
	RequestedAt                                    time.Time
	Status                                         string
	ObservedAt                                     *time.Time
	EvidenceDigest, FailureCode                    string
	EventSequence                                  uint64
}

// ApplyInstallationRequestTx clears the previous proof as soon as a new
// check starts. Replaying an earlier request cannot reinstate that proof.
func (s *Store) ApplyInstallationRequestTx(ctx context.Context, tx pgx.Tx, c InstallationCheck) error {
	_, err := tx.Exec(ctx, `INSERT INTO installation_checks
  (tenant_id,identity_id,check_id,certificate_id,fingerprint,target_id,target_revision,agent_id,
   connector,verify_address,server_name,renewal_key,requested_by,
   review_sha256,request_sha256,requested_at,status,event_sequence)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'queued',$17)
  ON CONFLICT (tenant_id,identity_id) DO UPDATE SET
    check_id=EXCLUDED.check_id, certificate_id=EXCLUDED.certificate_id, fingerprint=EXCLUDED.fingerprint,
    target_id=EXCLUDED.target_id, target_revision=EXCLUDED.target_revision, agent_id=EXCLUDED.agent_id,
    connector=EXCLUDED.connector, verify_address=EXCLUDED.verify_address, server_name=EXCLUDED.server_name,
    renewal_key=EXCLUDED.renewal_key, requested_by=EXCLUDED.requested_by,
    review_sha256=EXCLUDED.review_sha256, request_sha256=EXCLUDED.request_sha256,
    requested_at=EXCLUDED.requested_at, status='queued', observed_at=NULL,
    evidence_digest='', failure_code='', event_sequence=EXCLUDED.event_sequence
  WHERE installation_checks.event_sequence < EXCLUDED.event_sequence`,
		c.TenantID, c.IdentityID, c.CheckID, c.CertificateID, c.Fingerprint, c.TargetID, c.TargetRevision,
		c.AgentID, c.Connector, c.VerifyAddress, c.ServerName, c.RenewalKey, c.RequestedBy,
		c.ReviewSHA256, c.RequestSHA256, c.RequestedAt, c.EventSequence)
	return err
}

// ApplyInstallationAnswerTx accepts one terminal answer for the exact request.
// A late answer remains in the audit log without superseding a later check.
func (s *Store) ApplyInstallationAnswerTx(ctx context.Context, tx pgx.Tx, c InstallationCheck) error {
	_, err := tx.Exec(ctx, `UPDATE installation_checks
  SET status=$5,observed_at=$6,evidence_digest=$7,failure_code=$8,event_sequence=$9
  WHERE tenant_id=$1 AND check_id=$2 AND agent_id=$3 AND request_sha256=$4
    AND status='queued' AND event_sequence<$9`, c.TenantID, c.CheckID, c.AgentID, c.RequestSHA256,
		c.Status, c.ObservedAt, c.EvidenceDigest, c.FailureCode, c.EventSequence)
	return err
}

const installationCheckColumns = `tenant_id::text,identity_id::text,check_id::text,certificate_id::text,
    fingerprint,target_id::text,target_revision,agent_id::text,connector,verify_address,server_name,
    renewal_key,requested_by,review_sha256,request_sha256,requested_at,
    status,observed_at,evidence_digest,failure_code,event_sequence`

func scanInstallationCheck(row pgx.Row, c *InstallationCheck) error {
	return row.Scan(&c.TenantID, &c.IdentityID, &c.CheckID, &c.CertificateID, &c.Fingerprint, &c.TargetID,
		&c.TargetRevision, &c.AgentID, &c.Connector, &c.VerifyAddress, &c.ServerName,
		&c.RenewalKey, &c.RequestedBy, &c.ReviewSHA256, &c.RequestSHA256, &c.RequestedAt,
		&c.Status, &c.ObservedAt, &c.EvidenceDigest, &c.FailureCode, &c.EventSequence)
}

// LatestInstallationCheck looks up the last request, including a pending
// or failed request. A previous success cannot hide a later failure.
func (s *Store) LatestInstallationCheck(ctx context.Context, tenantID, identityID string) (InstallationCheck, bool, error) {
	var c InstallationCheck
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		c, err = s.LatestInstallationCheckTx(ctx, tx, tenantID, identityID)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return InstallationCheck{}, false, nil
	}
	return c, err == nil, err
}

// LatestInstallationCheckTx reads the identity's current check inside the
// caller's tenant transaction. It returns pgx.ErrNoRows when none exists.
func (s *Store) LatestInstallationCheckTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) (InstallationCheck, error) {
	var c InstallationCheck
	err := scanInstallationCheck(tx.QueryRow(ctx, `SELECT `+installationCheckColumns+`
    FROM installation_checks WHERE tenant_id=$1 AND identity_id=$2`, tenantID, identityID), &c)
	return c, err
}

// InstallationCheckByID reads one check by its ID within the tenant.
func (s *Store) InstallationCheckByID(ctx context.Context, tenantID, checkID string) (InstallationCheck, bool, error) {
	var c InstallationCheck
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanInstallationCheck(tx.QueryRow(ctx, `SELECT `+installationCheckColumns+`
    FROM installation_checks WHERE tenant_id=$1 AND check_id=$2`, tenantID, checkID), &c)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return InstallationCheck{}, false, nil
	}
	return c, err == nil, err
}

// HostKeyConsent reports whether the operator chose a host-generated key for
// this exact certificate and destination, and whether the host verified that
// certificate on that destination. Nothing else authorizes replacing a
// requester-held key.
func (s *Store) HostKeyConsent(ctx context.Context, tenantID, identityID, certificateID, targetID string) (bool, error) {
	var consented bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM installation_checks
    WHERE tenant_id=$1 AND identity_id=$2 AND certificate_id=$3 AND target_id=$4
      AND status='verified' AND renewal_key='host_generated')`,
			tenantID, identityID, certificateID, targetID).Scan(&consented)
	})
	return consented, err
}

// ActiveIdentityCertificateTx reads the identity's current active certificate
// inside the caller's tenant transaction.
func (s *Store) ActiveIdentityCertificateTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) (Certificate, bool, error) {
	var c Certificate
	err := activeIdentityCertificateTx(ctx, tx, tenantID, identityID, &c)
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, false, nil
	}
	return c, err == nil, err
}

// DeploymentTargetForShareTx reads a destination under a share lock, so an
// edit or deletion waits until the caller's decision commits.
func (s *Store) DeploymentTargetForShareTx(ctx context.Context, tx pgx.Tx, tenantID, id string) (DeploymentTarget, error) {
	var (
		d   DeploymentTarget
		cfg []byte
	)
	if !isUUIDText(id) {
		return d, pgx.ErrNoRows
	}
	err := tx.QueryRow(ctx,
		`SELECT id::text, tenant_id::text, name, type, config, revision_id, enabled, configured_by, configured_by_ref, created_at, updated_at
		   FROM deployment_targets WHERE tenant_id = $1 AND id = $2 FOR SHARE`, tenantID, id).
		Scan(&d.ID, &d.TenantID, &d.Name, &d.Type, &cfg, &d.RevisionID, &d.Enabled, &d.ConfiguredBy, &d.ConfiguredByRef, &d.CreatedAt, &d.UpdatedAt)
	d.Config = cfg
	d.EnabledSet = err == nil
	return d, err
}

// InstallationInventoryEvidence reads the answered installation checks of the
// given identities' active certificates on their bound destinations. It is
// inventory display evidence only: expiry recovery and delivery history keep
// using connector receipts, so a first observation never resolves an alert.
func (s *Store) InstallationInventoryEvidence(ctx context.Context, tenantID string, ids []string) (map[string]InventoryEvidence, error) {
	out := map[string]InventoryEvidence{}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT ic.identity_id::text, ic.fingerprint, ic.status, ic.observed_at,
       coalesce(c.status = 'active', false)
  FROM installation_checks ic
  JOIN identities i ON i.tenant_id = ic.tenant_id AND i.id = ic.identity_id
  LEFT JOIN certificates c ON c.tenant_id = ic.tenant_id AND c.id = ic.certificate_id
 WHERE ic.tenant_id = $1 AND ic.identity_id = ANY($2::uuid[]) AND ic.status IN ('verified', 'failed')
   AND coalesce(i.attributes->>'deployment_target_id', '') = ic.target_id::text`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id, status string
				e          InventoryEvidence
				observed   *time.Time
			)
			if err := rows.Scan(&id, &e.Fingerprint, &status, &observed, &e.Active); err != nil {
				return err
			}
			if status == InstallationCheckVerified {
				e.ObservedVantage, e.ObservedAt = "local", observed
			} else {
				e.ProbeFailed = true
			}
			out[id] = e
		}
		return rows.Err()
	})
	return out, err
}
