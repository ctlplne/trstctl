// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// An installation whose check failed changed the host all the same. Until a check finds that
// certificate at the listener, the site is unconfirmed: it is checked again, warned about and
// renewed on time, and nothing calls it deployed.

// installedSQL selects the receipts, under the alias r, that say which certificate was put on
// a site last: a delivery, whatever its check said, or a completed rollback.
const installedSQL = `((r.destination = 'connector.deploy' AND r.status IN ('delivered', 'verified'))
         OR (r.destination = 'connector.rollback' AND r.status = 'rolled_back')) AND r.fingerprint <> ''`

const installedOrderSQL = `coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC`

// unconfirmedReceiptSQL holds for an installation receipt r whose check failed.
const unconfirmedReceiptSQL = `r.destination = 'connector.deploy' AND r.reason = 'agent_delivered_verification_failed'`

// unconfirmedFingerprintSQL is the certificate that was installed last for identity i, at
// its current destination, and that no check has found at its listener, or NULL.
const unconfirmedFingerprintSQL = `(CASE WHEN EXISTS (SELECT 1 FROM connector_delivery_receipts f
           WHERE f.tenant_id = i.tenant_id AND f.identity_id = i.id AND f.destination = 'connector.deploy'
             AND f.reason = 'agent_delivered_verification_failed') THEN (SELECT CASE WHEN ` + unconfirmedReceiptSQL + `
              AND r.bound_target_id::text = i.attributes->>'deployment_target_id' THEN r.fingerprint END
           FROM connector_delivery_receipts r
          WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id AND ` + installedSQL + `
          ORDER BY ` + installedOrderSQL + ` LIMIT 1) END)`

// newestFailedSQL holds for a receipt f whose check failed and after which nothing else was
// installed for its identity. Every query starts from the few such receipts, which have
// their own index, so that a tenant's confirmed sites cost nothing.
const newestFailedSQL = `f.identity_id IS NOT NULL AND f.destination = 'connector.deploy' AND f.reason = 'agent_delivered_verification_failed'
     AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts r
       WHERE r.tenant_id = f.tenant_id AND r.identity_id = f.identity_id AND ` + installedSQL + `
         AND (coalesce(r.latest_event_sequence, 0), r.updated_at, r.id) > (coalesce(f.latest_event_sequence, 0), f.updated_at, f.id))`

// UnconfirmedInstallation is a site whose newest installation no check has confirmed.
type UnconfirmedInstallation struct {
	IdentityID   string
	Name         string
	Status       string
	OwnerID      string
	Attributes   json.RawMessage
	TargetID     string
	TargetName   string
	Target       string
	Connector    string
	TargetConfig json.RawMessage
	// TargetChangedAt is when the destination was last saved.
	TargetChangedAt time.Time
	Fingerprint     string
	NotBefore       time.Time
	NotAfter        time.Time
	// ReceiptKey, OutboxID and CommandQueuedAt name the installation that failed its check,
	// and Since when that check failed.
	ReceiptKey      string
	OutboxID        int64
	CommandQueuedAt *time.Time
	Since           time.Time
	// Address is where the latest look went and Reached and Mismatch what it found there.
	// Address is empty when the failed check left no observation.
	Address   string
	Reached   bool
	Mismatch  string
	CheckedAt *time.Time
	// Seen is true when a look after the installation found exactly this certificate.
	Seen        bool
	SeenAddress string
}

// UnconfirmedInstallationsQuery reads a tenant's unconfirmed sites; $2 narrows it to some
// identities and $3 bounds it. Where another certificate was installed since, for example
// that of a replacement, there is nothing left to confirm. It is exported so that a test can
// hold it to its plan.
const UnconfirmedInstallationsQuery = `
			WITH failed AS MATERIALIZED (
			  SELECT f.* FROM connector_delivery_receipts f
			   WHERE f.tenant_id = $1 AND ` + newestFailedSQL + `
			     AND ($2::text[] IS NULL OR f.identity_id = ANY($2::uuid[])))
			SELECT i.id::text, i.name, i.status, i.owner_id::text, i.attributes,
			       t.id::text, t.name, r.target, r.connector, t.config, t.updated_at,
			       r.fingerprint, c.not_before, c.not_after,
			       r.idempotency_key, coalesce(r.outbox_id, 0), r.command_queued_at, r.updated_at,
			       coalesce(look.address, ''), coalesce(look.reached, false), coalesce(look.mismatch, ''), look.last_checked_at,
			       good.address IS NOT NULL, coalesce(good.address, '')
			  FROM failed r
			  JOIN identities i ON i.tenant_id = $1 AND i.id = r.identity_id
			  JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id = r.bound_target_id
			  JOIN certificates c ON c.tenant_id = i.tenant_id AND c.fingerprint = r.fingerprint
			  LEFT JOIN LATERAL (SELECT ev.address, ev.reached, ev.mismatch, ev.last_checked_at FROM endpoint_verifications ev
			        WHERE ev.tenant_id = i.tenant_id AND ev.endpoint_id = t.id::text AND ev.expected_fingerprint = r.fingerprint
			        ORDER BY ev.last_checked_at DESC, ev.vantage LIMIT 1) look ON true
			  LEFT JOIN LATERAL (SELECT ev.address FROM endpoint_verifications ev
			        WHERE ev.tenant_id = i.tenant_id AND ev.endpoint_id = t.id::text AND ev.expected_fingerprint = r.fingerprint
			          AND ev.observed_fingerprint = r.fingerprint AND ev.reached AND ev.mismatch = ''
			          AND ev.event_sequence > coalesce(r.latest_event_sequence, 0)
			        ORDER BY ev.last_checked_at DESC, ev.vantage LIMIT 1) good ON true
			 WHERE i.tenant_id = $1 AND i.kind = 'x509_certificate'
			   AND i.status IN ('issued', 'deployed', 'renewing', 'renewal_failed')
			   AND i.attributes->>'deployment_target_id' = t.id::text
			   AND r.fingerprint = (SELECT r.fingerprint FROM connector_delivery_receipts r
			         WHERE r.tenant_id = i.tenant_id AND r.bound_target_id = t.id AND ` + installedSQL + `
			         ORDER BY ` + installedOrderSQL + ` LIMIT 1)
			   AND ($4::timestamptz IS NULL OR (r.updated_at, i.id) > ($4::timestamptz, $5::uuid))
			 ORDER BY r.updated_at, i.id
			 LIMIT $3`

// InstallationPosition is the place of a site in the order of the unconfirmed sites.
type InstallationPosition struct {
	Since      time.Time
	IdentityID string
}

// ListUnconfirmedInstallationsAfter lists the next unconfirmed sites after a position,
// or the oldest when after is nil.
func (s *Store) ListUnconfirmedInstallationsAfter(ctx context.Context, tenantID string, after *InstallationPosition, limit int) ([]UnconfirmedInstallation, error) {
	var out []UnconfirmedInstallation
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = listUnconfirmedInstallationsTx(ctx, tx, tenantID, nil, limit, after)
		return err
	})
	return out, err
}

// ListUnconfirmedInstallations lists a tenant's unconfirmed sites, oldest first. A nil ids
// lists every one, up to limit.
func (s *Store) ListUnconfirmedInstallations(ctx context.Context, tenantID string, ids []string, limit int) ([]UnconfirmedInstallation, error) {
	var out []UnconfirmedInstallation
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = listUnconfirmedInstallationsTx(ctx, tx, tenantID, ids, limit)
		return err
	})
	return out, err
}

func listUnconfirmedInstallationsTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string, limit int, after ...*InstallationPosition) ([]UnconfirmedInstallation, error) {
	var since *time.Time
	var identity *string
	if len(after) > 0 && after[0] != nil {
		since, identity = &after[0].Since, &after[0].IdentityID
	}
	rows, err := tx.Query(ctx, UnconfirmedInstallationsQuery, tenantID, ids, limit, since, identity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnconfirmedInstallation
	for rows.Next() {
		var u UnconfirmedInstallation
		if err := rows.Scan(&u.IdentityID, &u.Name, &u.Status, &u.OwnerID, &u.Attributes,
			&u.TargetID, &u.TargetName, &u.Target, &u.Connector, &u.TargetConfig, &u.TargetChangedAt,
			&u.Fingerprint, &u.NotBefore, &u.NotAfter,
			&u.ReceiptKey, &u.OutboxID, &u.CommandQueuedAt, &u.Since,
			&u.Address, &u.Reached, &u.Mismatch, &u.CheckedAt, &u.Seen, &u.SeenAddress); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// InstalledUnconfirmed reports whether the identity's certificate is installed and no
// check has confirmed it.
func (s *Store) InstalledUnconfirmed(ctx context.Context, tenantID, identityID string) (bool, error) {
	var yes bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		yes, err = s.InstalledUnconfirmedTx(ctx, tx, tenantID, identityID)
		return err
	})
	return yes, err
}

// InstalledUnconfirmedTx is InstalledUnconfirmed inside the caller's transaction.
func (s *Store) InstalledUnconfirmedTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) (bool, error) {
	sites, err := listUnconfirmedInstallationsTx(ctx, tx, tenantID, []string{identityID}, 1)
	return len(sites) == 1, err
}

// TenantsWithUnconfirmedInstallations lists the tenants that may have an unconfirmed site.
func (s *Store) TenantsWithUnconfirmedInstallations(ctx context.Context) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader scheduler asks which tenants have a site to check, then reads each under tenant-scoped RLS.
		`SELECT DISTINCT f.tenant_id::text FROM connector_delivery_receipts f
		  JOIN identities i ON i.tenant_id = f.tenant_id AND i.id = f.identity_id
		 WHERE i.status IN ('issued', 'deployed', 'renewing', 'renewal_failed')
		   AND f.bound_target_id::text = i.attributes->>'deployment_target_id' AND `+newestFailedSQL+` ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// InstallationRollbackAllowed reports whether putting predecessor back is safe for a site
// whose new certificate failed its check: some check of this site has passed before, and the
// predecessor is not itself one that no check ever confirmed.
func (s *Store) InstallationRollbackAllowed(ctx context.Context, tenantID, identityID, predecessor string) (bool, error) {
	var allowed bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `WITH mine AS (
			  SELECT fingerprint, status, reason, destination FROM connector_delivery_receipts
			   WHERE tenant_id = $1 AND identity_id = $2)
			SELECT EXISTS (SELECT 1 FROM mine WHERE status IN ('verified', 'rolled_back'))
			   AND (EXISTS (SELECT 1 FROM mine WHERE fingerprint = $3 AND status IN ('verified', 'rolled_back'))
			     OR NOT EXISTS (SELECT 1 FROM mine WHERE fingerprint = $3 AND reason = 'agent_delivered_verification_failed'))`,
			tenantID, identityID, predecessor).Scan(&allowed)
	})
	return allowed, err
}

// HostRenewalQueuedAfter reports whether a host renewal was queued for the identity after job.
func (s *Store) HostRenewalQueuedAfter(ctx context.Context, tenantID, identityID string, job int64) (bool, error) {
	var later bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox
			 WHERE tenant_id = $1 AND destination = 'endpoint.renew' AND id > $3
			   AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2)`,
			tenantID, identityID, job).Scan(&later)
	})
	return later, err
}

// OpenWorkWithKeyPrefixTx reports whether work of one kind, queued under a key that starts
// with prefix, still waits or is under way.
func (s *Store) OpenWorkWithKeyPrefixTx(ctx context.Context, tx pgx.Tx, tenantID, destination, prefix string) (bool, error) {
	var open bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox
	 WHERE tenant_id = $1 AND destination = $2 AND status IN ('pending', 'processing') AND starts_with(idempotency_key, $3))`,
		tenantID, destination, prefix).Scan(&open)
	return open, err
}

// JobInstalledCertificate reports whether an earlier attempt of a delivery job changed the
// host: its receipt then says so, and a later attempt that did not get that far keeps it.
func (s *Store) JobInstalledCertificate(ctx context.Context, tenantID string, outboxID int64) (bool, error) {
	var installed bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connector_delivery_receipts
			 WHERE tenant_id = $1 AND outbox_id = $2 AND destination = 'connector.deploy' AND status IN ('delivered', 'verified'))`,
			tenantID, outboxID).Scan(&installed)
	})
	return installed, err
}
