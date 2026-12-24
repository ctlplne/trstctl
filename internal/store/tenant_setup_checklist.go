// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// TenantSetupChecklist is a point-in-time read of the tenant's durable setup facts.
type TenantSetupChecklist struct {
	OrganizationName         string `json:"organization_name"`
	OrganizationNamed        bool   `json:"organization_named"`
	GuideComplete            bool   `json:"guide_complete"`
	KeyBackupConfirmed       bool   `json:"key_backup_confirmed"`
	FirstWorkloadCertificate bool   `json:"first_workload_certificate"`
	AgentSeen                bool   `json:"agent_seen"`
	CAConfigured             bool   `json:"ca_configured"`
	SetupIssuerSource        string `json:"setup_issuer_source"`
	SetupIssuerID            string `json:"setup_issuer_id"`
	SecondAdministrator      bool   `json:"second_administrator"`
}

// setupNonApproverRoles are the roles that neither administer nor approve: a member who holds
// only these is not the second person that independent approvals need.
var setupNonApproverRoles = append([]string{"ra-officer"}, singleOperatorObserverRoles...)

// TenantSetupChecklistFor reads the setup facts. SecondAdministrator is true when independent
// approvals are arranged: the tenant chose single-operator mode, or at least two people can
// administer or approve: active members, and people whose last sign-in through an identity
// provider gave them such a role.
func (s *Store) TenantSetupChecklistFor(ctx context.Context, tenantID string) (TenantSetupChecklist, error) {
	var c TenantSetupChecklist
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// Match the exact issued transition to its persisted certificate. A
		// protocol's bootstrap certificate has no such workload transition. A
		// certificate whose key an agent made on the host has another key, and its
		// identity is deployed only once a host has it.
		return tx.QueryRow(ctx, `SELECT
			COALESCE(NULLIF(p.organization_name,''),t.name), COALESCE(p.organization_name<>'',false),
			COALESCE(p.guide_complete,false), COALESCE(p.key_backup_confirmed,false),
			COALESCE(p.issuer_source,''), COALESCE(p.issuer_id,''),
			EXISTS (SELECT 1 FROM identity_transitions i JOIN certificates c
				ON c.tenant_id=i.tenant_id AND c.issuance_idempotency_key='issue:transition:' || i.idempotency_key
				WHERE i.tenant_id=$1 AND i.event_type='identity.issued' AND i.from_state='requested'
				AND i.to_state='issued' AND i.idempotency_key<>'')
				OR EXISTS (SELECT 1 FROM identities WHERE tenant_id=$1 AND kind='x509_certificate'
				AND status IN ('deployed','renewing','renewal_failed')),
			EXISTS (SELECT 1 FROM agents WHERE tenant_id=$1 AND status<>'offboarded'
                AND (first_heartbeat_at IS NOT NULL OR version<>'' OR workload_api_reported_at IS NOT NULL
                     OR enrollment_proxy_reported_at IS NOT NULL OR clock_skew_observed_at IS NOT NULL)),
			EXISTS (SELECT 1 FROM ca_authorities WHERE tenant_id=$1 AND status='active')
				OR EXISTS (SELECT 1 FROM issuers WHERE tenant_id=$1 AND kind='x509_ca' AND NOT internal),
			EXISTS (SELECT 1 FROM tenant_single_operator WHERE tenant_id=$1 AND enabled)
				OR (SELECT count(*) FROM (
				    SELECT subject FROM tenant_members WHERE tenant_id=$1 AND status='active'
				      AND EXISTS (SELECT 1 FROM unnest(roles) AS r WHERE r <> ALL($2::text[]))
				    UNION
				    SELECT p.subject FROM sso_people p WHERE p.tenant_id=$1 AND p.roles_from='group_rule'
				      AND EXISTS (SELECT 1 FROM unnest(p.roles) AS r WHERE r <> ALL($2::text[]))
				      AND NOT EXISTS (SELECT 1 FROM tenant_members m WHERE m.tenant_id=$1 AND m.subject=p.subject AND m.status='offboarded')
				) AS approvers) >= 2
			FROM tenants t LEFT JOIN tenant_setup_preferences p ON p.tenant_id=t.tenant_id WHERE t.tenant_id=$1`, tenantID, setupNonApproverRoles).
			Scan(&c.OrganizationName, &c.OrganizationNamed, &c.GuideComplete, &c.KeyBackupConfirmed, &c.SetupIssuerSource, &c.SetupIssuerID, &c.FirstWorkloadCertificate, &c.AgentSeen, &c.CAConfigured, &c.SecondAdministrator)
	})
	return c, err
}

func (s *Store) ApplyTenantRenamedTx(ctx context.Context, tx pgx.Tx, tenantID, name string) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_setup_preferences (tenant_id,organization_name) VALUES ($1,$2)
		ON CONFLICT (tenant_id) DO UPDATE SET organization_name=EXCLUDED.organization_name`, tenantID, name)
	return err
}

func (s *Store) ApplySetupGuideCompletionTx(ctx context.Context, tx pgx.Tx, tenantID string, complete bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_setup_preferences (tenant_id,guide_complete) VALUES ($1,$2)
		ON CONFLICT (tenant_id) DO UPDATE SET guide_complete=EXCLUDED.guide_complete`, tenantID, complete)
	return err
}

func (s *Store) ApplyKeyBackupConfirmedTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_setup_preferences (tenant_id,key_backup_confirmed) VALUES ($1,true)
		ON CONFLICT (tenant_id) DO UPDATE SET key_backup_confirmed=true`, tenantID)
	return err
}

func (s *Store) ApplySetupIssuerSelectionTx(ctx context.Context, tx pgx.Tx, tenantID, source, id string) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_setup_preferences (tenant_id, issuer_source, issuer_id) VALUES ($1,$2,$3)
		ON CONFLICT (tenant_id) DO UPDATE SET issuer_source=EXCLUDED.issuer_source, issuer_id=EXCLUDED.issuer_id`, tenantID, source, id)
	return err
}

// TenantDisplayName returns the current organization label for customer-facing
// documents. The original name and event sequence in GetTenant are the
// registration receipt and must remain stable for provider reconciliation.
func (s *Store) TenantDisplayName(ctx context.Context, tenantID string) (string, error) {
	var name string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(NULLIF(p.organization_name,''),t.name)
            FROM tenants t LEFT JOIN tenant_setup_preferences p ON p.tenant_id=t.tenant_id
            WHERE t.tenant_id=$1`, tenantID).Scan(&name)
	})
	return name, err
}

// KeyBackupReminderWindow is scoped to one registration of one organization.
// Local installations start at the successful claim. A federated tenant
// becomes eligible once it has an administrator or has used the setup guide.
type KeyBackupReminderWindow struct {
	Start        time.Time
	Registration uint64
	LastDay      int
}

func (w KeyBackupReminderWindow) DueDay(now time.Time) int {
	if w.Start.IsZero() {
		return 0
	}
	for _, day := range [...]int{7, 3, 1} {
		if day > w.LastDay && !now.Before(w.Start.Add(time.Duration(day)*24*time.Hour)) {
			return day
		}
	}
	return 0
}

func (s *Store) KeyBackupReminderWindowTx(ctx context.Context, tx pgx.Tx, tenantID string) (KeyBackupReminderWindow, error) {
	var w KeyBackupReminderWindow
	err := tx.QueryRow(ctx, `SELECT COALESCE(i.claimed_at,t.created_at), t.event_seq,COALESCE(p.key_backup_reminder_day,0)
		FROM tenants t LEFT JOIN install_state i ON i.tenant_id=t.tenant_id
		LEFT JOIN tenant_setup_preferences p ON p.tenant_id=t.tenant_id
		WHERE t.tenant_id=$1 AND NOT COALESCE(p.key_backup_confirmed,false)
		AND COALESCE(p.key_backup_reminder_day,0)<7
		AND (i.state='claimed' OR (i.tenant_id IS NULL AND
		   (p.tenant_id IS NOT NULL OR EXISTS(SELECT 1 FROM tenant_members m WHERE m.tenant_id=$1 AND m.status='active' AND 'admin'=ANY(m.roles)))))`, tenantID).Scan(&w.Start, &w.Registration, &w.LastDay)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, nil
	}
	return w, err
}

func (s *Store) KeyBackupReminderDue(ctx context.Context, tenantID string, now time.Time) (int, error) {
	var day int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		window, err := s.KeyBackupReminderWindowTx(ctx, tx, tenantID)
		if err == nil {
			day = window.DueDay(now)
		}
		return err
	})
	return day, err
}

// Both the confirmation command and the reminder decision hold this fence
// from their final eligibility check through event append and SQL commit.
func (s *Store) LockKeyBackupDecisionTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "setup-key-backup/"+tenantID)
	return err
}

func (s *Store) ApplyKeyBackupReminderTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, day int) error {
	if eventID == "" || (day != 1 && day != 3 && day != 7) {
		return errors.New("invalid key backup reminder")
	}
	tag, err := tx.Exec(ctx, `INSERT INTO tenant_setup_preferences (tenant_id,key_backup_reminder_day) VALUES ($1,$2)
		ON CONFLICT(tenant_id) DO UPDATE SET key_backup_reminder_day=EXCLUDED.key_backup_reminder_day
		WHERE NOT tenant_setup_preferences.key_backup_confirmed AND tenant_setup_preferences.key_backup_reminder_day < EXCLUDED.key_backup_reminder_day`, tenantID, day)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	// Only the public fields used by the standard notification inbox and
	// delivery channels are present. No key, kit, path or passphrase enters it.
	payload, err := json.Marshal(struct {
		Kind     string `json:"kind"`
		TenantID string `json:"tenant_id"`
		Subject  string `json:"subject"`
		Detail   string `json:"detail"`
		Severity string `json:"severity"`
	}{
		Kind: "setup.key_backup_unconfirmed", TenantID: tenantID, Subject: "Deployment key backup unconfirmed",
		Detail: fmt.Sprintf("Day %d. Open setup and select Back up your deployment key. Store and verify the kit, then confirm the backup.", day), Severity: "warning",
	})
	if err != nil {
		return err
	}
	const destination = "notification.setup"
	_, err = ensureNotificationOutboxTx(ctx, tx, tenantID, eventID, destination, destination, payload)
	return err
}
