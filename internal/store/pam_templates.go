// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/accessweb"
	"trstctl.com/trstctl/internal/authz"

	"github.com/jackc/pgx/v5"
)

// ErrPAMTemplateNotFound is a template that does not exist or was deleted.
var ErrPAMTemplateNotFound = errors.New("store: PAM access template not found")

// ErrPAMEmergencyGrantNotFound is an emergency grant that does not exist.
var ErrPAMEmergencyGrantNotFound = errors.New("store: PAM emergency grant not found")

// PAMAccessTemplate is a reusable access template (A258): the reason a
// session request records, the approvals it needs and its maximum length.
type PAMAccessTemplate struct {
	ID, Name, Reason  string
	RequiredApprovals int
	MaxTTLSeconds     int
	// RequireRecording (A261 part 3) refuses a session through the template
	// that would not be recorded, and every check-out.
	CommandRules     []accessrules.Rule
	RequireRecording bool
	// DesktopClipboard (A269) is the remote desktop clipboard policy: deny,
	// to_target, from_target or both.
	DesktopClipboard string
	// WebSignIn (A273) is how the gateway signs in to a web console.
	WebSignIn *accessweb.SignIn
	// ReauthenticateWithinSeconds (A277) makes the template high-risk: a
	// session or credential release through it needs a sign-in no older
	// than this. Zero means no fresh sign-in is required.
	ReauthenticateWithinSeconds int
	Revision                    int64
	SavedBy                     string
	SavedAt                     time.Time
	DeletedAt                   *time.Time
}

// PAMEmergencyGrant is a session a named responder opened without waiting
// for approval, with its post-incident review (A258).
type PAMEmergencyGrant struct {
	// TenantID is set only by the cross-tenant notice reconciler's list.
	TenantID                     string
	SessionID, Responder, Reason string
	TargetType, TargetID, Role   string
	OpenedAt, ExpiresAt          time.Time
	ReviewStatus                 string
	Reviewer, Outcome, Notes     string
	ReviewedAt                   *time.Time
	// NotifiedApprovers (A258-L2) are the members the grant's notice was
	// also addressed to by name.
	NotifiedApprovers []string
	// ReviewSoleOperator is true when the responder reviewed their own
	// emergency access as the tenant's only operator (single-operator mode).
	ReviewSoleOperator bool
}

const pamTemplateColumns = `id::text, name, reason, required_approvals, max_ttl_seconds, require_recording, desktop_clipboard, revision, saved_by, saved_at, deleted_at, command_rules, web_sign_in, reauthenticate_within_seconds`

func scanPAMTemplate(row pgx.Row) (PAMAccessTemplate, error) {
	var t PAMAccessTemplate
	var web []byte
	err := row.Scan(&t.ID, &t.Name, &t.Reason, &t.RequiredApprovals, &t.MaxTTLSeconds, &t.RequireRecording, &t.DesktopClipboard, &t.Revision, &t.SavedBy, &t.SavedAt,
		&t.DeletedAt, &t.CommandRules, &web, &t.ReauthenticateWithinSeconds)
	if err != nil {
		return t, err
	}
	t.WebSignIn, err = decodeWebSignIn(web)
	return t, err
}

// ApplyPAMTemplateSavedTx projects pam.template.saved: a template at its
// revision. An older revision changes nothing, and a deleted template is not
// brought back.
func (s *Store) ApplyPAMTemplateSavedTx(ctx context.Context, tx pgx.Tx, tenantID string, t PAMAccessTemplate) error {
	rules := t.CommandRules
	if rules == nil {
		rules = []accessrules.Rule{}
	}
	rawRules, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	web, err := encodeWebJSON(t.WebSignIn)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO pam_access_templates AS cur (tenant_id, id, name, reason, required_approvals, max_ttl_seconds, require_recording, revision,
		    saved_by, saved_at, command_rules, desktop_clipboard, web_sign_in, reauthenticate_within_seconds)
		VALUES ($1, $2, $3, $4, $5, $6, $10, $7, $8, $9, $11::jsonb, $12, $13::jsonb, $14)
		ON CONFLICT (tenant_id, id) DO UPDATE SET
		    name = EXCLUDED.name, reason = EXCLUDED.reason, required_approvals = EXCLUDED.required_approvals,
		    max_ttl_seconds = EXCLUDED.max_ttl_seconds, require_recording = EXCLUDED.require_recording, revision = EXCLUDED.revision,
		    saved_by = EXCLUDED.saved_by, saved_at = EXCLUDED.saved_at, command_rules = EXCLUDED.command_rules,
		    desktop_clipboard = EXCLUDED.desktop_clipboard, web_sign_in = EXCLUDED.web_sign_in,
		    reauthenticate_within_seconds = EXCLUDED.reauthenticate_within_seconds
		  WHERE cur.revision < EXCLUDED.revision AND cur.deleted_at IS NULL`,
		tenantID, t.ID, t.Name, t.Reason, t.RequiredApprovals, t.MaxTTLSeconds, t.Revision, t.SavedBy, t.SavedAt.UTC(), t.RequireRecording, rawRules,
		pamDesktopClipboardOrDeny(t.DesktopClipboard), web, t.ReauthenticateWithinSeconds)
	return err
}

// ApplyPAMTemplateDeletedTx projects pam.template.deleted.
func (s *Store) ApplyPAMTemplateDeletedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_access_templates SET deleted_at = $3
		WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, tenantID, id, at.UTC())
	return err
}

// GetPAMTemplate returns a live template.
func (s *Store) GetPAMTemplate(ctx context.Context, tenantID, id string) (PAMAccessTemplate, error) {
	var t PAMAccessTemplate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		t, err = scanPAMTemplate(tx.QueryRow(ctx, `SELECT `+pamTemplateColumns+` FROM pam_access_templates
			WHERE tenant_id = $1 AND id::text = $2 AND deleted_at IS NULL`, tenantID, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMAccessTemplate{}, ErrPAMTemplateNotFound
	}
	return t, err
}

// ListPAMTemplates returns a tenant's live templates by name.
func (s *Store) ListPAMTemplates(ctx context.Context, tenantID string) ([]PAMAccessTemplate, error) {
	out := []PAMAccessTemplate{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pamTemplateColumns+` FROM pam_access_templates
			WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY lower(name), id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanPAMTemplate(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// ApplyPAMEmergencyRespondersSetTx projects pam.emergency.responders_set: the
// tenant's whole responder list.
func (s *Store) ApplyPAMEmergencyRespondersSetTx(ctx context.Context, tx pgx.Tx, tenantID string, subjects []string, by string, at time.Time) error {
	return s.ApplyPAMEmergencyRespondersSetSoleTx(ctx, tx, tenantID, subjects, by, at, false)
}

// ApplyPAMEmergencyRespondersSetSoleTx is ApplyPAMEmergencyRespondersSetTx for
// a list its author saved as the tenant's only operator: the author's own
// entry is recorded as a single-operator naming. The recorded mark is trusted
// on replay; the member list may have changed since.
func (s *Store) ApplyPAMEmergencyRespondersSetSoleTx(ctx context.Context, tx pgx.Tx, tenantID string, subjects []string, by string, at time.Time, soleOperator bool) error {
	if _, err := tx.Exec(ctx, `DELETE FROM pam_emergency_responders WHERE tenant_id = $1`, tenantID); err != nil {
		return err
	}
	for _, subject := range subjects {
		sole := soleOperator && authz.SameEmergencyPrincipal(by, subject)
		if _, err := tx.Exec(ctx, `INSERT INTO pam_emergency_responders (tenant_id, subject, set_by, set_at, sole_operator) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, subject) DO NOTHING`, tenantID, subject, by, at.UTC(), sole); err != nil {
			return err
		}
	}
	return nil
}

// ApplyPAMEmergencyResponderRemovedTx projects pam.emergency.responder_removed:
// one responder leaves the list and every other entry keeps its author.
func (s *Store) ApplyPAMEmergencyResponderRemovedTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) error {
	_, err := tx.Exec(ctx, `DELETE FROM pam_emergency_responders WHERE tenant_id = $1 AND subject = $2`, tenantID, subject)
	return err
}

// ListPAMEmergencyResponders returns a tenant's named responders.
func (s *Store) ListPAMEmergencyResponders(ctx context.Context, tenantID string) ([]string, error) {
	out := []string{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT subject FROM pam_emergency_responders WHERE tenant_id = $1 ORDER BY subject`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var subject string
			if err := rows.Scan(&subject); err != nil {
				return err
			}
			out = append(out, subject)
		}
		return rows.Err()
	})
	return out, err
}

// EmergencyResponderAuthor reads the author attached to the current list
// projection. Missing entries are distinct from an empty author and fail
// closed when an emergency grant is requested.
func (s *Store) EmergencyResponderAuthor(ctx context.Context, tenantID, subject string) (string, bool, error) {
	var author string
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT set_by FROM pam_emergency_responders WHERE tenant_id = $1 AND subject = $2`, tenantID, subject).Scan(&author)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return author, found, err
}

// EmergencyResponderSoleOperator reports whether the responder's entry in the
// current list was recorded as the author naming themself under single-operator
// mode.
func (s *Store) EmergencyResponderSoleOperator(ctx context.Context, tenantID, subject string) (bool, error) {
	var sole bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT sole_operator FROM pam_emergency_responders WHERE tenant_id = $1 AND subject = $2`, tenantID, subject).Scan(&sole)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return sole, err
}

// ApplyPAMEmergencyOpenedTx projects pam.emergency.opened.
func (s *Store) ApplyPAMEmergencyOpenedTx(ctx context.Context, tx pgx.Tx, tenantID string, g PAMEmergencyGrant) error {
	notified := g.NotifiedApprovers
	if notified == nil {
		notified = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO pam_emergency_grants
		(tenant_id, session_id, responder, reason, target_type, target_id, role, opened_at, expires_at, review_status, notified_approvers)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', $10)
		ON CONFLICT (tenant_id, session_id) DO NOTHING`,
		tenantID, g.SessionID, g.Responder, g.Reason, g.TargetType, g.TargetID, g.Role, g.OpenedAt.UTC(), g.ExpiresAt.UTC(), notified)
	return err
}

// ApplyPAMEmergencyFailedTx projects pam.emergency.failed: a grant whose
// opening did not complete is closed as not opened, with the reason as its
// note. A grant already reviewed stays as it is.
func (s *Store) ApplyPAMEmergencyFailedTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID, failure string) error {
	_, err := tx.Exec(ctx, `UPDATE pam_emergency_grants
		SET review_status = 'not_opened', review_notes = $3
		WHERE tenant_id = $1 AND session_id = $2 AND review_status = 'pending'`,
		tenantID, sessionID, failure)
	return err
}

// ApplyPAMEmergencyReviewedTx projects pam.emergency.reviewed: the first
// review closes the grant's review.
func (s *Store) ApplyPAMEmergencyReviewedTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID, reviewer, outcome, notes string, at time.Time) error {
	return s.ApplyPAMEmergencyReviewedSoleTx(ctx, tx, tenantID, sessionID, reviewer, outcome, notes, at, false)
}

// ApplyPAMEmergencyReviewedSoleTx is ApplyPAMEmergencyReviewedTx for a review
// the sole responder gave their own grant under single-operator mode; the
// recorded mark is trusted on replay.
func (s *Store) ApplyPAMEmergencyReviewedSoleTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID, reviewer, outcome, notes string, at time.Time, soleOperator bool) error {
	_, err := tx.Exec(ctx, `UPDATE pam_emergency_grants
		SET review_status = 'reviewed', reviewer = $3, review_outcome = $4, review_notes = $5, reviewed_at = $6, review_sole_operator = $7
		WHERE tenant_id = $1 AND session_id = $2 AND review_status = 'pending'`,
		tenantID, sessionID, reviewer, outcome, notes, at.UTC(), soleOperator)
	return err
}

const pamEmergencyColumns = `session_id::text, responder, reason, target_type, target_id, role, opened_at, expires_at,
	review_status, reviewer, review_outcome, review_notes, reviewed_at, notified_approvers, review_sole_operator`

func scanPAMEmergencyGrant(row pgx.Row) (PAMEmergencyGrant, error) {
	var g PAMEmergencyGrant
	err := row.Scan(&g.SessionID, &g.Responder, &g.Reason, &g.TargetType, &g.TargetID, &g.Role, &g.OpenedAt, &g.ExpiresAt,
		&g.ReviewStatus, &g.Reviewer, &g.Outcome, &g.Notes, &g.ReviewedAt, &g.NotifiedApprovers, &g.ReviewSoleOperator)
	return g, err
}

// GetPAMEmergencyGrant returns one emergency grant.
func (s *Store) GetPAMEmergencyGrant(ctx context.Context, tenantID, sessionID string) (PAMEmergencyGrant, error) {
	var g PAMEmergencyGrant
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		g, err = scanPAMEmergencyGrant(tx.QueryRow(ctx, `SELECT `+pamEmergencyColumns+` FROM pam_emergency_grants
			WHERE tenant_id = $1 AND session_id::text = $2`, tenantID, sessionID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMEmergencyGrant{}, ErrPAMEmergencyGrantNotFound
	}
	return g, err
}

// GetPAMEmergencyGrantTx reads a grant inside a projection's transaction
// (A272: an emergency release checks the grant it was opened under).
func (s *Store) GetPAMEmergencyGrantTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string) (PAMEmergencyGrant, error) {
	g, err := scanPAMEmergencyGrant(tx.QueryRow(ctx, `SELECT `+pamEmergencyColumns+` FROM pam_emergency_grants
		WHERE tenant_id = $1 AND session_id::text = $2`, tenantID, sessionID))
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMEmergencyGrant{}, ErrPAMEmergencyGrantNotFound
	}
	return g, err
}

// ListPAMEmergencyGrants returns a tenant's emergency grants, newest first.
func (s *Store) ListPAMEmergencyGrants(ctx context.Context, tenantID string, limit int) ([]PAMEmergencyGrant, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	out := []PAMEmergencyGrant{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pamEmergencyColumns+` FROM pam_emergency_grants
			WHERE tenant_id = $1 ORDER BY opened_at DESC, session_id LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanPAMEmergencyGrant(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// ListRecentPAMEmergencyGrants lists grants opened since, across tenants, for
// the notice reconciler (A258). Grants whose notice was never queued come
// first, and each tenant's grants are interleaved, so one tenant opening many
// grants cannot push another tenant's lost notice out of the window (C0528).
func (s *Store) ListRecentPAMEmergencyGrants(ctx context.Context, since time.Time, limit int) ([]PAMEmergencyGrant, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — the PAM emergency notice reconciler re-queues, per tenant, the approval-channel notice of each recent emergency grant whose notice a crash left out; each enqueue runs under its own tenant's RLS context.
		`SELECT tenant_id::text, `+pamEmergencyColumns+` FROM (
		   SELECT g.*, m.missing,
		          row_number() OVER (PARTITION BY g.tenant_id, m.missing ORDER BY g.opened_at, g.session_id) AS tenant_rank
		     FROM pam_emergency_grants g
		     CROSS JOIN LATERAL (SELECT NOT EXISTS (
		            SELECT 1 FROM outbox o
		             WHERE o.tenant_id = g.tenant_id AND o.idempotency_key = 'emergency-access:' || g.session_id::text) AS missing) m
		    WHERE g.opened_at >= $1) ranked
		  ORDER BY missing DESC, tenant_rank, opened_at, tenant_id, session_id LIMIT $2`, since.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMEmergencyGrant
	for rows.Next() {
		var g PAMEmergencyGrant
		if err := rows.Scan(&g.TenantID, &g.SessionID, &g.Responder, &g.Reason, &g.TargetType, &g.TargetID, &g.Role, &g.OpenedAt,
			&g.ExpiresAt, &g.ReviewStatus, &g.Reviewer, &g.Outcome, &g.Notes, &g.ReviewedAt, &g.NotifiedApprovers, &g.ReviewSoleOperator); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// pamDesktopClipboardOrDeny stores an unset clipboard policy as deny.
func pamDesktopClipboardOrDeny(policy string) string {
	if policy == "" {
		return "deny"
	}
	return policy
}
