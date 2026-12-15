// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Filtered discovery findings (A105). The Posture dashboards for CT-log and
// drift findings read one source kind's findings a page at a time and count
// them on the server, so neither a first-page sample nor another kind's
// findings decide what an operator sees.

// DiscoveryFindingFilter narrows a findings read. Empty fields do not filter.
// SourceKind matches the kind of the source a finding was recorded under;
// TriageStatus "unmanaged" also matches a finding never triaged.
type DiscoveryFindingFilter struct {
	// Order is applied to the full filtered set before selecting a page.
	Order string
	// ID selects one finding (P6: the CLI reads the finding it moves).
	ID           string
	RunID        string
	SourceKind   string
	Kind         string
	TriageStatus string
	// DistrustEntry and KeyStrength select by the key verdict a reader recorded
	// in the finding's metadata: the distrust-list entry it matched, and "weak".
	DistrustEntry string
	KeyStrength   string
	// KeyVerdict selects every finding a reader rated distrusted or weak.
	KeyVerdict bool
	// Fingerprint selects every finding that names one certificate or key,
	// whatever its kind (A172-L2), and every leaked secret that holds the
	// stored credential it fingerprints (A172-L1).
	Fingerprint string
}

// MaxDiscoveryFindingTallyGroups bounds one count: the dashboards count one
// source kind, whose findings fall in a handful of groups.
const MaxDiscoveryFindingTallyGroups = 1000

// MaxDiscoverySourcesOfKind bounds one source-kind read.
const MaxDiscoverySourcesOfKind = 1000

// ErrDiscoveryFindingTallyTooWide reports a count over more groups than one
// read returns; narrow the filter.
var ErrDiscoveryFindingTallyTooWide = errors.New("store: discovery finding count spans too many groups; narrow the filter")

// where appends the filter's predicates to a query over discovery_findings f.
func (f DiscoveryFindingFilter) where(args []any) (string, []any) {
	var b strings.Builder
	if f.ID != "" {
		args = append(args, f.ID)
		fmt.Fprintf(&b, " AND f.id = $%d", len(args))
	}
	if f.RunID != "" {
		args = append(args, f.RunID)
		fmt.Fprintf(&b, " AND f.run_id = $%d", len(args))
	}
	if f.Kind != "" {
		args = append(args, f.Kind)
		fmt.Fprintf(&b, " AND f.kind = $%d", len(args))
	}
	if f.TriageStatus != "" {
		args = append(args, f.TriageStatus)
		if f.TriageStatus == "unmanaged" {
			fmt.Fprintf(&b, " AND f.triage_status IN ('', $%d)", len(args))
		} else {
			fmt.Fprintf(&b, " AND f.triage_status = $%d", len(args))
		}
	}
	if f.DistrustEntry != "" {
		args = append(args, f.DistrustEntry)
		fmt.Fprintf(&b, " AND f.metadata->>'distrust_entry' = $%d", len(args))
	}
	if f.KeyStrength != "" {
		args = append(args, f.KeyStrength)
		fmt.Fprintf(&b, " AND f.metadata->>'key_strength' = $%d", len(args))
	}
	if f.Fingerprint != "" {
		// A172-L1: a leaked secret names the stored credential it holds by
		// metadata.credential_fingerprint; its own fingerprint is the
		// scanner's location.
		args = append(args, f.Fingerprint)
		fmt.Fprintf(&b, " AND (f.fingerprint = $%d OR f.metadata->>'credential_fingerprint' = $%d)", len(args), len(args))
	}
	if f.KeyVerdict {
		b.WriteString(" AND (COALESCE(f.metadata->>'distrust_entry', '') <> '' OR f.metadata->>'key_strength' = 'weak')")
	}
	if f.SourceKind != "" {
		args = append(args, f.SourceKind)
		fmt.Fprintf(&b, " AND f.source_id IN (SELECT s.id FROM discovery_sources s WHERE s.tenant_id = f.tenant_id AND s.kind = $%d)", len(args))
	}
	return b.String(), args
}

// findingPageSQL accepts only fixed SQL fragments. No request bytes become SQL.
// The same tenant-scoped statement reads the anchor and the next rows. A tie
// on a credential or score is broken by ID in the same direction.
func (f DiscoveryFindingFilter) findingPageSQL(first bool) (string, string, error) {
	var column string
	switch f.Order {
	case "", "id":
		return "f.id > $2", "f.id", nil
	case "ref_asc", "ref_desc":
		column = "ref"
	case "risk_asc", "risk_desc":
		column = "risk_score"
	default:
		return "", "", errors.New("order must be id, ref_asc, ref_desc, risk_asc or risk_desc")
	}
	direction, cmp := " ASC", ">"
	if strings.HasSuffix(f.Order, "_desc") {
		direction, cmp = " DESC", "<"
	}
	by := "f." + column + direction + ", f.id" + direction
	if first {
		return "f.id > $2", by, nil
	}
	seek := "(f." + column + ", f.id) " + cmp + " (SELECT anchor." + column + ", anchor.id FROM discovery_findings anchor WHERE anchor.tenant_id = $1 AND anchor.id = $2)"
	return seek, by, nil
}

// ListDiscoveryFindingsFiltered pages the findings a filter matches by ID
// unless the caller requests a credential or risk ordering.
func (s *Store) ListDiscoveryFindingsFiltered(ctx context.Context, tenantID string, filter DiscoveryFindingFilter, afterID string, limit int) ([]DiscoveryFinding, error) {
	seek, by, err := filter.findingPageSQL(afterID == ZeroUUID)
	if err != nil {
		return nil, err
	}
	var out []DiscoveryFinding
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		where, args := filter.where([]any{tenantID, afterID, limit})
		rows, err := tx.Query(ctx, `SELECT f.id::text, f.tenant_id::text, f.run_id::text, f.source_id::text, f.kind, f.ref,
		              f.provenance, f.fingerprint, f.risk_score, f.metadata, f.discovered_at,
		              f.triage_status, f.managed_identity_id::text, f.triage_actor, f.triage_reason, f.triaged_at,
		              f.first_seen_at, f.last_seen_at, f.seen_count,
		              f.triage_assignee, f.triage_due_at, f.triage_evidence_ref, f.risk_accepted_until, f.attack_path_refused_origin
		         FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND `+seek+where+`
		        ORDER BY `+by+` LIMIT $3`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f DiscoveryFinding
			if err := scanDiscoveryFinding(rows, &f); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// DiscoveryFindingTally is one group of a filtered count: the triage status
// (never-triaged folded into unmanaged), the finding kind, and the metadata
// type and class a drift finding carries ("" when absent). Overdue counts the
// group's investigations past their due date at the tally's time; Regressed
// its remediations seen again after the fix was recorded (A106).
type DiscoveryFindingTally struct {
	TriageStatus string
	Kind         string
	Type         string
	Class        string
	Count        int
	Overdue      int
	Regressed    int
}

// TallyDiscoveryFindings counts every finding a filter matches at now,
// grouped, so a dashboard's totals come from the server rather than a page.
func (s *Store) TallyDiscoveryFindings(ctx context.Context, tenantID string, filter DiscoveryFindingFilter, now time.Time) ([]DiscoveryFindingTally, error) {
	var out []DiscoveryFindingTally
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		where, args := filter.where([]any{tenantID, MaxDiscoveryFindingTallyGroups + 1})
		args = append(args, now)
		rows, err := tx.Query(ctx, `SELECT CASE WHEN f.triage_status = '' THEN 'unmanaged' ELSE f.triage_status END,
		              f.kind, COALESCE(f.metadata->>'type', ''), COALESCE(f.metadata->>'class', ''), count(*),
		              count(*) FILTER (WHERE f.triage_status = 'investigating' AND f.triage_due_at < $`+fmt.Sprint(len(args))+`),
		              count(*) FILTER (WHERE f.triage_status = 'remediated' AND f.last_seen_at > f.triaged_at)
		         FROM discovery_findings f
		        WHERE f.tenant_id = $1`+where+`
		        GROUP BY 1, 2, 3, 4
		        ORDER BY 1, 2, 3, 4 LIMIT $2`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t DiscoveryFindingTally
			if err := rows.Scan(&t.TriageStatus, &t.Kind, &t.Type, &t.Class, &t.Count, &t.Overdue, &t.Regressed); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err == nil && len(out) > MaxDiscoveryFindingTallyGroups {
		return nil, ErrDiscoveryFindingTallyTooWide
	}
	return out, err
}

// ListDiscoverySourcesOfKind reads a tenant's sources of one kind, by id.
func (s *Store) ListDiscoverySourcesOfKind(ctx context.Context, tenantID, kind string) ([]DiscoverySource, error) {
	var out []DiscoverySource
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, kind, name, config, preparation_authorized, created_at, updated_at
			   FROM discovery_sources
			  WHERE tenant_id = $1 AND kind = $2
			  ORDER BY id LIMIT $3`, tenantID, kind, MaxDiscoverySourcesOfKind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var src DiscoverySource
			if err := scanDiscoverySource(rows, &src); err != nil {
				return err
			}
			out = append(out, src)
		}
		return rows.Err()
	})
	return out, err
}

// MaxRiskAcceptanceExpiriesPerSweep bounds one tenant's expiry pass (AN-7):
// the next sweep takes the rest.
const MaxRiskAcceptanceExpiriesPerSweep = 200

// ExpiredRiskAcceptances lists a tenant's accepted-risk findings whose
// acceptance expired at or before now, oldest expiry first (A106).
func (s *Store) ExpiredRiskAcceptances(ctx context.Context, tenantID string, now time.Time, limit int) ([]DiscoveryFinding, error) {
	if limit <= 0 || limit > MaxRiskAcceptanceExpiriesPerSweep {
		limit = MaxRiskAcceptanceExpiriesPerSweep
	}
	var out []DiscoveryFinding
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT f.id::text, f.tenant_id::text, f.run_id::text, f.source_id::text, f.kind, f.ref,
		              f.provenance, f.fingerprint, f.risk_score, f.metadata, f.discovered_at,
		              f.triage_status, f.managed_identity_id::text, f.triage_actor, f.triage_reason, f.triaged_at,
		              f.first_seen_at, f.last_seen_at, f.seen_count,
		              f.triage_assignee, f.triage_due_at, f.triage_evidence_ref, f.risk_accepted_until, f.attack_path_refused_origin
		         FROM discovery_findings f
		        WHERE f.tenant_id = $1 AND f.triage_status = 'accepted_risk'
		          AND f.risk_accepted_until IS NOT NULL AND f.risk_accepted_until <= $2
		        ORDER BY f.risk_accepted_until, f.id LIMIT $3`, tenantID, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f DiscoveryFinding
			if err := scanDiscoveryFinding(rows, &f); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}
