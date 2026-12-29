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
	// Fingerprints selects every finding that names one of these certificates or keys, so that
	// a caller with many of them reads once.
	Fingerprints []string
	// Text selects findings whose reference, or whose key comment, holds this text.
	Text string
	// State "open" keeps the findings that still need a decision and "closed" the others: triaged
	// ones, and certificates that a later complete scan no longer lists. ExcludeKind leaves out one kind,
	// such as the roots of a host's trust store.
	State       string
	ExcludeKind string
	// Ref selects the findings at one place, such as one file.
	Ref string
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
	if f.Text != "" {
		args = append(args, f.Text)
		fmt.Fprintf(&b, " AND (strpos(lower(f.ref), lower($%d)) > 0 OR strpos(lower(COALESCE(f.metadata->>'comment', '')), lower($%d)) > 0)", len(args), len(args))
	}
	if f.Fingerprints != nil {
		args = append(args, f.Fingerprints)
		fmt.Fprintf(&b, " AND f.fingerprint = ANY($%d::text[])", len(args))
	}
	if f.KeyVerdict {
		b.WriteString(" AND (COALESCE(f.metadata->>'distrust_entry', '') <> '' OR f.metadata->>'key_strength' = 'weak')")
	}
	if f.Ref != "" {
		args = append(args, f.Ref)
		fmt.Fprintf(&b, " AND f.ref = $%d", len(args))
	}
	if f.ExcludeKind != "" {
		args = append(args, f.ExcludeKind)
		fmt.Fprintf(&b, " AND f.kind <> $%d", len(args))
	}
	switch f.State {
	case "open":
		b.WriteString(" AND " + findingIsOpenSQL)
	case "closed":
		b.WriteString(" AND NOT " + findingIsOpenSQL)
	}
	if f.SourceKind != "" {
		args = append(args, f.SourceKind)
		fmt.Fprintf(&b, " AND f.source_id IN (SELECT s.id FROM discovery_sources s WHERE s.tenant_id = f.tenant_id AND s.kind = $%d)", len(args))
	}
	return b.String(), args
}

// findingIsOpenSQL holds for a finding f that still needs a decision. It is the rule of
// totalsSQL for a single finding, so a list and its count agree.
const findingIsOpenSQL = `(f.triage_status IN ('', 'unmanaged')
	AND NOT (f.kind IN ('x509_certificate', 'private_key') AND f.run_id IN (
	      SELECT seen.id FROM discovery_runs seen ` + newerFilesystemRun + `
	       WHERE seen.tenant_id = $1 AND seen.target_results->0->>'kind' = 'filesystem' AND absent.completed_at IS NOT NULL))
	AND NOT (f.kind = 'mcp_server' AND f.source_id IN (
	      SELECT r.source_id FROM discovery_runs r WHERE r.tenant_id = $1 AND r.status = 'succeeded')
	    AND (f.source_id, f.run_id) NOT IN (
	      SELECT DISTINCT ON (r.source_id) r.source_id, r.id FROM discovery_runs r
	       WHERE r.tenant_id = $1 AND r.status = 'succeeded' ORDER BY r.source_id, r.created_at DESC, r.id DESC)))`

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

// DiscoveryFindingTotals counts every finding a filter matches, so the
// Discover page's headline figures cover the whole estate and not one page.
// Unmanaged leaves out a finding its source no longer reports, as the
// findings list marks it with removed_at; HighRisk and Kinds count that same
// open set. Drift counts the findings recorded under drift sources.
type DiscoveryFindingTotals struct {
	Findings  int
	Unmanaged int
	HighRisk  int
	Kinds     int
	Drift     int
}

// HighRiskScore is the risk score from which a finding counts as high risk.
const HighRiskScore = 70

// DiscoveryFindingTotals counts a tenant's findings matching the filter in
// one pass. A finding is removed from its source when a later filesystem scan
// of the same directories no longer lists the certificate, or when the newest
// successful run of a complete-inventory source did not see it again.
func (s *Store) DiscoveryFindingTotals(ctx context.Context, tenantID string, filter DiscoveryFindingFilter) (DiscoveryFindingTotals, error) {
	var out DiscoveryFindingTotals
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		where, args := filter.where([]any{tenantID})
		args = append(args, HighRiskScore)
		return tx.QueryRow(ctx, totalsSQL(where, len(args)), args...).
			Scan(&out.Findings, &out.Unmanaged, &out.HighRisk, &out.Kinds, &out.Drift)
	})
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

// totalsSQL counts per finding kind, so the many findings are aggregated
// without a sort. The runs that prove a finding gone are few, and the IN
// lists below keep their lookups hashed whatever the planner expects.
func totalsSQL(where string, riskArg int) string {
	return `
		WITH run_absence AS (
		       SELECT seen.id AS run_id
		         FROM discovery_runs seen ` + newerFilesystemRun + `
		        WHERE seen.tenant_id = $1 AND seen.target_results->0->>'kind' = 'filesystem'
		          AND absent.completed_at IS NOT NULL),
		     inventory_run AS (
		       SELECT DISTINCT ON (r.source_id) r.source_id, r.id AS run_id
		         FROM discovery_runs r
		        WHERE r.tenant_id = $1 AND r.status = 'succeeded'
		          AND r.source_id IN (SELECT m.source_id FROM discovery_findings m WHERE m.tenant_id = $1 AND m.kind = 'mcp_server')
		        ORDER BY r.source_id, r.created_at DESC, r.id DESC)
		SELECT COALESCE(sum(total), 0)::bigint, COALESCE(sum(open), 0)::bigint, COALESCE(sum(high), 0)::bigint,
		       count(*) FILTER (WHERE open > 0), COALESCE(sum(drift), 0)::bigint
		  FROM (SELECT kind, count(*) AS total, count(*) FILTER (WHERE is_open) AS open,
		               count(*) FILTER (WHERE is_open AND risk_score >= $` + fmt.Sprint(riskArg) + `) AS high,
		               count(*) FILTER (WHERE in_drift_source) AS drift
		          FROM (SELECT f.kind, f.risk_score,
		                       f.triage_status IN ('', 'unmanaged')
		                         AND NOT (f.kind IN ('x509_certificate', 'private_key') AND f.run_id IN (SELECT run_id FROM run_absence))
		                         AND NOT (f.kind = 'mcp_server' AND f.source_id IN (SELECT source_id FROM inventory_run)
		                                  AND (f.source_id, f.run_id) NOT IN (SELECT source_id, run_id FROM inventory_run)) AS is_open,
		                       f.source_id IN (SELECT d.id FROM discovery_sources d WHERE d.tenant_id = $1 AND d.kind = 'drift') AS in_drift_source
		                  FROM discovery_findings f
		                 WHERE f.tenant_id = $1` + where + `) classified
		         GROUP BY kind) per_kind`
}
