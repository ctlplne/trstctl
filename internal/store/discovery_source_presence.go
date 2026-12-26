// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// DiscoveryRunRef is one run of a discovery source: which, and when it
// completed.
type DiscoveryRunRef struct {
	ID          string
	CompletedAt time.Time
}

// LatestSucceededDiscoveryRuns returns, for each source given, its newest run
// that succeeded. A source whose every report is its whole inventory (P7-L2:
// an agent's MCP client configuration) no longer has a finding that this run
// did not list: a finding seen again moves to the run that saw it.
func (s *Store) LatestSucceededDiscoveryRuns(ctx context.Context, tenantID string, sourceIDs []string) (map[string]DiscoveryRunRef, error) {
	out := make(map[string]DiscoveryRunRef, len(sourceIDs))
	if len(sourceIDs) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (source_id) source_id::text, id::text, coalesce(completed_at, created_at)
			  FROM discovery_runs
			 WHERE tenant_id = $1 AND source_id = ANY($2::uuid[]) AND status = 'succeeded'
			 ORDER BY source_id, created_at DESC, id DESC`, tenantID, sourceIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sourceID string
			var run DiscoveryRunRef
			if err := rows.Scan(&sourceID, &run.ID, &run.CompletedAt); err != nil {
				return err
			}
			out[sourceID] = run
		}
		return rows.Err()
	})
	return out, err
}

// A newer complete observation can prove absence only for the same agent
// and directory set. Overlapping runs cannot establish which scan came
// first. Inventory predating the scoped protocol has no such proof.
// Both consumers use the same joins, with df as the tenant-scoped finding.
const filesystemAbsenceJoins = `
 LEFT JOIN discovery_runs seen ON seen.tenant_id = $1
   AND df.kind IN ('x509_certificate', 'private_key')
   AND seen.id = df.run_id AND seen.source_id = df.source_id
   AND seen.target_results->0->>'kind' = 'filesystem'` + newerFilesystemRun

// newerFilesystemRun finds, for the run seen, the completed run that proves
// what the seen run listed is gone.
const newerFilesystemRun = `
 LEFT JOIN LATERAL (
   SELECT newer.completed_at
   FROM discovery_runs newer
   WHERE newer.tenant_id = $1 AND newer.source_id = seen.source_id
     AND newer.executed_by_agent_id = seen.executed_by_agent_id
     AND newer.created_at > seen.completed_at AND newer.completed_at IS NOT NULL
     AND newer.status = 'succeeded' AND NOT newer.dry_run
     AND newer.rejected = 0 AND newer.failed = 0 AND newer.blocked = 0
     AND newer.target_results->0->>'kind' = 'filesystem'
     AND newer.target_results->0->>'status' = 'succeeded'
     AND newer.target_results->0->>'target' = seen.target_results->0->>'target'
   ORDER BY newer.created_at DESC, newer.id DESC LIMIT 1
 ) absent ON true `

// FilesystemAbsences returns proof dates only for the requested page.
// Recheck the finding's current run, so a rediscovery retires the absence.
func (s *Store) FilesystemAbsences(ctx context.Context, tenantID string, ids []string) (map[string]time.Time, error) {
	out := make(map[string]time.Time)
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT df.id::text, absent.completed_at
 FROM discovery_findings df `+filesystemAbsenceJoins+`
 WHERE df.tenant_id=$1 AND df.id=ANY($2::uuid[]) AND absent.completed_at IS NOT NULL`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var at time.Time
			if err := rows.Scan(&id, &at); err != nil {
				return err
			}
			out[id] = at
		}
		return rows.Err()
	})
	return out, err
}

// OtherSourcesOfFindings names, for each finding of ids, the other sources whose findings hold the
// same certificate at the same place. The row of each source stands for itself; this says they are
// one certificate.
func (s *Store) OtherSourcesOfFindings(ctx context.Context, tenantID string, ids []string) (map[string][]string, error) {
	out := make(map[string][]string)
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.id::text, array_agg(DISTINCT b.source_id::text ORDER BY b.source_id::text)
 FROM discovery_findings a
 JOIN discovery_findings b ON b.tenant_id=a.tenant_id AND b.kind=a.kind AND b.ref=a.ref
      AND b.fingerprint=a.fingerprint AND b.source_id<>a.source_id
 WHERE a.tenant_id=$1 AND a.id=ANY($2::uuid[]) AND a.fingerprint<>''
 GROUP BY a.id`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var sources []string
			if err := rows.Scan(&id, &sources); err != nil {
				return err
			}
			out[id] = sources
		}
		return rows.Err()
	})
	return out, err
}
