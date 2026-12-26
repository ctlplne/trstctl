// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Credential usage (M1): when, and from where, each credential was last used,
// from trstctl's own activity. Kinds: an API token (its id; sources are client
// networks) and a machine login method (its name; sources are the workloads it
// attested). Projections of credential.used and secrets.session.started.
const (
	CredentialUsageAPIToken    = "api_token"
	CredentialUsageMachineAuth = "machine_auth"
	// CredentialUsageBrowserSession (M1-L2) is a person's browser sign-in: the
	// credential id is the tenant-bound subject reference, never the subject.
	// It is a person's activity, so NHI posture never reads it.
	CredentialUsageBrowserSession = "browser_session"
	// CredentialUsageTokenExchange is a job that exchanges a platform token:
	// the credential id is the SPIFFE ID it is given.
	CredentialUsageTokenExchange = "token_exchange"

	CredentialUsageSourceNetwork     = "network"
	CredentialUsageSourceAttestation = "attestation"
	// CredentialUsageSourceSeeded (M1-L4) is a use read from what trstctl
	// already held at upgrade rather than observed: a person's sign-in from
	// the browser session store (source CredentialUsageSeedSessionStore).
	CredentialUsageSourceSeeded     = "seeded"
	CredentialUsageSeedSessionStore = "session_store"
)

// CredentialUse is one recorded use, as the projection folds it. Action,
// WindowStart and Count are set for API-token uses; they feed the hourly
// usage windows.
type CredentialUse struct {
	TenantID     string
	Kind         string
	CredentialID string
	Principal    string
	SourceKind   string
	Source       string
	UsedAt       time.Time
	Action       string
	WindowStart  time.Time
	Count        int
	// Replica is the process that counted; empty on records from before
	// replicas were told apart (C0079).
	Replica string
}

// usageWindowRetention is how far back, before a credential's newest window,
// its hourly windows are kept.
const usageWindowRetention = 30 * 24 * time.Hour

// usageSourceRetention is how long a source stays on a credential after its
// last use. Sources older than this, measured from the credential's newest
// use, are dropped so one credential's rows cannot grow without bound (C0113).
const usageSourceRetention = 180 * 24 * time.Hour

// CredentialUsage is a credential's first and last recorded use.
type CredentialUsage struct {
	Kind         string
	CredentialID string
	Principal    string
	FirstUsedAt  time.Time
	LastUsedAt   time.Time
	LastSource   string
}

// CredentialUsageSource is one place a credential was used from. DaysSeen
// counts the distinct UTC days on which it was used from there.
type CredentialUsageSource struct {
	CredentialID string
	SourceKind   string
	Source       string
	FirstSeenAt  time.Time
	LastSeenAt   time.Time
	DaysSeen     int
}

// CredentialUsageGap is a window in which uses could not be recorded.
type CredentialUsageGap struct {
	ID      string
	From    time.Time
	To      time.Time
	Dropped int64
}

func usageSequence(sequence uint64) (int64, error) {
	if sequence == 0 || sequence > uint64(1<<63-1) {
		return 0, fmt.Errorf("store: credential usage requires a positive int64 event sequence")
	}
	return int64(sequence), nil // #nosec G115 -- bounded to int64 above (CWE-190)
}

// ApplyCredentialUseTx folds one use into the credential's row and its
// source's row. An event already folded (same or older sequence) changes
// nothing, so a replay is exact.
func (s *Store) ApplyCredentialUseTx(ctx context.Context, tx pgx.Tx, u CredentialUse, sequence uint64) error {
	if u.TenantID == "" || u.Kind == "" || u.CredentialID == "" || u.SourceKind == "" || u.Source == "" || u.UsedAt.IsZero() {
		return fmt.Errorf("store: credential use is incomplete")
	}
	seq, err := usageSequence(sequence)
	if err != nil {
		return err
	}
	usedAt := u.UsedAt.UTC()
	if _, err := tx.Exec(ctx, `
		INSERT INTO credential_usage (tenant_id, kind, credential_id, principal, first_used_at, last_used_at, last_source, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $5, $6, $7)
		ON CONFLICT (tenant_id, kind, credential_id) DO UPDATE SET
		    principal = CASE WHEN EXCLUDED.last_used_at >= credential_usage.last_used_at THEN EXCLUDED.principal ELSE credential_usage.principal END,
		    last_source = CASE WHEN EXCLUDED.last_used_at >= credential_usage.last_used_at THEN EXCLUDED.last_source ELSE credential_usage.last_source END,
		    first_used_at = least(credential_usage.first_used_at, EXCLUDED.first_used_at),
		    last_used_at = greatest(credential_usage.last_used_at, EXCLUDED.last_used_at),
		    event_sequence = EXCLUDED.event_sequence
		 WHERE credential_usage.event_sequence < EXCLUDED.event_sequence`,
		u.TenantID, u.Kind, u.CredentialID, u.Principal, usedAt, u.Source, seq); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO credential_usage_sources
		    (tenant_id, kind, credential_id, source_kind, source, first_seen_at, last_seen_at, days_seen, last_day, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $6, 1, ($6 AT TIME ZONE 'UTC')::date, $7)
		ON CONFLICT (tenant_id, kind, credential_id, source_kind, source) DO UPDATE SET
		    first_seen_at = least(credential_usage_sources.first_seen_at, EXCLUDED.first_seen_at),
		    last_seen_at = greatest(credential_usage_sources.last_seen_at, EXCLUDED.last_seen_at),
		    days_seen = credential_usage_sources.days_seen
		        + CASE WHEN EXCLUDED.last_day > credential_usage_sources.last_day THEN 1 ELSE 0 END,
		    last_day = greatest(credential_usage_sources.last_day, EXCLUDED.last_day),
		    event_sequence = EXCLUDED.event_sequence
		 WHERE credential_usage_sources.event_sequence < EXCLUDED.event_sequence`,
		u.TenantID, u.Kind, u.CredentialID, u.SourceKind, u.Source, usedAt, seq); err != nil {
		return err
	}
	// Pruned relative to this event's own time, so a rebuild prunes exactly as
	// the live projection did.
	if _, err := tx.Exec(ctx, `DELETE FROM credential_usage_sources
		WHERE tenant_id = $1 AND kind = $2 AND credential_id = $3 AND last_seen_at < $4`,
		u.TenantID, u.Kind, u.CredentialID, usedAt.Add(-usageSourceRetention)); err != nil {
		return err
	}
	// Hourly windows serve API-token misuse findings; a person's sign-ins
	// (M1-L2) keep only their last use and sources.
	if u.Action == "" || u.WindowStart.IsZero() || u.Count < 1 || u.Kind == CredentialUsageBrowserSession {
		return nil
	}
	window := u.WindowStart.UTC()
	if _, err := tx.Exec(ctx, `
		INSERT INTO credential_usage_windows (tenant_id, kind, credential_id, source, action, window_start, max_count, event_sequence, replica)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (tenant_id, kind, credential_id, source, action, window_start, replica) DO UPDATE SET
		    max_count = greatest(credential_usage_windows.max_count, EXCLUDED.max_count),
		    event_sequence = EXCLUDED.event_sequence
		 WHERE credential_usage_windows.event_sequence < EXCLUDED.event_sequence`,
		u.TenantID, u.Kind, u.CredentialID, u.Source, u.Action, window, u.Count, seq, u.Replica); err != nil {
		return err
	}
	// Pruned relative to the event's own window, so a rebuild prunes exactly as
	// the live projection did.
	_, err = tx.Exec(ctx, `DELETE FROM credential_usage_windows
		WHERE tenant_id = $1 AND kind = $2 AND credential_id = $3 AND window_start < $4`,
		u.TenantID, u.Kind, u.CredentialID, window.Add(-usageWindowRetention))
	return err
}

// NewSourceUse is a use, in one hour, from a source the credential has not yet
// used on normalDays different days, by a credential that has a source it has.
type NewSourceUse struct {
	CredentialID  string
	Principal     string
	Source        string
	WindowStart   time.Time
	Count         int
	DaysSeen      int
	NormalSources []string
}

// NewSourceUses returns the action's uses since since from not-yet-normal
// sources of credentials that also have a normal source (M1's new_source rule,
// per hour). Feature-neutral: misuse detection reads it.
func (s *Store) NewSourceUses(ctx context.Context, tenantID, action string, since time.Time, normalDays, limit int) ([]NewSourceUse, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: NewSourceUses requires a tenant id (AN-1)")
	}
	var out []NewSourceUse
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// One candidate per credential and UTC day, the earliest: the detector
		// names a finding by that pair, so further rows of the same pair cannot
		// yield another finding and must not fill the page (C0217).
		rows, err := tx.Query(ctx, `
			SELECT credential_id, principal, source, window_start, max_count, days_seen, normal FROM (
			SELECT DISTINCT ON (w.credential_id, (w.window_start AT TIME ZONE 'UTC')::date)
			       w.credential_id, coalesce(u.principal, '') AS principal, w.source, w.window_start, w.max_count, src.days_seen,
			       array(SELECT o.source FROM credential_usage_sources o
			              WHERE o.tenant_id = w.tenant_id AND o.kind = w.kind AND o.credential_id = w.credential_id
			                AND o.days_seen >= $4 ORDER BY o.source) AS normal
			  FROM credential_usage_windows w
			  JOIN credential_usage_sources src ON src.tenant_id = w.tenant_id AND src.kind = w.kind
			   AND src.credential_id = w.credential_id AND src.source_kind = 'network' AND src.source = w.source
			  LEFT JOIN credential_usage u ON u.tenant_id = w.tenant_id AND u.kind = w.kind AND u.credential_id = w.credential_id
			 WHERE w.tenant_id = $1 AND w.kind = 'api_token' AND w.action = $2 AND w.window_start >= $3
			   AND src.days_seen < $4
			   AND EXISTS (SELECT 1 FROM credential_usage_sources o
			                WHERE o.tenant_id = w.tenant_id AND o.kind = w.kind AND o.credential_id = w.credential_id
			                  AND o.source <> w.source AND o.days_seen >= $4)
			 ORDER BY w.credential_id, (w.window_start AT TIME ZONE 'UTC')::date, w.window_start, w.source) c
			 ORDER BY window_start, credential_id, source
			 LIMIT $5`, tenantID, action, since, normalDays, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u NewSourceUse
			if err := rows.Scan(&u.CredentialID, &u.Principal, &u.Source, &u.WindowStart, &u.Count, &u.DaysSeen, &u.NormalSources); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// UsageBurst is an hour in which a credential's count for an action reached
// at least floor and factor times its largest earlier hour in the lookback.
type UsageBurst struct {
	CredentialID string
	Principal    string
	Source       string
	WindowStart  time.Time
	Count        int
	Baseline     int
}

// UsageBursts returns the action's hours since since whose count reached
// greatest(floor, factor × the credential's largest count for the action in
// the lookback before that hour). Feature-neutral: misuse detection reads it.
func (s *Store) UsageBursts(ctx context.Context, tenantID, action string, since time.Time, floor, factor int, lookback time.Duration, limit int) ([]UsageBurst, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: UsageBursts requires a tenant id (AN-1)")
	}
	var out []UsageBurst
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// An hour's count is the sum of what every client network recorded for
		// the token, so reads spread over many networks still add up (C0079). The
		// reported source is the network with the most reads that hour.
		rows, err := tx.Query(ctx, `
			WITH hourly AS (
			    SELECT credential_id, window_start, sum(max_count)::integer AS total,
			           (array_agg(source ORDER BY max_count DESC, source))[1] AS top_source
			      FROM credential_usage_windows
			     WHERE tenant_id = $1 AND kind = 'api_token' AND action = $2
			       AND window_start >= $3::timestamptz - $6::double precision * interval '1 second'
			     GROUP BY credential_id, window_start)
			SELECT credential_id, principal, top_source, window_start, total, baseline FROM (
			SELECT DISTINCT ON (credential_id, (window_start AT TIME ZONE 'UTC')::date)
			       credential_id, principal, top_source, window_start, total, baseline FROM (
			    SELECT h.credential_id, coalesce(u.principal, '') AS principal, h.top_source, h.window_start, h.total,
			           coalesce((SELECT max(p.total) FROM hourly p
			                      WHERE p.credential_id = h.credential_id
			                        AND p.window_start < h.window_start
			                        AND p.window_start >= h.window_start - $6::double precision * interval '1 second'), 0) AS baseline
			      FROM hourly h
			      LEFT JOIN credential_usage u ON u.tenant_id = $1 AND u.kind = 'api_token' AND u.credential_id = h.credential_id
			     WHERE h.window_start >= $3) c
			 WHERE total >= greatest($4::integer, $5::integer * baseline)
			 ORDER BY credential_id, (window_start AT TIME ZONE 'UTC')::date, window_start) d
			 ORDER BY window_start, credential_id, top_source
			 LIMIT $7`, tenantID, action, since, floor, factor, lookback.Seconds(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b UsageBurst
			if err := rows.Scan(&b.CredentialID, &b.Principal, &b.Source, &b.WindowStart, &b.Count, &b.Baseline); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// TenantsWithUsageWindowsSince lists the tenants with an API-token usage
// window since since, for the leader's misuse detector.
func (s *Store) TenantsWithUsageWindowsSince(ctx context.Context, since time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: enumerates which tenants used an API token recently so the leader-only misuse detector can visit each tenant under its own RLS context (AN-1 exemption).
		`SELECT DISTINCT tenant_id::text FROM credential_usage_windows WHERE window_start >= $1 ORDER BY 1`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tenantID string
		if err := rows.Scan(&tenantID); err != nil {
			return nil, err
		}
		out = append(out, tenantID)
	}
	return out, rows.Err()
}

// ApplyCredentialUsageGapTx records a window in which uses were lost.
func (s *Store) ApplyCredentialUsageGapTx(ctx context.Context, tx pgx.Tx, tenantID string, gap CredentialUsageGap, sequence uint64) error {
	if tenantID == "" || gap.ID == "" || gap.From.IsZero() || gap.To.Before(gap.From) || gap.Dropped <= 0 {
		return fmt.Errorf("store: credential usage gap is incomplete")
	}
	seq, err := usageSequence(sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO credential_usage_gaps (tenant_id, gap_id, from_at, to_at, dropped, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, gap_id) DO NOTHING`,
		tenantID, gap.ID, gap.From.UTC(), gap.To.UTC(), gap.Dropped, seq)
	return err
}

// CredentialUsageFor returns the recorded usage of the named credentials of one
// kind, keyed by credential ID; a credential with no recorded use is absent.
func (s *Store) CredentialUsageFor(ctx context.Context, tenantID, kind string, ids []string) (map[string]CredentialUsage, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: CredentialUsageFor requires a tenant id (AN-1)")
	}
	out := make(map[string]CredentialUsage, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT kind, credential_id, principal, first_used_at, last_used_at, last_source
			  FROM credential_usage WHERE tenant_id = $1 AND kind = $2 AND credential_id = ANY($3)`,
			tenantID, kind, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u CredentialUsage
			if err := rows.Scan(&u.Kind, &u.CredentialID, &u.Principal, &u.FirstUsedAt, &u.LastUsedAt, &u.LastSource); err != nil {
				return err
			}
			out[u.CredentialID] = u
		}
		return rows.Err()
	})
	return out, err
}

// ListCredentialUsage pages the tenant's recorded usage of one kind in
// credential ID order.
func (s *Store) ListCredentialUsage(ctx context.Context, tenantID, kind, afterID string, limit int) ([]CredentialUsage, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: ListCredentialUsage requires a tenant id (AN-1)")
	}
	if limit <= 0 {
		return nil, fmt.Errorf("store: ListCredentialUsage requires a positive limit")
	}
	var out []CredentialUsage
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT kind, credential_id, principal, first_used_at, last_used_at, last_source
			  FROM credential_usage WHERE tenant_id = $1 AND kind = $2 AND credential_id > $3
			 ORDER BY credential_id LIMIT $4`, tenantID, kind, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u CredentialUsage
			if err := rows.Scan(&u.Kind, &u.CredentialID, &u.Principal, &u.FirstUsedAt, &u.LastUsedAt, &u.LastSource); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// CredentialUsageSourcesFor returns every recorded source of the named
// credentials of one kind, keyed by credential ID, oldest source first.
func (s *Store) CredentialUsageSourcesFor(ctx context.Context, tenantID, kind string, ids []string) (map[string][]CredentialUsageSource, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: CredentialUsageSourcesFor requires a tenant id (AN-1)")
	}
	out := make(map[string][]CredentialUsageSource, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT credential_id, source_kind, source, first_seen_at, last_seen_at, days_seen
			  FROM credential_usage_sources WHERE tenant_id = $1 AND kind = $2 AND credential_id = ANY($3)
			 ORDER BY credential_id, first_seen_at, source`, tenantID, kind, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var src CredentialUsageSource
			if err := rows.Scan(&src.CredentialID, &src.SourceKind, &src.Source, &src.FirstSeenAt, &src.LastSeenAt, &src.DaysSeen); err != nil {
				return err
			}
			out[src.CredentialID] = append(out[src.CredentialID], src)
		}
		return rows.Err()
	})
	return out, err
}

// CredentialUsageTrackingSince is when trstctl began recording API-token use
// in the tenant: its first recorded use. Nil means nothing is recorded yet, so
// no token can be called unused.
func (s *Store) CredentialUsageTrackingSince(ctx context.Context, tenantID string) (*time.Time, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: CredentialUsageTrackingSince requires a tenant id (AN-1)")
	}
	var since *time.Time
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT min(first_used_at) FROM credential_usage WHERE tenant_id = $1 AND kind = $2`,
			tenantID, CredentialUsageAPIToken).Scan(&since)
	})
	return since, err
}

// CredentialUsageGapsOverlapping returns the recorded gaps that overlap
// [from, to].
func (s *Store) CredentialUsageGapsOverlapping(ctx context.Context, tenantID string, from, to time.Time) ([]CredentialUsageGap, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: CredentialUsageGapsOverlapping requires a tenant id (AN-1)")
	}
	var out []CredentialUsageGap
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT gap_id, from_at, to_at, dropped FROM credential_usage_gaps
			 WHERE tenant_id = $1 AND to_at >= $2 AND from_at <= $3
			 ORDER BY from_at, gap_id LIMIT 100`, tenantID, from, to)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g CredentialUsageGap
			if err := rows.Scan(&g.ID, &g.From, &g.To, &g.Dropped); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// BrowserSignInSeed is an active member's latest browser sign-in that the
// session store still holds, for a member whose sign-ins usage has not
// recorded yet (M1-L4).
type BrowserSignInSeed struct {
	Subject, SubjectRef string
	SignedInAt          time.Time
}

// BrowserSignInSeeds reads, for up to limit active members with no recorded
// browser sign-in, the latest sign-in the session store holds. Browser
// sessions are keyed by the same tenant-bound subject reference the members
// carry, so the session store is read without any subject.
func (s *Store) BrowserSignInSeeds(ctx context.Context, tenantID string, limit int) ([]BrowserSignInSeed, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: BrowserSignInSeeds requires a tenant id (AN-1)")
	}
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	var out []BrowserSignInSeed
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT m.subject, m.subject_ref, max(b.created_at)
			  FROM tenant_members AS m
			  JOIN browser_sessions AS b ON b.tenant_id = m.tenant_id AND b.subject_hash = m.subject_ref
			 WHERE m.tenant_id = $1 AND m.status = 'active' AND m.subject_ref <> ''
			   AND NOT EXISTS (SELECT 1 FROM credential_usage AS u
			                    WHERE u.tenant_id = m.tenant_id AND u.kind = $2 AND u.credential_id = m.subject_ref)
			 GROUP BY m.subject, m.subject_ref
			 ORDER BY m.subject
			 LIMIT $3`, tenantID, CredentialUsageBrowserSession, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seed BrowserSignInSeed
			if err := rows.Scan(&seed.Subject, &seed.SubjectRef, &seed.SignedInAt); err != nil {
				return err
			}
			out = append(out, seed)
		}
		return rows.Err()
	})
	return out, err
}
