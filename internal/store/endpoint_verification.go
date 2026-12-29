// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// CurrentEndpointExpectationTx reads the authoritative delivery or host
// expectation under the caller's certificate metadata fence. Look up the
// exact listener independently of its place in the scheduler's next batch.
func (s *Store) CurrentEndpointExpectationTx(ctx context.Context, tx pgx.Tx, tenantID, endpointID string) (string, string, error) {
	if endpointID == "" {
		return "", "", errors.New("missing endpoint identity")
	}
	reviewed, err := reviewedDestinationsTx(ctx, tx, tenantID, endpointID)
	if err != nil {
		return "", "", err
	}
	if len(reviewed) == 1 {
		return reviewed[0].Fingerprint, reviewed[0].Address, nil
	}
	return s.HostEndpointExpectationTx(ctx, tx, tenantID, endpointID)
}

// HostEndpointExpectationTx returns the certificate that a host's own listener has to serve and
// the listener's address, as the host's last delivery left them. Both are empty without one.
func (s *Store) HostEndpointExpectationTx(ctx context.Context, tx pgx.Tx, tenantID, endpointID string) (string, string, error) {
	var fingerprint, address string
	// A destination whose check address was corrected is served at the new one.
	err := tx.QueryRow(ctx, `SELECT ev.expected_fingerprint, coalesce(nullif(btrim(t.config->>'verify_address'), ''), ev.address)
	   FROM endpoint_verifications ev
	   LEFT JOIN deployment_targets t ON t.tenant_id = ev.tenant_id AND t.id::text = ev.endpoint_id
	  WHERE ev.tenant_id=$1 AND ev.endpoint_id=$2 AND ev.vantage='local'`, tenantID, endpointID).Scan(&fingerprint, &address)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return fingerprint, address, err
}

// EndpointNameTx returns the name of the destination that an endpoint belongs to, or "" for an
// endpoint without one.
func (s *Store) EndpointNameTx(ctx context.Context, tx pgx.Tx, tenantID, endpointID string) (string, error) {
	var name string
	err := tx.QueryRow(ctx, `SELECT name FROM deployment_targets WHERE tenant_id=$1 AND id::text=$2`,
		tenantID, endpointID[strings.LastIndex(endpointID, "/")+1:]).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// AgentHasOpenWorkTx reports whether work of one kind still waits for this very agent or is
// under way there.
func (s *Store) AgentHasOpenWorkTx(ctx context.Context, tx pgx.Tx, tenantID, destination, agentID string) (bool, error) {
	var open bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox
	 WHERE tenant_id=$1 AND destination=$2 AND required_agent_id=$3::uuid AND status IN ('pending','processing'))`,
		tenantID, destination, agentID).Scan(&open)
	return open, err
}

// EndpointVerificationLastGoodTx snapshots the control plane's own observation
// history while the caller holds certificate metadata admission. An absent row
// means the endpoint has never been verified; database errors are not absence.
func (s *Store) EndpointVerificationLastGoodTx(ctx context.Context, tx pgx.Tx, tenantID, endpointID, vantage string) (time.Time, error) {
	var lastGood *time.Time
	err := tx.QueryRow(ctx, `SELECT last_good_at FROM endpoint_verifications
	 WHERE tenant_id=$1 AND endpoint_id=$2 AND vantage=$3`, tenantID, endpointID, vantage).Scan(&lastGood)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if lastGood == nil {
		return time.Time{}, nil
	}
	return lastGood.UTC(), nil
}

// Observed endpoint identity (epic D2).
//
// This read model answers a question the platform previously could not: not
// "what did we deploy" but "what is the listener serving". The two diverge
// silently — a connector's reload can fail while every delivery record stays
// truthfully green — and the gap between last_checked_at and last_good_at is
// how long that has been going on.

// EndpointVerification is one endpoint's state from one vantage.
type EndpointVerification struct {
	TenantID   string
	EndpointID string
	Address    string
	// Vantage is "local" (the serving host's own agent) or "relay" (a network
	// agent, as a client would see it). Two rows per endpoint, never merged:
	// they answer different questions and an appliance has no local vantage.
	Vantage string
	Reached bool
	// Mismatch is the divergence class, empty when the identity matched.
	Mismatch            string
	ExpectedFingerprint string
	ObservedFingerprint string
	// CheckedSANs and CheckedChain say which comparisons ran, so "verified"
	// always carries what was verified.
	CheckedSANs  bool
	CheckedChain bool
	NotBefore    time.Time
	NotAfter     time.Time
	Detail       string
	// EvidenceDigest is the probe transcript digest from the agent's signed
	// receipt — what makes the verdict evidence rather than an assertion.
	EvidenceDigest  string
	AgentCommonName string
	LastCheckedAt   time.Time
	// LastGoodAt is the last time this endpoint was observed serving what it
	// should. Zero means never — which is a much stronger statement than "not
	// recently" and the console renders it as such.
	LastGoodAt    time.Time
	EventSequence uint64
	// ReplacedFingerprint and ReplacedAt say which certificate this
	// endpoint served before its current one and when a good observation
	// first saw the replacement (X3-L1). TrafficObservedAt and
	// TrafficFindingID are the wire evidence that real clients connect to
	// the replacement: the observer finding and when; TrafficUnobservedSince
	// says the window passed without any. Empty until the endpoint is
	// replaced.
	ReplacedFingerprint    string
	ReplacedAt             *time.Time
	TrafficObservedAt      *time.Time
	TrafficFindingID       string
	TrafficUnobservedSince *time.Time
}

// endpointReplacedSQL is true in ApplyEndpointVerificationTx's upsert when a
// good observation finds the endpoint serving another certificate than the one
// last observed there: a renewal's deployment or any other replacement.
const endpointReplacedSQL = `(EXCLUDED.reached AND EXCLUDED.mismatch = '' AND EXCLUDED.observed_fingerprint <> ''
		     AND endpoint_verifications.observed_fingerprint <> ''
		     AND EXCLUDED.observed_fingerprint <> endpoint_verifications.observed_fingerprint)`

// Verified reports whether the last observation from this vantage was clean.
//
// Reachability is part of it. An endpoint nobody could connect to is not
// verified, and a helper that returned true for one would let every consumer
// reintroduce the same false assurance independently.
func (e EndpointVerification) Verified() bool { return e.Reached && e.Mismatch == "" }

// ApplyEndpointVerificationTx records one observation.
//
// The sequence guard is not optional. Boot replays the entire event log without
// truncating, and the durable tailer can re-deliver an event the inline path
// already applied; without the guard an out-of-order replay could move an
// endpoint's state BACKWARD — resurrecting a stale divergence over a good
// observation, or worse, a stale good observation over a live divergence.
//
// last_good_at uses GREATEST rather than assignment so a failing observation
// never erases the last time the endpoint was known good. That date is what
// tells an operator how long this has been broken, and losing it on the first
// failure would destroy the only measure of the outage's age.
func (s *Store) ApplyEndpointVerificationTx(ctx context.Context, tx pgx.Tx, v EndpointVerification) error {
	var notBefore, notAfter, lastGood *time.Time
	if !v.NotBefore.IsZero() {
		notBefore = &v.NotBefore
	}
	if !v.NotAfter.IsZero() {
		notAfter = &v.NotAfter
	}
	if v.Verified() {
		at := v.LastCheckedAt
		lastGood = &at
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO endpoint_verifications
		        (tenant_id, endpoint_id, address, vantage, reached, mismatch,
		         expected_fingerprint, observed_fingerprint, checked_sans, checked_chain,
		         not_before, not_after, detail, evidence_digest, agent_common_name,
		         last_checked_at, last_good_at, event_sequence)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		 ON CONFLICT (tenant_id, endpoint_id, vantage) DO UPDATE SET
		     address              = EXCLUDED.address,
		     reached              = EXCLUDED.reached,
		     mismatch             = EXCLUDED.mismatch,
		     expected_fingerprint = EXCLUDED.expected_fingerprint,
		     observed_fingerprint = EXCLUDED.observed_fingerprint,
		     checked_sans         = EXCLUDED.checked_sans,
		     checked_chain        = EXCLUDED.checked_chain,
		     not_before           = EXCLUDED.not_before,
		     not_after            = EXCLUDED.not_after,
		     detail               = EXCLUDED.detail,
		     evidence_digest      = EXCLUDED.evidence_digest,
		     agent_common_name    = EXCLUDED.agent_common_name,
		     last_checked_at      = EXCLUDED.last_checked_at,
		     -- Never lose the last-known-good date on a failure.
		     last_good_at         = GREATEST(endpoint_verifications.last_good_at, EXCLUDED.last_good_at),
		     event_sequence       = GREATEST(endpoint_verifications.event_sequence, EXCLUDED.event_sequence),
		     -- X3-L1: a replacement starts a new wait for wire evidence.
		     replaced_fingerprint = CASE WHEN `+endpointReplacedSQL+` THEN endpoint_verifications.observed_fingerprint
		                                 ELSE endpoint_verifications.replaced_fingerprint END,
		     replaced_at          = CASE WHEN `+endpointReplacedSQL+` THEN EXCLUDED.last_checked_at
		                                 ELSE endpoint_verifications.replaced_at END,
		     traffic_observed_at  = CASE WHEN `+endpointReplacedSQL+` THEN NULL ELSE endpoint_verifications.traffic_observed_at END,
		     traffic_finding_id   = CASE WHEN `+endpointReplacedSQL+` THEN NULL ELSE endpoint_verifications.traffic_finding_id END,
		     traffic_unobserved_since = CASE WHEN `+endpointReplacedSQL+` THEN NULL ELSE endpoint_verifications.traffic_unobserved_since END
		 WHERE EXCLUDED.event_sequence > endpoint_verifications.event_sequence`,
		v.TenantID, v.EndpointID, v.Address, v.Vantage, v.Reached, v.Mismatch,
		v.ExpectedFingerprint, v.ObservedFingerprint, v.CheckedSANs, v.CheckedChain,
		notBefore, notAfter, v.Detail, v.EvidenceDigest, v.AgentCommonName,
		v.LastCheckedAt, lastGood, int64(v.EventSequence)) // #nosec G115 -- event sequence fits int64 by construction; the column is a Postgres bigint (CWE-190)
	return err
}

// ListEndpointVerifications returns the tenant's endpoint state, divergences
// first, then whatever has gone longest without a good observation.
func (s *Store) ListEndpointVerifications(ctx context.Context, tenantID string) ([]EndpointVerification, error) {
	return s.listEndpointVerifications(ctx, tenantID, nil)
}

// ApplicationEndpointVerifications reads both vantages for the reviewed
// destinations. Empty membership must never expand to the whole tenant.
func (s *Store) ApplicationEndpointVerifications(ctx context.Context, tenantID, identityID string, ids []string) ([]EndpointVerification, error) {
	var items []EndpointVerification
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		items, err = applicationEndpointVerificationsTx(ctx, tx, tenantID, identityID, ids)
		return err
	})
	return items, err
}

func applicationEndpointVerificationsTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, ids []string) ([]EndpointVerification, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if identityID == "" || len(ids) > MaxApplicationBackends {
		return nil, ErrBackendReviewConflict
	}
	// Keep host observations and ordinary verification evidence in the
	// comparison even when a backend also has an application reading.
	scope := make([]string, 0, 2*len(ids))
	members := make(map[string]string, len(ids))
	for _, id := range ids {
		key := applicationReadingPrefix + identityID + "/" + id
		scope = append(scope, id, key)
		members[key] = id
	}
	rows, err := listEndpointVerificationsTx(ctx, tx, tenantID, scope)
	for i := range rows {
		if id, ok := members[rows[i].EndpointID]; ok {
			rows[i].EndpointID = id
		}
	}
	return rows, err
}

func (s *Store) listEndpointVerifications(ctx context.Context, tenantID string, ids []string) ([]EndpointVerification, error) {
	var out []EndpointVerification
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = listEndpointVerificationsTx(ctx, tx, tenantID, ids)
		return err
	})
	return out, err
}

func listEndpointVerificationsTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) ([]EndpointVerification, error) {
	var out []EndpointVerification
	rows, err := tx.Query(ctx,
		`SELECT tenant_id::text, endpoint_id, address, vantage, reached, mismatch,
			        expected_fingerprint, observed_fingerprint, checked_sans, checked_chain,
			        not_before, not_after, detail, evidence_digest, agent_common_name,
			        last_checked_at, last_good_at, event_sequence,
			        COALESCE(replaced_fingerprint, ''), replaced_at, traffic_observed_at, COALESCE(traffic_finding_id, ''),
			        traffic_unobserved_since
			   FROM endpoint_verifications
			  WHERE tenant_id = $1 AND ($2::text[] IS NULL OR endpoint_id=ANY($2::text[]))
			  ORDER BY (mismatch <> '') DESC, last_good_at ASC NULLS FIRST, endpoint_id, vantage`,
		tenantID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			rec                           EndpointVerification
			notBefore, notAfter, lastGood *time.Time
			seq                           int64
		)
		if err := rows.Scan(&rec.TenantID, &rec.EndpointID, &rec.Address, &rec.Vantage,
			&rec.Reached, &rec.Mismatch, &rec.ExpectedFingerprint, &rec.ObservedFingerprint,
			&rec.CheckedSANs, &rec.CheckedChain, &notBefore, &notAfter, &rec.Detail,
			&rec.EvidenceDigest, &rec.AgentCommonName, &rec.LastCheckedAt, &lastGood,
			&seq, &rec.ReplacedFingerprint, &rec.ReplacedAt, &rec.TrafficObservedAt, &rec.TrafficFindingID,
			&rec.TrafficUnobservedSince); err != nil {
			return nil, err
		}
		if notBefore != nil {
			rec.NotBefore = *notBefore
		}
		if notAfter != nil {
			rec.NotAfter = *notAfter
		}
		if lastGood != nil {
			rec.LastGoodAt = *lastGood
		}
		rec.EventSequence = uint64(seq) // #nosec G115 -- non-negative by construction (CWE-190)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetEndpointVerification returns one exact tenant/vantage observation. The
// prove-fixed link always requests relay because that is the signed D2 workflow
// the diagnostic mutation queues.
func (s *Store) GetEndpointVerification(ctx context.Context, tenantID, endpointID, vantage string) (EndpointVerification, error) {
	var rec EndpointVerification
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var notBefore, notAfter, lastGood *time.Time
		var sequence int64
		err := tx.QueryRow(ctx,
			`SELECT tenant_id::text, endpoint_id, address, vantage, reached, mismatch,
			        expected_fingerprint, observed_fingerprint, checked_sans, checked_chain,
			        not_before, not_after, detail, evidence_digest, agent_common_name,
			        last_checked_at, last_good_at, event_sequence,
			        COALESCE(replaced_fingerprint, ''), replaced_at, traffic_observed_at, COALESCE(traffic_finding_id, ''),
			        traffic_unobserved_since
			   FROM endpoint_verifications
			  WHERE tenant_id = $1 AND endpoint_id = $2 AND vantage = $3`,
			tenantID, endpointID, vantage).Scan(
			&rec.TenantID, &rec.EndpointID, &rec.Address, &rec.Vantage,
			&rec.Reached, &rec.Mismatch, &rec.ExpectedFingerprint, &rec.ObservedFingerprint,
			&rec.CheckedSANs, &rec.CheckedChain, &notBefore, &notAfter, &rec.Detail,
			&rec.EvidenceDigest, &rec.AgentCommonName, &rec.LastCheckedAt, &lastGood,
			&sequence, &rec.ReplacedFingerprint, &rec.ReplacedAt, &rec.TrafficObservedAt, &rec.TrafficFindingID,
			&rec.TrafficUnobservedSince)
		if err != nil {
			return err
		}
		if notBefore != nil {
			rec.NotBefore = *notBefore
		}
		if notAfter != nil {
			rec.NotAfter = *notAfter
		}
		if lastGood != nil {
			rec.LastGoodAt = *lastGood
		}
		rec.EventSequence = uint64(sequence) // #nosec G115 -- constrained positive database sequence (CWE-190)
		return nil
	})
	return rec, err
}

// EndpointVerificationSummary is the estate-wide roll-up behind the dashboard
// tile.
type EndpointVerificationSummary struct {
	// Endpoints is the number of distinct endpoints with any observation.
	Endpoints int
	// Verified counts endpoints whose last observation from every vantage
	// matched the same current local deployment generation. It does not assert
	// that the listener is still serving that identity now.
	Verified int
	// Diverged is how many have a mismatch from any vantage.
	Diverged int
	// Unreachable is how many could not be connected to at all. Separate from
	// diverged because the operator response differs — a network problem is not
	// a certificate problem.
	Unreachable int
	// NotChecked counts endpoints whose latest relay check compared a
	// predecessor after a newer local deployment changed the expectation.
	NotChecked int
}

// SummarizeEndpointVerifications rolls the per-vantage rows up per endpoint.
func (s *Store) SummarizeEndpointVerifications(ctx context.Context, tenantID string) (EndpointVerificationSummary, error) {
	var out EndpointVerificationSummary
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// A local renewal invalidates a predecessor relay comparison. Keep
		// that historical row but exclude it from today's pass/fail counts.
		return tx.QueryRow(ctx,
			`WITH observations AS (
			     SELECT endpoint_id, address, vantage, reached, mismatch, expected_fingerprint,
			            max(expected_fingerprint) FILTER (WHERE vantage='local') OVER (PARTITION BY endpoint_id) AS local_expected,
			            max(address) FILTER (WHERE vantage='local') OVER (PARTITION BY endpoint_id) AS local_address
			       FROM endpoint_verifications WHERE tenant_id=$1
			   ), vantages AS (
			     SELECT endpoint_id, reached, mismatch,
			            vantage='relay' AND coalesce(local_expected, '') <> '' AND
			              (expected_fingerprint <> local_expected OR address <> local_address) AS pending
			       FROM observations
			   ), rolled AS (
			     SELECT endpoint_id,
			            bool_and(NOT pending AND reached AND mismatch='') AS ok,
			            bool_or(NOT pending AND mismatch <> '') AS diverged,
			            bool_or(NOT pending AND NOT reached) AS unreachable,
			            bool_or(pending) AS not_checked
			       FROM vantages GROUP BY endpoint_id
			   )
			 SELECT count(*), count(*) FILTER (WHERE ok),
			        count(*) FILTER (WHERE diverged),
			        count(*) FILTER (WHERE unreachable),
			        count(*) FILTER (WHERE not_checked)
			   FROM rolled`,
			tenantID).Scan(&out.Endpoints, &out.Verified, &out.Diverged, &out.Unreachable, &out.NotChecked)
	})
	return out, err
}

// TenantsWithVerifiableEndpoints lists tenants that have at least one endpoint
// worth re-probing.
//
// Cross-tenant by necessity — a scheduler must ask "who has work" before it can
// enter any tenant's scope — so it runs on the system pool with the annotation
// that marks it as a deliberate AN-1 exemption, and every ROW read afterward
// happens inside WithTenant.
func (s *Store) TenantsWithVerifiableEndpoints(ctx context.Context) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant scan for the verification scheduler; owner role, not under RLS (AN-1 exemption).
		`SELECT tenant_id::text FROM endpoint_verifications
		  WHERE expected_fingerprint <> '' AND address <> ''
		 UNION
		 SELECT tenant_id::text FROM deployment_targets
		  WHERE enabled AND coalesce(config->>'verify_address', '') <> ''
		  ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DestinationToVerify is a deployment target that names the endpoint it
// serves (verify_address) and has delivered an identity's active certificate
// that no verification has looked for there yet (A244-L1).
type DestinationToVerify struct {
	TargetID    string
	Address     string
	Fingerprint string
}

// DestinationsAwaitingVerification lists, at most limit, the enabled
// deployment targets with a verify_address whose latest completed delivery of
// an identity carried a certificate that is still active, and whose endpoint
// has no verification expecting it. They are what the scheduler's first probe
// covers: once a probe records an observation, the endpoint is re-verified
// every interval like any other.
func (s *Store) DestinationsAwaitingVerification(ctx context.Context, tenantID string, limit int) ([]DestinationToVerify, error) {
	if limit <= 0 {
		return nil, nil
	}
	var out []DestinationToVerify
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			-- By itself, so that the limit below cannot make this join compare every pair.
			WITH bound AS MATERIALIZED (
			  SELECT i.id AS identity_id, i.tenant_id, t.id, t.config->>'verify_address' AS address
			    FROM identities i JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
			   WHERE i.tenant_id = $1 AND t.enabled AND coalesce(t.config->>'verify_address', '') <> ''
			)
			SELECT DISTINCT ON (t.id) t.id::text, t.address, r.fingerprint
			  FROM bound t
			  JOIN LATERAL (
			        SELECT r.fingerprint, r.updated_at, r.id FROM connector_delivery_receipts r
			          LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
			         WHERE r.tenant_id = t.tenant_id AND r.identity_id = t.identity_id AND r.fingerprint <> ''
			           AND `+deliveryReceiptTargetID+` = t.id::text
			           AND ((r.destination IN ('connector.deploy', 'endpoint.renew') AND r.status IN ('delivered', 'verified'))
			             OR (r.destination = 'connector.rollback' AND r.status = 'rolled_back'))
			         ORDER BY r.updated_at DESC, r.id DESC LIMIT 1) r ON true
			  JOIN certificates c ON c.tenant_id = t.tenant_id AND c.fingerprint = r.fingerprint AND c.status = 'active'
			 WHERE NOT EXISTS (SELECT 1 FROM endpoint_verifications ev
			                    WHERE ev.tenant_id = t.tenant_id AND ev.endpoint_id = t.id::text
			                      AND ev.expected_fingerprint = r.fingerprint)
			 ORDER BY t.id, r.updated_at DESC, r.id DESC
			 LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DestinationToVerify
			if err := rows.Scan(&d.TargetID, &d.Address, &d.Fingerprint); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}
