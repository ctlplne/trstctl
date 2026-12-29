// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	CBOMTLSObserved     = "observed"
	CBOMTLSPartial      = "partial"
	CBOMTLSUnassessed   = "unassessed"
	MaxCBOMTLSEndpoints = 64
)

// CBOMTLSAssessment contains one outcome for every normalized service in a
// single request. Failed attempts are evidence about coverage, never assets.
type CBOMTLSAssessment struct {
	Endpoints []CBOMTLSOutcome `json:"endpoints"`
}

type CBOMTLSOutcome struct {
	Location   string `json:"location"`
	Status     string `json:"status"`
	Reconciled bool   `json:"reconciled"`
}

// CBOMTLSCoverage describes the most recent recorded attempt at an address.
// The current owner is resolved separately and only for authorized readers.
type CBOMTLSCoverage struct {
	CBOMTLSOutcome
	AttemptID      string     `json:"attempt_id"`
	AttemptedAt    time.Time  `json:"attempted_at"`
	LastObservedAt *time.Time `json:"last_observed_at,omitempty"`
	Owner          string     `json:"owner"`
	Reason         string     `json:"reason"`
	NextStep       string     `json:"next_step"`
}

func (o CBOMTLSOutcome) Coverage(id string, at time.Time) CBOMTLSCoverage {
	r := CBOMTLSCoverage{CBOMTLSOutcome: o, AttemptID: id, AttemptedAt: at.UTC().Truncate(time.Microsecond), Owner: "unknown"}
	switch o.Status {
	case CBOMTLSObserved:
		r.LastObservedAt = &r.AttemptedAt
		if !o.Reconciled {
			r.Reason = "The service supplied protocol and certificate evidence. Older facts may still be present because reconciliation was incomplete."
			r.NextStep = "Review this service again before relying on the full list of current facts."
		}
	case CBOMTLSPartial:
		r.Reason = "Only part of the protocol and certificate evidence was saved for this service."
		r.NextStep = "Check the service and the assessment logs, then review the service again."
	default:
		r.Reason = "No TLS observation was saved for this service. Its current cryptography is unknown."
		r.NextStep = "Confirm the service address and availability with its owner, then review the service again."
		if privateCBOMLocation(o.Location) {
			r.Reason = "The address is private and the control plane refuses private addresses unless an operator allows the range, so no TLS observation was saved."
			r.NextStep = "Ask the operator to list the range in TRSTCTL_CBOM_PRIVATE_EGRESS_CIDRS and restart the control plane, then review the service again with allow_private_endpoint. Discovery results already cover services a scan agent saw."
		}
	}
	return r
}

// privateCBOMLocation reports whether a service address is a private, loopback or
// link-local IP literal, or the name localhost: the addresses the probe refuses by default.
func privateCBOMLocation(location string) bool {
	host, _, err := net.SplitHostPort(location)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

// ApplyCBOMTLSAssessmentTx updates the latest outcome and latest successful
// observation independently. A delayed success can fill a gap in history but
// cannot displace a newer failed attempt. Replay needs no wall clock.
func (s *Store) ApplyCBOMTLSAssessmentTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time, seq uint64, a CBOMTLSAssessment) error {
	n, err := cryptoAssetEventSequence(seq)
	if err != nil || n == 0 || id == "" || at.IsZero() || len(a.Endpoints) == 0 || len(a.Endpoints) > MaxCBOMTLSEndpoints {
		return errors.New("store: invalid CBOM TLS assessment receipt")
	}
	seen := map[string]bool{}
	for _, o := range a.Endpoints {
		host, port, err := net.SplitHostPort(o.Location)
		num, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || num == 0 || host == "" || len(o.Location) > 2056 || strings.ContainsAny(host, "/?#@ \t\n\r\x00") || seen[o.Location] ||
			(o.Status != CBOMTLSObserved && (o.Reconciled || (o.Status != CBOMTLSUnassessed && o.Status != CBOMTLSPartial))) {
			return errors.New("store: invalid CBOM TLS service outcome")
		}
		seen[o.Location] = true
	}
	rows, err := json.Marshal(a.Endpoints)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
 INSERT INTO cbom_tls_coverage AS prev
 (tenant_id,location,attempt_id,event_sequence,attempted_at,status,reconciled,last_observed_at,last_observed_sequence)
 SELECT $1,x.location,$2,$3::bigint,$4::timestamptz,x.status,x.reconciled,
        CASE WHEN x.status='observed' THEN $4::timestamptz END,
        CASE WHEN x.status='observed' THEN $3::bigint END
 FROM jsonb_to_recordset($5::jsonb) AS x(location text,status text,reconciled boolean)
 ORDER BY x.location
 ON CONFLICT (tenant_id,location) DO UPDATE SET
 attempt_id=CASE WHEN EXCLUDED.event_sequence>prev.event_sequence THEN EXCLUDED.attempt_id ELSE prev.attempt_id END,
 attempted_at=CASE WHEN EXCLUDED.event_sequence>prev.event_sequence THEN EXCLUDED.attempted_at ELSE prev.attempted_at END,
 status=CASE WHEN EXCLUDED.event_sequence>prev.event_sequence THEN EXCLUDED.status ELSE prev.status END,
 reconciled=CASE WHEN EXCLUDED.event_sequence>prev.event_sequence THEN EXCLUDED.reconciled ELSE prev.reconciled END,
 event_sequence=greatest(prev.event_sequence,EXCLUDED.event_sequence),
 last_observed_at=CASE WHEN EXCLUDED.last_observed_sequence>coalesce(prev.last_observed_sequence,0)
                       THEN EXCLUDED.last_observed_at ELSE prev.last_observed_at END,
 last_observed_sequence=greatest(prev.last_observed_sequence,EXCLUDED.last_observed_sequence)
 WHERE prev.tenant_id=$1 AND (EXCLUDED.event_sequence>prev.event_sequence OR
                             EXCLUDED.last_observed_sequence>coalesce(prev.last_observed_sequence,0))`, tenantID, id, n, at, rows)
	return err
}

// ListCBOMTLSCoverage puts gaps before completed services. Report any cap to
// the caller and keep the same explicit limit in the signed inventory.
func (s *Store) ListCBOMTLSCoverage(ctx context.Context, tenantID string) ([]CBOMTLSCoverage, bool, error) {
	var items []CBOMTLSCoverage
	more := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT location,status,reconciled,attempt_id,attempted_at,last_observed_at
   FROM cbom_tls_coverage WHERE tenant_id=$1
   ORDER BY (status='observed'),reconciled,event_sequence DESC,location LIMIT $2`, tenantID, MaxCBOMExportFindingsPerKind+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(items) == MaxCBOMExportFindingsPerKind {
				more = true
				break
			}
			var o CBOMTLSOutcome
			var id string
			var at time.Time
			var previous *time.Time
			if err := rows.Scan(&o.Location, &o.Status, &o.Reconciled, &id, &at, &previous); err != nil {
				return err
			}
			item := o.Coverage(id, at)
			if previous != nil {
				stamp := previous.UTC()
				item.LastObservedAt = &stamp
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, more, err
}

// CBOMTLSOwners resolves only exact, enabled, reviewed target revisions.
// A shared address, an unowned identity or a stale target is insufficient
// evidence of a unique owner. Caller checks owner, identity and connector reads.
func (s *Store) CBOMTLSOwners(ctx context.Context, tenantID string, locations []string) (map[string]string, error) {
	out := map[string]string{}
	if len(locations) == 0 {
		return out, nil
	}
	if len(locations) > MaxCBOMExportFindingsPerKind {
		return nil, errors.New("store: too many CBOM owner locations")
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
   SELECT lower(btrim(d.config->>'verify_address')),min(o.name)
   FROM identities i
   CROSS JOIN LATERAL jsonb_array_elements(i.application_backend_review->'backends') member
   JOIN deployment_targets d ON d.tenant_id=i.tenant_id AND d.id::text=member->>'target_id'
    AND d.revision_id=member->>'revision' AND d.enabled
   LEFT JOIN owners o ON o.tenant_id=i.tenant_id AND o.id=i.owner_id
   WHERE i.tenant_id=$1 AND i.status NOT IN ('retired','revoked','handed_over')
    AND i.application_backend_review IS NOT NULL
    AND lower(btrim(d.config->>'verify_address'))=ANY($2::text[])
   GROUP BY lower(btrim(d.config->>'verify_address'))
   HAVING count(*)=count(o.id) AND count(DISTINCT o.id)=1`, tenantID, locations)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var addr, name string
			if err := rows.Scan(&addr, &name); err != nil {
				return err
			}
			if name != "" {
				out[addr] = name
			}
		}
		return rows.Err()
	})
	return out, err
}
