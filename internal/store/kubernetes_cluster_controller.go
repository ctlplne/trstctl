// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrKubernetesClusterControllerConflict means the reporting agent may not
// report for the cluster: another live agent controls it, or this agent
// already controls a different cluster.
var ErrKubernetesClusterControllerConflict = errors.New("store: Kubernetes cluster is controlled by a different agent")

// KubernetesClusterController is the durable cluster-to-controller-agent binding.
type KubernetesClusterController struct {
	TenantID          string
	ClusterID         string
	AgentID           string
	BoundAt           time.Time
	LastEventSequence uint64
}

// CheckKubernetesClusterControllerTx applies the binding rule read-only and
// reports whether agentID may report for clusterID.
func (s *Store) CheckKubernetesClusterControllerTx(ctx context.Context, tx pgx.Tx, tenantID, clusterID, agentID string) (bool, error) {
	_, allowed, err := s.kubernetesClusterBindingDecisionTx(ctx, tx, tenantID, clusterID, agentID)
	return allowed, err
}

// BindKubernetesClusterControllerTx applies the rule and records the binding.
//   - cluster bound to this agent: accepted.
//   - cluster bound to another agent: refused unless that agent is offboarded,
//     in which case the binding moves to this agent.
//   - cluster unbound, agent bound to another cluster: refused.
//   - both unbound: bound now (trust on first use).
//
// The binding keeps the digest of the cluster's newest recorded report and when it was
// recorded, for RefreshKubernetesControllerPosture.
//
// A refused report returns false and writes nothing.
func (s *Store) BindKubernetesClusterControllerTx(ctx context.Context, tx pgx.Tx, tenantID, clusterID, agentID, reportDigest string, at time.Time, seq uint64) (bool, error) {
	// Serialize binding decisions per tenant so two first reports cannot both win.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "k8s-cluster-binding:"+tenantID); err != nil {
		return false, err
	}
	state, allowed, err := s.kubernetesClusterBindingDecisionTx(ctx, tx, tenantID, clusterID, agentID)
	if err != nil || !allowed {
		return false, err
	}
	switch state {
	case bindingSame:
		_, err = tx.Exec(ctx,
			`UPDATE kubernetes_cluster_controllers
			    SET last_event_sequence = GREATEST(last_event_sequence, $4),
			        report_digest = CASE WHEN $4 >= last_event_sequence THEN $5 ELSE report_digest END,
			        report_recorded_at = CASE WHEN $4 >= last_event_sequence THEN $6 ELSE report_recorded_at END
			  WHERE tenant_id = $1 AND cluster_id = $2 AND agent_id = $3`,
			tenantID, clusterID, agentID, int64(seq), reportDigest, at) // #nosec G115 -- an event sequence, bounded above (CWE-190)
	case bindingTakeover:
		_, err = tx.Exec(ctx,
			`UPDATE kubernetes_cluster_controllers
			    SET agent_id = $3, bound_at = $4, last_event_sequence = $5, report_digest = $6, report_recorded_at = $4
			  WHERE tenant_id = $1 AND cluster_id = $2`,
			tenantID, clusterID, agentID, at, int64(seq), reportDigest) // #nosec G115 -- an event sequence, bounded above (CWE-190)
	default:
		_, err = tx.Exec(ctx,
			`INSERT INTO kubernetes_cluster_controllers (tenant_id, cluster_id, agent_id, bound_at, last_event_sequence, report_digest, report_recorded_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $4)`,
			tenantID, clusterID, agentID, at, int64(seq), reportDigest) // #nosec G115 -- an event sequence, bounded above (CWE-190)
	}
	return err == nil, err
}

// RefreshKubernetesControllerPosture marks a cluster's posture as reported now, without an
// event, when the controller's report says what its recorded one did. It returns when
// that one was recorded, and false when this report has to be recorded: it says something
// new, the recorded one is older than recordedWithin, or a trust rollout has reached the
// cluster since, which only a recorded report can verify.
//
// A rebuild takes the time back to the recorded report's and the next report makes it
// current again, so this commit does not wait for the disk.
func (s *Store) RefreshKubernetesControllerPosture(ctx context.Context, tenantID, clusterID, agentID, reportDigest string, at time.Time, recordedWithin time.Duration) (time.Time, bool, error) {
	var recordedAt time.Time
	refreshed := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, leaveFlushSQL); err != nil {
			return err
		}
		rows, err := tx.Query(ctx,
			`UPDATE kubernetes_controller_posture p
			    SET reported_at = $5
			   FROM kubernetes_cluster_controllers c
			  WHERE p.tenant_id = $1 AND p.cluster_id = $2 AND p.controller_id::text = $3
			    AND c.tenant_id = p.tenant_id AND c.cluster_id = p.cluster_id AND c.agent_id = $3
			    AND c.report_digest = $4 AND c.report_recorded_at <= $5 AND c.report_recorded_at > $6
			    AND NOT EXISTS (SELECT 1 FROM kubernetes_trust_rollout_clusters r
			                     WHERE r.tenant_id = $1 AND r.cluster_id = $2
			                       AND r.state IN ('dispatched', 'failed') AND r.dispatched_at >= c.report_recorded_at)
			RETURNING c.report_recorded_at`,
			tenantID, clusterID, agentID, reportDigest, at, at.Add(-recordedWithin))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(&recordedAt); err != nil {
				return err
			}
			refreshed = true
		}
		return rows.Err()
	})
	return recordedAt, refreshed, err
}

type bindingState int

const (
	bindingNew bindingState = iota
	bindingSame
	bindingTakeover
)

func (s *Store) kubernetesClusterBindingDecisionTx(ctx context.Context, tx pgx.Tx, tenantID, clusterID, agentID string) (bindingState, bool, error) {
	var bound string
	err := tx.QueryRow(ctx,
		`SELECT agent_id FROM kubernetes_cluster_controllers WHERE tenant_id = $1 AND cluster_id = $2`,
		tenantID, clusterID).Scan(&bound)
	boundFound := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return bindingNew, false, err
	}
	if boundFound && bound == agentID {
		return bindingSame, true, nil
	}
	if boundFound {
		gone, err := agentOffboardedTx(ctx, tx, tenantID, bound)
		if err != nil || !gone {
			return bindingNew, false, err
		}
	}
	// One cluster per agent: the reporter must not control another cluster.
	var other string
	err = tx.QueryRow(ctx,
		`SELECT cluster_id FROM kubernetes_cluster_controllers
		  WHERE tenant_id = $1 AND agent_id = $2 AND cluster_id <> $3`,
		tenantID, agentID, clusterID).Scan(&other)
	if err == nil {
		return bindingNew, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return bindingNew, false, err
	}
	if boundFound {
		return bindingTakeover, true, nil
	}
	return bindingNew, true, nil
}

func agentOffboardedTx(ctx context.Context, tx pgx.Tx, tenantID, agentID string) (bool, error) {
	var gone bool
	err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM agents WHERE tenant_id = $1 AND id::text = $2 AND status = 'offboarded')
		     OR EXISTS (SELECT 1 FROM agent_removal_commands
		                 WHERE tenant_id = $1 AND agent_id::text = $2 AND kind = 'offboard')`,
		tenantID, agentID).Scan(&gone)
	return gone, err
}

// CheckKubernetesClusterController is the read-only pre-check used by the
// served RPC before it appends the report event.
func (s *Store) CheckKubernetesClusterController(ctx context.Context, tenantID, clusterID, agentID string) (bool, error) {
	var allowed bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		allowed, err = s.CheckKubernetesClusterControllerTx(ctx, tx, tenantID, clusterID, agentID)
		return err
	})
	return allowed, err
}

// GetKubernetesClusterController returns the binding for one cluster, if any.
func (s *Store) GetKubernetesClusterController(ctx context.Context, tenantID, clusterID string) (KubernetesClusterController, bool, error) {
	var out KubernetesClusterController
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var seq int64
		err := tx.QueryRow(ctx,
			`SELECT tenant_id::text, cluster_id, agent_id, bound_at, last_event_sequence
			   FROM kubernetes_cluster_controllers WHERE tenant_id = $1 AND cluster_id = $2`,
			tenantID, clusterID).Scan(&out.TenantID, &out.ClusterID, &out.AgentID, &out.BoundAt, &seq)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.LastEventSequence = uint64(seq) // #nosec G115 -- stored from a non-negative event sequence (CWE-190)
		found = true
		return nil
	})
	return out, found, err
}
