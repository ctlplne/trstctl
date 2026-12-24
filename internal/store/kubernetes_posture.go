// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

const (
	KubernetesPostureCertificateSigningRequests = "certificate-signing-requests"
	KubernetesPostureCertManagerRequests        = "cert-manager-certificate-requests"
	KubernetesPostureNativeCertificates         = "native-certificates"
	KubernetesPostureTrustBundles               = "trust-bundles"
)

// KubernetesPostureResource is one metadata-only Kubernetes object observation.
// PublicHash is a SHA-256 digest of public CSR or trust-bundle material; payload
// bytes and credentials never enter this read model.
type KubernetesPostureResource struct {
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resource_version"`
	State           string `json:"state"`
	Reason          string `json:"reason"`
	PublicHash      string `json:"public_hash,omitempty"`
	ParentUID       string `json:"parent_uid,omitempty"`
	ParentName      string `json:"parent_name,omitempty"`
}

// KubernetesControllerPosture is the latest event-projected observation for one
// cluster and capability, including the authenticated controller that reported it.
type KubernetesControllerPosture struct {
	TenantID                 string
	ControllerID             string
	ClusterID                string
	Capability               string
	ReportID                 string
	ReconcileComplete        bool
	FailureCode              string
	ReconcileIntervalSeconds int
	Resources                []KubernetesPostureResource
	// Total is how many objects the cluster holds when FailureCode is too_many and
	// Resources lists only part of them.
	Total         int
	ReportedAt    time.Time
	EventSequence uint64
	// Delta, when set, says what changed in the list that has digest Delta.BaseDigest, and
	// Resources is empty. Without a match the section is marked not_reconciled.
	Delta *KubernetesPostureDelta
}

// KubernetesPostureDelta is the difference between a recorded list and the one a report
// carries: the objects that are new or different, and the UIDs of those that are gone.
type KubernetesPostureDelta struct {
	BaseDigest string
	Changed    []KubernetesPostureResource
	Gone       []string
}

// KubernetesPostureListDigest names a list of objects, whatever order it is in.
func KubernetesPostureListDigest(resources []KubernetesPostureResource) string {
	ordered := slices.Clone(resources)
	slices.SortFunc(ordered, func(a, b KubernetesPostureResource) int { return compareKubernetesPostureResource(a, b) })
	encoded, _ := json.Marshal(ordered) // a fixed shape of strings cannot fail to encode
	return crypto.SHA256Hex(encoded)
}

func compareKubernetesPostureResource(a, b KubernetesPostureResource) int {
	if c := compareStrings(a.Namespace, b.Namespace); c != 0 {
		return c
	}
	if c := compareStrings(a.Name, b.Name); c != 0 {
		return c
	}
	return compareStrings(a.UID, b.UID)
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ApplyKubernetesPostureDelta returns the list that results from applying a delta to a recorded
// one, and false when the delta is for another list.
func ApplyKubernetesPostureDelta(recorded []KubernetesPostureResource, delta KubernetesPostureDelta) ([]KubernetesPostureResource, bool) {
	if KubernetesPostureListDigest(recorded) != delta.BaseDigest {
		return nil, false
	}
	byUID := make(map[string]KubernetesPostureResource, len(recorded)+len(delta.Changed))
	for _, resource := range recorded {
		byUID[resource.UID] = resource
	}
	for _, uid := range delta.Gone {
		delete(byUID, uid)
	}
	for _, resource := range delta.Changed {
		byUID[resource.UID] = resource
	}
	next := make([]KubernetesPostureResource, 0, len(byUID))
	for _, resource := range byUID {
		next = append(next, resource)
	}
	slices.SortFunc(next, compareKubernetesPostureResource)
	return next, true
}

// KubernetesPostureRecorded is a section as the read model holds it. FullRecordedAt is when
// its list was last recorded in full: the zero time when that is not known, which the next
// report corrects.
type KubernetesPostureRecorded struct {
	ControllerID      string
	ReconcileComplete bool
	FailureCode       string
	Resources         []KubernetesPostureResource
	FullRecordedAt    time.Time
}

// KubernetesPostureSection returns the recorded section of one cluster, if there is one.
func (s *Store) KubernetesPostureSection(ctx context.Context, tenantID, clusterID, capability string) (KubernetesPostureRecorded, bool, error) {
	var out KubernetesPostureRecorded
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var resources []byte
		var fullAt *time.Time
		err := tx.QueryRow(ctx,
			`SELECT controller_id::text, reconcile_complete, failure_code, resources, full_recorded_at
			   FROM kubernetes_controller_posture
			  WHERE tenant_id = $1 AND cluster_id = $2 AND capability = $3`,
			tenantID, clusterID, capability).Scan(&out.ControllerID, &out.ReconcileComplete, &out.FailureCode, &resources, &fullAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if fullAt != nil {
			out.FullRecordedAt = *fullAt
		}
		found = true
		return json.Unmarshal(resources, &out.Resources)
	})
	return out, found, err
}

// ApplyKubernetesControllerPostureTx projects one capability section.
// Cluster+capability is the durable identity. The caller has already checked
// that the reporter is the cluster's bound controller agent
// (BindKubernetesClusterControllerTx).
// Event sequence wins over arrival order, so a delayed live projection cannot
// replace newer replayed state.
func (s *Store) ApplyKubernetesControllerPostureTx(ctx context.Context, tx pgx.Tx, p KubernetesControllerPosture) error {
	if p.Delta != nil {
		return s.applyKubernetesPostureDeltaTx(ctx, tx, p)
	}
	resources, err := json.Marshal(p.Resources)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO kubernetes_controller_posture
		        (tenant_id, controller_id, cluster_id, capability, report_id,
		         reconcile_complete, failure_code, total_resources, reconcile_interval_seconds,
		         resources, reported_at, event_sequence, full_recorded_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, 0), $9, $10::jsonb, $11, $12, $11)
		 ON CONFLICT (tenant_id, cluster_id, capability) DO UPDATE
		    SET controller_id = EXCLUDED.controller_id,
		        report_id = EXCLUDED.report_id,
		        reconcile_complete = EXCLUDED.reconcile_complete,
		        failure_code = EXCLUDED.failure_code,
		        total_resources = EXCLUDED.total_resources,
		        reconcile_interval_seconds = EXCLUDED.reconcile_interval_seconds,
		        resources = EXCLUDED.resources,
		        reported_at = EXCLUDED.reported_at,
		        event_sequence = EXCLUDED.event_sequence,
		        full_recorded_at = EXCLUDED.full_recorded_at
		  WHERE EXCLUDED.event_sequence >= kubernetes_controller_posture.event_sequence`,
		p.TenantID, p.ControllerID, p.ClusterID, p.Capability, p.ReportID,
		p.ReconcileComplete, p.FailureCode, p.Total, p.ReconcileIntervalSeconds,
		resources, p.ReportedAt, p.EventSequence)
	return err
}

// applyKubernetesPostureDeltaTx applies a delta to the recorded list. A delta for another list
// (or for none) leaves the section as it is, marked not_reconciled and with no time of a full
// record, so that the next report is recorded in full. An event that was applied already, or
// one older than the recorded state, changes nothing.
func (s *Store) applyKubernetesPostureDeltaTx(ctx context.Context, tx pgx.Tx, p KubernetesControllerPosture) error {
	var recorded []byte
	var sequence int64
	err := tx.QueryRow(ctx,
		`SELECT resources, event_sequence FROM kubernetes_controller_posture
		  WHERE tenant_id = $1 AND cluster_id = $2 AND capability = $3 FOR UPDATE`,
		p.TenantID, p.ClusterID, p.Capability).Scan(&recorded, &sequence)
	missing := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !missing {
		return err
	}
	if !missing && uint64(sequence) >= p.EventSequence { // #nosec G115 -- stored from a non-negative event sequence (CWE-190)
		return nil
	}
	var current []KubernetesPostureResource
	if !missing {
		if err := json.Unmarshal(recorded, &current); err != nil {
			return err
		}
	}
	next, ok := ApplyKubernetesPostureDelta(current, *p.Delta)
	if !ok || missing || len(next) > 2000 {
		return s.markKubernetesPostureNotReconciledTx(ctx, tx, p, current)
	}
	p.Resources, p.Delta = next, nil
	encoded, err := json.Marshal(p.Resources)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`UPDATE kubernetes_controller_posture
		    SET controller_id = $4, report_id = $5, reconcile_complete = $6, failure_code = $7,
		        total_resources = NULLIF($8, 0), reconcile_interval_seconds = $9, resources = $10::jsonb,
		        reported_at = $11, event_sequence = $12
		  WHERE tenant_id = $1 AND cluster_id = $2 AND capability = $3`,
		p.TenantID, p.ClusterID, p.Capability, p.ControllerID, p.ReportID, p.ReconcileComplete, p.FailureCode,
		p.Total, p.ReconcileIntervalSeconds, encoded, p.ReportedAt, int64(p.EventSequence)) // #nosec G115 -- an event sequence, bounded above (CWE-190)
	return err
}

func (s *Store) markKubernetesPostureNotReconciledTx(ctx context.Context, tx pgx.Tx, p KubernetesControllerPosture, kept []KubernetesPostureResource) error {
	encoded, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	if kept == nil {
		encoded = []byte("[]")
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO kubernetes_controller_posture
		        (tenant_id, controller_id, cluster_id, capability, report_id, reconcile_complete,
		         failure_code, reconcile_interval_seconds, resources, reported_at, event_sequence)
		 VALUES ($1, $2, $3, $4, $5, false, 'not_reconciled', $6, $7::jsonb, $8, $9)
		 ON CONFLICT (tenant_id, cluster_id, capability) DO UPDATE
		    SET controller_id = EXCLUDED.controller_id, report_id = EXCLUDED.report_id,
		        reconcile_complete = false, failure_code = 'not_reconciled', total_resources = NULL,
		        reconcile_interval_seconds = EXCLUDED.reconcile_interval_seconds,
		        reported_at = EXCLUDED.reported_at, event_sequence = EXCLUDED.event_sequence,
		        full_recorded_at = NULL`,
		p.TenantID, p.ControllerID, p.ClusterID, p.Capability, p.ReportID, p.ReconcileIntervalSeconds,
		encoded, p.ReportedAt, int64(p.EventSequence)) // #nosec G115 -- an event sequence, bounded above (CWE-190)
	return err
}

// ListKubernetesControllerPosture returns only the authenticated tenant's latest
// controller reports for one closed-set capability. Both the SQL predicate and
// PostgreSQL RLS enforce tenant isolation (AN-1).
func (s *Store) ListKubernetesControllerPosture(ctx context.Context, tenantID, capability string) ([]KubernetesControllerPosture, error) {
	var out []KubernetesControllerPosture
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, controller_id::text, cluster_id, capability,
			        report_id::text, reconcile_complete, failure_code, coalesce(total_resources, 0),
			        reconcile_interval_seconds, resources, reported_at, event_sequence
			   FROM kubernetes_controller_posture
			  WHERE tenant_id = $1 AND capability = $2
			  ORDER BY reported_at DESC, controller_id, cluster_id`, tenantID, capability)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row KubernetesControllerPosture
			var resources []byte
			if err := rows.Scan(&row.TenantID, &row.ControllerID, &row.ClusterID, &row.Capability,
				&row.ReportID, &row.ReconcileComplete, &row.FailureCode, &row.Total,
				&row.ReconcileIntervalSeconds, &resources, &row.ReportedAt, &row.EventSequence); err != nil {
				return err
			}
			if err := json.Unmarshal(resources, &row.Resources); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}
