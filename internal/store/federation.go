// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// FederationCheckpoint reads the source-cluster sequence watermark for peerID.
// It is a system, RLS-bypassing read because the cursor is over the peer's global
// JetStream sequence, not tenant data.
func (s *Store) FederationCheckpoint(ctx context.Context, peerID string) (uint64, error) {
	if peerID == "" {
		return 0, fmt.Errorf("store: federation peer id is required")
	}
	var seq int64
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: federation peer checkpoints are deployment-wide system watermarks over a peer's global event sequence, while imported events still carry tenant_id and project under RLS.
		`SELECT source_seq FROM federation_peer_checkpoints WHERE peer_id = $1`, peerID).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("store: read federation checkpoint for peer %q: %w", peerID, err)
	}
	if seq < 0 {
		seq = 0
	}
	return uint64(seq), nil
}

// EnsureFederationCheckpoint creates the peer cursor row at zero if it does not
// already exist. Keeping the create separate from reads makes missing migrations
// and invalid peer ids fail visibly.
func (s *Store) EnsureFederationCheckpoint(ctx context.Context, peerID string) error {
	if peerID == "" {
		return fmt.Errorf("store: federation peer id is required")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this initializes only the system cursor row for a peer event stream, not tenant read state; event payloads remain tenant-scoped.
		`INSERT INTO federation_peer_checkpoints (peer_id, source_seq)
		 VALUES ($1, 0)
		 ON CONFLICT (peer_id) DO NOTHING`, peerID)
	if err != nil {
		return fmt.Errorf("store: ensure federation checkpoint for peer %q: %w", peerID, err)
	}
	return nil
}

// AdvanceFederationCheckpoint moves peerID's imported source-sequence watermark
// forward after the event has been appended to the local log and projected.
func (s *Store) AdvanceFederationCheckpoint(ctx context.Context, peerID string, seq uint64) error {
	if peerID == "" {
		return fmt.Errorf("store: federation peer id is required")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this advances a deployment-wide federation import watermark; tenant isolation is enforced when the imported event is projected.
		`UPDATE federation_peer_checkpoints
		    SET source_seq = GREATEST(source_seq, $2), updated_at = now()
		  WHERE peer_id = $1`, peerID, int64(seq)) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	if err != nil {
		return fmt.Errorf("store: advance federation checkpoint for peer %q: %w", peerID, err)
	}
	return nil
}

// FederationTenantHold is one source tenant whose events a peer import is
// passing over (C0428). ResumeSeq is the peer's sequence the tenant's import
// continues from once its events can be read; nothing of that tenant at or
// after it is on this cluster.
type FederationTenantHold struct {
	PeerID    string    `json:"-"`
	TenantID  string    `json:"-"`
	ResumeSeq uint64    `json:"resume_seq"`
	Cause     string    `json:"cause"`
	HeldAt    time.Time `json:"held_at"`
}

// FederationTenantHolds lists peerID's held tenants, ordered by tenant.
func (s *Store) FederationTenantHolds(ctx context.Context, peerID string) ([]FederationTenantHold, error) {
	if peerID == "" {
		return nil, fmt.Errorf("store: federation peer id is required")
	}
	var raw []byte
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the holds qualify the deployment-wide peer cursor; they name source tenants whose events were NOT imported and carry no tenant data.
		`SELECT tenant_holds FROM federation_peer_checkpoints WHERE peer_id = $1`, peerID).Scan(&raw)
	if err != nil {
		return nil, fmt.Errorf("store: read federation tenant holds for peer %q: %w", peerID, err)
	}
	byTenant := map[string]FederationTenantHold{}
	if err := json.Unmarshal(raw, &byTenant); err != nil {
		return nil, fmt.Errorf("store: decode federation tenant holds for peer %q: %w", peerID, err)
	}
	out := make([]FederationTenantHold, 0, len(byTenant))
	for tenantID, hold := range byTenant {
		hold.PeerID, hold.TenantID = peerID, tenantID
		out = append(out, hold)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TenantID < out[j].TenantID })
	return out, nil
}

// HoldFederationTenant records that peerID's import passes over tenantID from
// resumeSeq on. A tenant already held keeps its first hold: the earliest
// unread event is where its import must resume.
func (s *Store) HoldFederationTenant(ctx context.Context, peerID, tenantID string, resumeSeq uint64, cause string) error {
	if peerID == "" || tenantID == "" || resumeSeq == 0 {
		return fmt.Errorf("store: federation hold needs a peer, a tenant and a source sequence")
	}
	tag, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this marks a source tenant as not imported on the deployment-wide peer cursor row; no tenant read state is touched.
		`UPDATE federation_peer_checkpoints
		    SET tenant_holds = CASE WHEN jsonb_exists(tenant_holds, $2) THEN tenant_holds
		        ELSE tenant_holds || jsonb_build_object($2::text,
		             jsonb_build_object('resume_seq', $3::bigint, 'cause', $4::text, 'held_at', now())) END,
		        updated_at = now()
		  WHERE peer_id = $1`, peerID, tenantID, int64(resumeSeq), cause) // #nosec G115 -- event sequence fits int64 by construction; the stored value is a JSON number read back as uint64 (CWE-190)
	if err != nil {
		return fmt.Errorf("store: hold federation tenant for peer %q: %w", peerID, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("store: federation peer %q has no checkpoint row to hold a tenant on", peerID)
	}
	return nil
}

// AdvanceFederationTenantHold moves a held tenant's resume point forward
// after one of its events was imported during catch-up.
func (s *Store) AdvanceFederationTenantHold(ctx context.Context, peerID, tenantID string, resumeSeq uint64) error {
	if peerID == "" || tenantID == "" {
		return fmt.Errorf("store: federation hold needs a peer and a tenant")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this moves a held source tenant's resume point on the deployment-wide peer cursor row.
		`UPDATE federation_peer_checkpoints
		    SET tenant_holds = jsonb_set(tenant_holds, ARRAY[$2::text, 'resume_seq'],
		        to_jsonb(GREATEST((tenant_holds #>> ARRAY[$2::text, 'resume_seq'])::bigint, $3::bigint))),
		        updated_at = now()
		  WHERE peer_id = $1 AND jsonb_exists(tenant_holds, $2)`, peerID, tenantID, int64(resumeSeq)) // #nosec G115 -- event sequence fits int64 by construction (CWE-190)
	if err != nil {
		return fmt.Errorf("store: advance federation tenant hold for peer %q: %w", peerID, err)
	}
	return nil
}

// ReleaseFederationTenantHold removes a hold once the tenant's passed-over
// events have all been imported.
func (s *Store) ReleaseFederationTenantHold(ctx context.Context, peerID, tenantID string) error {
	if peerID == "" || tenantID == "" {
		return fmt.Errorf("store: federation hold needs a peer and a tenant")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this clears a held source tenant from the deployment-wide peer cursor row.
		`UPDATE federation_peer_checkpoints
		    SET tenant_holds = tenant_holds - $2::text, updated_at = now()
		  WHERE peer_id = $1`, peerID, tenantID)
	if err != nil {
		return fmt.Errorf("store: release federation tenant hold for peer %q: %w", peerID, err)
	}
	return nil
}
