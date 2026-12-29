// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/server"
)

// Checkpoints keeps the peer cursors in the core's database. The table and its
// migration are core's, so that a build without this package still backs up and
// restores them.
type Checkpoints struct {
	server.FederationCheckpointStore
	pool *pgxpool.Pool
}

// NewCheckpoints keeps cursors through core's system pool.
func NewCheckpoints(core server.FederationCheckpointStore) *Checkpoints {
	return &Checkpoints{FederationCheckpointStore: core, pool: core.SystemPool()}
}

// FederationCheckpoint reads the source-cluster sequence watermark for peerID.
// It is a system, RLS-bypassing read because the cursor is over the peer's global
// JetStream sequence, not tenant data.
func (s *Checkpoints) FederationCheckpoint(ctx context.Context, peerID string) (uint64, error) {
	if peerID == "" {
		return 0, fmt.Errorf("federation: federation peer id is required")
	}
	var seq int64
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: federation peer checkpoints are deployment-wide system watermarks over a peer's global event sequence, while imported events still carry tenant_id and project under RLS.
		`SELECT source_seq FROM federation_peer_checkpoints WHERE peer_id = $1`, peerID).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("federation: read checkpoint for peer %q: %w", peerID, err)
	}
	if seq < 0 {
		seq = 0
	}
	return uint64(seq), nil
}

// FederationCheckpointMoved is when peerID's row last changed: when a record was
// last taken from the peer or an organization was held.
func (s *Checkpoints) FederationCheckpointMoved(ctx context.Context, peerID string) (time.Time, error) {
	var moved time.Time
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the time of the deployment-wide peer cursor, no tenant data.
		`SELECT updated_at FROM federation_peer_checkpoints WHERE peer_id = $1`, peerID).Scan(&moved)
	if err != nil {
		return time.Time{}, fmt.Errorf("federation: read checkpoint time for peer %q: %w", peerID, err)
	}
	return moved, nil
}

// EnsureFederationCheckpoint creates the peer cursor row at zero if it does not
// already exist. Keeping the create separate from reads makes missing migrations
// and invalid peer ids fail visibly.
func (s *Checkpoints) EnsureFederationCheckpoint(ctx context.Context, peerID string) error {
	if peerID == "" {
		return fmt.Errorf("federation: federation peer id is required")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this initializes only the system cursor row for a peer event stream, not tenant read state; event payloads remain tenant-scoped.
		`INSERT INTO federation_peer_checkpoints (peer_id, source_seq)
		 VALUES ($1, 0)
		 ON CONFLICT (peer_id) DO NOTHING`, peerID)
	if err != nil {
		return fmt.Errorf("federation: ensure checkpoint for peer %q: %w", peerID, err)
	}
	return nil
}

// AdvanceFederationCheckpoint moves peerID's imported source-sequence watermark
// forward after the event has been appended to the local log and projected.
func (s *Checkpoints) AdvanceFederationCheckpoint(ctx context.Context, peerID string, seq uint64) error {
	if peerID == "" {
		return fmt.Errorf("federation: federation peer id is required")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this advances a deployment-wide federation import watermark; tenant isolation is enforced when the imported event is projected.
		`UPDATE federation_peer_checkpoints
		    SET source_seq = GREATEST(source_seq, $2), updated_at = now()
		  WHERE peer_id = $1`, peerID, int64(seq)) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	if err != nil {
		return fmt.Errorf("federation: advance checkpoint for peer %q: %w", peerID, err)
	}
	return nil
}

// TenantHold is one source tenant whose events a peer import is
// passing over (C0428). ResumeSeq is the peer's sequence the tenant's import
// continues from once its events can be read; nothing of that tenant at or
// after it is on this cluster.
type TenantHold struct {
	PeerID    string    `json:"-"`
	TenantID  string    `json:"-"`
	ResumeSeq uint64    `json:"resume_seq"`
	Cause     string    `json:"cause"`
	HeldAt    time.Time `json:"held_at"`
}

// FederationTenantHolds lists peerID's held tenants, ordered by tenant.
func (s *Checkpoints) FederationTenantHolds(ctx context.Context, peerID string) ([]TenantHold, error) {
	if peerID == "" {
		return nil, fmt.Errorf("federation: federation peer id is required")
	}
	var raw []byte
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the holds qualify the deployment-wide peer cursor; they name source tenants whose events were NOT imported and carry no tenant data.
		`SELECT tenant_holds FROM federation_peer_checkpoints WHERE peer_id = $1`, peerID).Scan(&raw)
	if err != nil {
		return nil, fmt.Errorf("federation: read tenant holds for peer %q: %w", peerID, err)
	}
	byTenant := map[string]TenantHold{}
	if err := json.Unmarshal(raw, &byTenant); err != nil {
		return nil, fmt.Errorf("federation: decode federation tenant holds for peer %q: %w", peerID, err)
	}
	out := make([]TenantHold, 0, len(byTenant))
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
func (s *Checkpoints) HoldFederationTenant(ctx context.Context, peerID, tenantID string, resumeSeq uint64, cause string) error {
	if peerID == "" || tenantID == "" || resumeSeq == 0 {
		return fmt.Errorf("federation: federation hold needs a peer, a tenant and a source sequence")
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
		return fmt.Errorf("federation: hold federation tenant for peer %q: %w", peerID, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("federation: federation peer %q has no checkpoint row to hold a tenant on", peerID)
	}
	return nil
}

// AdvanceFederationTenantHold moves a held tenant's resume point forward
// after one of its events was imported during catch-up.
func (s *Checkpoints) AdvanceFederationTenantHold(ctx context.Context, peerID, tenantID string, resumeSeq uint64) error {
	if peerID == "" || tenantID == "" {
		return fmt.Errorf("federation: federation hold needs a peer and a tenant")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this moves a held source tenant's resume point on the deployment-wide peer cursor row.
		`UPDATE federation_peer_checkpoints
		    SET tenant_holds = jsonb_set(tenant_holds, ARRAY[$2::text, 'resume_seq'],
		        to_jsonb(GREATEST((tenant_holds #>> ARRAY[$2::text, 'resume_seq'])::bigint, $3::bigint))),
		        updated_at = now()
		  WHERE peer_id = $1 AND jsonb_exists(tenant_holds, $2)`, peerID, tenantID, int64(resumeSeq)) // #nosec G115 -- event sequence fits int64 by construction (CWE-190)
	if err != nil {
		return fmt.Errorf("federation: advance tenant hold for peer %q: %w", peerID, err)
	}
	return nil
}

// ReleaseFederationTenantHold removes a hold once the tenant's passed-over
// events have all been imported.
func (s *Checkpoints) ReleaseFederationTenantHold(ctx context.Context, peerID, tenantID string) error {
	if peerID == "" || tenantID == "" {
		return fmt.Errorf("federation: federation hold needs a peer and a tenant")
	}
	_, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: this clears a held source tenant from the deployment-wide peer cursor row.
		`UPDATE federation_peer_checkpoints
		    SET tenant_holds = tenant_holds - $2::text, updated_at = now()
		  WHERE peer_id = $1`, peerID, tenantID)
	if err != nil {
		return fmt.Errorf("federation: release federation tenant hold for peer %q: %w", peerID, err)
	}
	return nil
}
