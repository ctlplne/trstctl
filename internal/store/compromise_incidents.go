// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Kinds of credential that an incident covers.
const (
	CoveredCertificate      = "certificate"       // Ref is the certificate's fingerprint.
	CoveredAuthority        = "authority"         // Ref is the CA authority's ID.
	CoveredAgentCertificate = "agent_certificate" // Ref is the serial or fingerprint.
	CoveredSSHCertificate   = "ssh_certificate"   // Ref is the serial or key ID.
	CoveredSigningKey       = "signing_key"       // Ref is the key ID.
)

// CoveredCredential names one credential of an incident, never its content.
type CoveredCredential struct {
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	AgentID string `json:"agent_id,omitempty"`
}

// LeftOpen counts one kind of task that was still open when a person closed an incident.
type LeftOpen struct {
	Task  string `json:"task"`
	Count int    `json:"count"`
}

// CompromiseIncident is one act of compromise, from its declaration to its closing note.
type CompromiseIncident struct {
	ID, Source, Reason, Title, DeclaredBy, ClosedBy, CloseNote string
	DeclaredAt, LastActAt                                      time.Time
	ClosedAt                                                   *time.Time
	Covers                                                     []CoveredCredential
	LeftOpen                                                   []LeftOpen
}

// compromiseIncidentJoinSQL finds the open incident that a revocation belongs to: the one a
// person opened, or one of the same reason whose last revocation was within the gap that ends
// an act. A CA is replaced over hours, so its revocations stay in one incident until a person
// closes it.
const compromiseIncidentJoinSQL = `SELECT id FROM compromise_incidents
	 WHERE tenant_id = $1 AND closed_at IS NULL
	   AND (source = 'manual' OR (reason = $2 AND ($2 = 'cACompromise' OR $3::timestamptz - last_act_at <= ` + compromiseActGapSQL + `)))
	 ORDER BY (source = 'manual') DESC, declared_at DESC, id LIMIT 1 FOR UPDATE`

// StartIncidentTrackingTx keeps from which event on a revocation for compromise opens an incident.
func (s *Store) StartIncidentTrackingTx(ctx context.Context, tx pgx.Tx, tenantID string, sequence uint64) error {
	if sequence == 0 || sequence > math.MaxInt64 {
		return fmt.Errorf("store: incident tracking sequence %d is out of range", sequence)
	}
	_, err := tx.Exec(ctx, `UPDATE tenants SET incidents_since = $2 WHERE tenant_id = $1 AND incidents_since IS NULL`,
		tenantID, int64(sequence)) // #nosec G115 -- bounded above (CWE-190)
	return err
}

func (s *Store) incidentsTrackedTx(ctx context.Context, tx pgx.Tx, tenantID string, sequence uint64) (bool, error) {
	var tracked bool
	err := tx.QueryRow(ctx, `SELECT coalesce(incidents_since < $2, false) FROM tenants WHERE tenant_id = $1`,
		tenantID, int64(sequence)).Scan(&tracked) // #nosec G115 -- bounded by the caller (CWE-190)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return tracked, err
}

// UntrackedTenant is a tenant for which no event says yet that its revocations for compromise
// open incidents. RegisteredAt tells one registration of the same ID from the next.
type UntrackedTenant struct {
	ID           string
	RegisteredAt int64
}

// TenantsWithoutIncidentTracking lists those tenants.
func (s *Store) TenantsWithoutIncidentTracking(ctx context.Context) ([]UntrackedTenant, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep asks only for tenant IDs without the marker, then records it for each through its own events
		`SELECT tenant_id::text, event_seq FROM tenants WHERE incidents_since IS NULL ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[UntrackedTenant])
}

// ApplyCompromiseRevocationTx adds revoked credentials to the open incident of their act, or
// opens one with the event's ID. A replay changes nothing. It never reads what the incident
// covers already: an act may take back tens of thousands, one event each.
func (s *Store) ApplyCompromiseRevocationTx(ctx context.Context, tx pgx.Tx, tenantID string, act CompromiseIncident, sequence uint64) error {
	if sequence == 0 || sequence > math.MaxInt64 {
		return fmt.Errorf("store: compromise event sequence %d is out of range", sequence)
	}
	if tracked, err := s.incidentsTrackedTx(ctx, tx, tenantID, sequence); err != nil || !tracked {
		return err
	}
	var id string
	err := tx.QueryRow(ctx, compromiseIncidentJoinSQL, tenantID, act.Reason, act.DeclaredAt.UTC()).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.insertCompromiseIncidentTx(ctx, tx, tenantID, act, sequence)
	}
	if err != nil {
		return err
	}
	added, err := s.coverTx(ctx, tx, tenantID, id, act.Covers, sequence)
	if err != nil || added == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE compromise_incidents SET last_act_at = greatest(last_act_at, $3)
		 WHERE tenant_id = $1 AND id = $2`, tenantID, id, act.DeclaredAt.UTC())
	return err
}

// coverTx records what an incident covers and returns how much of it was new.
func (s *Store) coverTx(ctx context.Context, tx pgx.Tx, tenantID, incidentID string, covers []CoveredCredential, sequence uint64) (int64, error) {
	kinds, refs, agents := make([]string, 0, len(covers)), make([]string, 0, len(covers)), make([]string, 0, len(covers))
	for _, c := range covers {
		if c.Ref != "" {
			kinds, refs, agents = append(kinds, c.Kind), append(refs, c.Ref), append(agents, c.AgentID)
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO compromise_incident_covers (tenant_id, incident_id, kind, ref, agent_id, event_sequence)
		SELECT $1, $2, c.kind, c.ref, c.agent, $6 FROM unnest($3::text[], $4::text[], $5::text[]) AS c(kind, ref, agent)
		ON CONFLICT (tenant_id, incident_id, kind, ref, agent_id) DO NOTHING`,
		tenantID, incidentID, kinds, refs, agents, int64(sequence)) // #nosec G115 -- bounded by the caller (CWE-190)
	return tag.RowsAffected(), err
}

// ApplyIncidentDeclaredTx projects an incident that a person opened.
func (s *Store) ApplyIncidentDeclaredTx(ctx context.Context, tx pgx.Tx, tenantID string, incident CompromiseIncident, sequence uint64) error {
	if sequence == 0 || sequence > math.MaxInt64 {
		return fmt.Errorf("store: compromise event sequence %d is out of range", sequence)
	}
	return s.insertCompromiseIncidentTx(ctx, tx, tenantID, incident, sequence)
}

func (s *Store) insertCompromiseIncidentTx(ctx context.Context, tx pgx.Tx, tenantID string, in CompromiseIncident, sequence uint64) error {
	if _, err := tx.Exec(ctx, `INSERT INTO compromise_incidents (tenant_id, id, source, reason, title, declared_at, declared_by, last_act_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $6, $8) ON CONFLICT (tenant_id, id) DO NOTHING`,
		tenantID, in.ID, in.Source, in.Reason, in.Title, in.DeclaredAt.UTC(), in.DeclaredBy, int64(sequence)); err != nil { // #nosec G115 -- bounded by the caller (CWE-190)
		return err
	}
	_, err := s.coverTx(ctx, tx, tenantID, in.ID, in.Covers, sequence)
	return err
}

// ApplyIncidentDeclarationClosedTx records who closed an incident, why, and what was left.
func (s *Store) ApplyIncidentDeclarationClosedTx(ctx context.Context, tx pgx.Tx, tenantID, id, closedBy, note string, left []LeftOpen, at time.Time) error {
	encoded, err := json.Marshal(append([]LeftOpen{}, left...))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE compromise_incidents SET closed_at = $3, closed_by = $4, close_note = $5, left_open = $6
		 WHERE tenant_id = $1 AND id = $2 AND closed_at IS NULL`, tenantID, id, at.UTC(), closedBy, note, encoded)
	return err
}

const compromiseIncidentColumns = `id, source, reason, title, declared_at, declared_by, last_act_at, closed_at, closed_by, close_note, left_open`

func scanCompromiseIncident(row pgx.CollectableRow) (CompromiseIncident, error) {
	var c CompromiseIncident
	var left []byte
	if err := row.Scan(&c.ID, &c.Source, &c.Reason, &c.Title, &c.DeclaredAt, &c.DeclaredBy, &c.LastActAt,
		&c.ClosedAt, &c.ClosedBy, &c.CloseNote, &left); err != nil {
		return c, err
	}
	return c, json.Unmarshal(left, &c.LeftOpen)
}

// readCoversTx fills in what the incidents cover, in the order in which it was revoked.
func readCoversTx(ctx context.Context, tx pgx.Tx, tenantID string, incidents []CompromiseIncident) error {
	at := make(map[string]int, len(incidents))
	ids := make([]string, len(incidents))
	for i, incident := range incidents {
		at[incident.ID], ids[i] = i, incident.ID
	}
	rows, err := tx.Query(ctx, `SELECT incident_id, kind, ref, agent_id FROM compromise_incident_covers
		 WHERE tenant_id = $1 AND incident_id = ANY($2) ORDER BY event_sequence, kind, ref, agent_id`, tenantID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c CoveredCredential
		if err := rows.Scan(&id, &c.Kind, &c.Ref, &c.AgentID); err != nil {
			return err
		}
		incidents[at[id]].Covers = append(incidents[at[id]].Covers, c)
	}
	return rows.Err()
}

// ListCompromiseIncidents lists incidents, open ones first and then the newest. state is
// "open", "closed" or empty for both.
func (s *Store) ListCompromiseIncidents(ctx context.Context, tenantID, state string, limit int) ([]CompromiseIncident, error) {
	var out []CompromiseIncident
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+compromiseIncidentColumns+` FROM compromise_incidents
			 WHERE tenant_id = $1 AND ($2 = '' OR ($2 = 'open') = (closed_at IS NULL))
			 ORDER BY (closed_at IS NULL) DESC, declared_at DESC, id LIMIT $3`, tenantID, state, limit)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectRows(rows, scanCompromiseIncident); err != nil {
			return err
		}
		return readCoversTx(ctx, tx, tenantID, out)
	})
	return out, err
}

// GetCompromiseIncident reads one incident.
func (s *Store) GetCompromiseIncident(ctx context.Context, tenantID, id string) (CompromiseIncident, error) {
	var out CompromiseIncident
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+compromiseIncidentColumns+` FROM compromise_incidents WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err != nil {
			return err
		}
		one := make([]CompromiseIncident, 1)
		if one[0], err = pgx.CollectExactlyOneRow(rows, scanCompromiseIncident); err != nil {
			return err
		}
		err = readCoversTx(ctx, tx, tenantID, one)
		out = one[0]
		return err
	})
	return out, err
}

// CoveredRefs returns the refs of one kind.
func (c CompromiseIncident) CoveredRefs(kind string) []string {
	var out []string
	for _, covered := range c.Covers {
		if covered.Kind == kind {
			out = append(out, covered.Ref)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
