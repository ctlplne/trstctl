// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The events of the feature.
const (
	EventForestSaved       = "adcs.forest.saved"
	EventForestRemoved     = "adcs.forest.removed"
	EventScheduleSet       = "adcs.forest.schedule_set"
	EventReadAuthorized    = "adcs.forest.read_authorized"
	EventReadQueued        = "adcs.forest.read_queued"
	EventReadPage          = "adcs.forest.read_page"
	EventProgramSaved      = "adcs.program.saved"
	EventProgramRemoved    = "adcs.program.removed"
	EventGroupDecided      = "adcs.program.group_decided"
	EventGroupStarting     = "adcs.program.group_starting"
	EventGroupOutcome      = "adcs.program.group_outcome"
	EventExceptionAccepted = "adcs.program.exception_accepted"
	EventAuthorityRetired  = "adcs.program.authority_retired"
)

// The outcomes of a group.
const (
	OutcomeStarted    = "started"
	OutcomeFailed     = "failed"
	OutcomeRolledBack = "rolled_back"
)

// ForestSaved records a forest and what is read from it.
type ForestSaved struct {
	ForestID     string   `json:"forest_id"`
	Name         string   `json:"name"`
	DNSName      string   `json:"dns_name"`
	SourceID     string   `json:"source_id"`
	RelayAgentID string   `json:"relay_agent_id"`
	CAConfigs    []string `json:"ca_configs"`
}

// ForestRef names a forest.
type ForestRef struct {
	ForestID string `json:"forest_id"`
}

// ScheduleSet records the operator's decision to start or stop recurring reads.
type ScheduleSet struct {
	ForestID string `json:"forest_id"`
	Enabled  bool   `json:"enabled"`
}

// ReadAuthorized authorizes one specific read, never a future schedule.
type ReadAuthorized struct {
	ForestID  string `json:"forest_id"`
	ReadID    string `json:"read_id"`
	Scheduled bool   `json:"scheduled"`
}

// ReadQueued is the original event. Replay old reports without reviving leases.
type ReadQueued struct {
	ForestID string `json:"forest_id"`
	ReadID   string `json:"read_id"`
}

// ReadPage is one page that the forest's relay returned.
type ReadPage struct {
	ForestID string                 `json:"forest_id"`
	Report   relay.ADCSForestReport `json:"report"`
}

// Group moves the certificates of one authority of one forest to a chosen issuer.
type Group struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ForestID     string `json:"forest_id"`
	CAConfig     string `json:"ca_config"`
	IssuerSource string `json:"issuer_source"`
	IssuerID     string `json:"issuer_id"`
	ProfileName  string `json:"profile_name,omitempty"`
	OwnerID      string `json:"owner_id,omitempty"`
	Approver     string `json:"approver"`
	Connector    string `json:"connector,omitempty"`
	HostProfile  string `json:"host_profile,omitempty"`
	ConfirmSites bool   `json:"confirm_found_sites,omitempty"`
	// VerifyAddresses names, for a site that only a scan found, where its
	// listener is checked after the new certificate is installed.
	VerifyAddresses map[string]string `json:"verify_addresses,omitempty"`
	Wave            int               `json:"wave"`
}

// Window is when a wave may start.
type Window struct {
	Wave  int       `json:"wave"`
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`
}

// Plan is the waves and groups of a program.
type Plan struct {
	Groups  []Group  `json:"groups"`
	Windows []Window `json:"windows"`
	// Writers names, for each group, everybody who set how it is moved. None of them
	// approves it alone.
	Writers map[string][]string `json:"writers,omitempty"`
}

// ProgramSaved records a program and its plan.
type ProgramSaved struct {
	ProgramID string `json:"program_id"`
	Name      string `json:"name"`
	Plan      Plan   `json:"plan"`
}

// ProgramRef names a program.
type ProgramRef struct {
	ProgramID string `json:"program_id"`
}

// SiteRef is one site of a group, by the move's own key and the certificate it
// had when the group was approved or started.
type SiteRef struct {
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
}

// GroupDecided records the approver's answer on the sites it was shown.
type GroupDecided struct {
	ProgramID string `json:"program_id"`
	GroupID   string `json:"group_id"`
	Approved  bool   `json:"approved"`
	Reason    string `json:"reason"`
	Digest    string `json:"digest"`
	// Covers names the sites that were shown, compactly (coverOf): one event has to hold a
	// group of any size.
	Covers []byte `json:"covers"`
}

// GroupStarting records the move that a group is about to start, before it
// starts, so that a stop in the middle continues the same move.
type GroupStarting struct {
	ProgramID string    `json:"program_id"`
	GroupID   string    `json:"group_id"`
	MoveID    string    `json:"move_id"`
	Sites     []SiteRef `json:"sites"`
}

// GroupOutcome records what a start or a rollback ended with.
type GroupOutcome struct {
	ProgramID string `json:"program_id"`
	GroupID   string `json:"group_id"`
	MoveID    string `json:"move_id,omitempty"`
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail,omitempty"`
}

// ExceptionAccepted records a certificate that will be left at the old authority.
type ExceptionAccepted struct {
	ProgramID string `json:"program_id"`
	ForestID  string `json:"forest_id"`
	CAConfig  string `json:"ca_config"`
	Serial    string `json:"serial"`
	Reason    string `json:"reason"`
}

// Criterion is one condition for retiring an authority.
type Criterion struct {
	Name string `json:"name"`
	Met  bool   `json:"met"`
	// Detail says what is true now; Step says what a person has to do.
	Detail string `json:"detail"`
	Step   string `json:"step,omitempty"`
}

// AuthorityRetired records that an old authority met every criterion.
type AuthorityRetired struct {
	ProgramID     string      `json:"program_id"`
	ForestID      string      `json:"forest_id"`
	CAConfig      string      `json:"ca_config"`
	LastRequestID int         `json:"last_request_id"`
	Criteria      []Criterion `json:"criteria"`
}

var projectedTables = []string{"adcs_forest_read_pages", "adcs_forests", "adcs_forest_certs", "adcs_forest_trusts", "adcs_programs", "adcs_groups",
	"adcs_exceptions", "adcs_retirements"}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

// Projection builds the read model from the events. Every step may be applied
// twice: the writer applies an event at once and the event tail applies it again.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "adcsforests" }

// Reset clears the read model before a full replay.
func (p *Projection) Reset(ctx context.Context) error {
	tx, err := p.store.SystemPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := p.ResetTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResetTx clears the read model inside a rebuild.
func (p *Projection) ResetTx(ctx context.Context, tx pgx.Tx) error {
	for _, table := range projectedTables {
		//trstctl:system-query — cross-tenant by design: a full rebuild refills every tenant's rows.
		if _, err := tx.Exec(ctx, `DELETE FROM `+table); err != nil {
			return err
		}
	}
	return nil
}

func mine(eventType string) bool {
	switch eventType {
	case EventForestSaved, EventForestRemoved, EventScheduleSet, EventReadAuthorized, EventReadQueued, EventReadPage, EventProgramSaved, EventProgramRemoved,
		EventGroupDecided, EventGroupStarting, EventGroupOutcome, EventExceptionAccepted, EventAuthorityRetired:
		return true
	}
	return false
}

// Apply projects one event in its own tenant transaction.
func (p *Projection) Apply(ctx context.Context, ev eventspec.Event) error {
	if !mine(ev.Type) && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	return p.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error { return p.ApplyTx(ctx, tx, ev) })
}

// ProjectsTenantLifecycle joins an organization's erasure to the Core's transaction.
func (p *Projection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx erases the same rows when the history is read again.
func (p *Projection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	return p.ApplyTx(ctx, tx, ev)
}

func decode[T any](ev eventspec.Event) (T, error) {
	var out T
	if err := json.Unmarshal(ev.Data, &out); err != nil {
		return out, fmt.Errorf("adcsforests: decode %s: %w", ev.Type, err)
	}
	return out, nil
}

// ApplyTx projects one event inside the caller's transaction.
func (p *Projection) ApplyTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	if ev.Type == projections.EventTenantOffboarded {
		if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
			return err
		}
		for _, table := range projectedTables {
			if _, err := tx.Exec(ctx, `DELETE FROM public.`+table+` WHERE tenant_id = $1`, ev.TenantID); err != nil {
				return err
			}
		}
		return nil
	}
	if !mine(ev.Type) {
		return nil
	}
	if ev.Sequence == 0 || ev.Sequence > math.MaxInt64 {
		return fmt.Errorf("adcsforests: %s has no sequence", ev.Type)
	}
	seq := int64(ev.Sequence) // #nosec G115 -- bounded by MaxInt64 above.
	if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
		return err
	}
	exec := func(query string, args ...any) error {
		_, err := tx.Exec(ctx, query, append([]any{ev.TenantID}, args...)...)
		return err
	}
	at, by := ev.Time.UTC(), ""
	if ev.Actor != nil {
		by = ev.Actor.Subject
	}
	switch ev.Type {
	case EventForestSaved:
		f, err := decode[ForestSaved](ev)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO adcs_forests (tenant_id, forest_id, name, dns_name, source_id, relay_agent_id, ca_configs, created_at, event_sequence)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
			f.ForestID, f.Name, f.DNSName, f.SourceID, f.RelayAgentID, f.CAConfigs, at, seq)
	case EventForestRemoved:
		f, err := decode[ForestRef](ev)
		if err != nil {
			return err
		}
		if err := recallRead(ctx, tx, ev.TenantID, f.ForestID, seq, at, false); err != nil {
			return err
		}
		if err := exec(`UPDATE adcs_forests SET removed_at = $3, read_id = NULL, schedule_enabled = false, event_sequence = $4,
            read_trusts=NULL, read_trusts_at=NULL, read_trust_error=''
            WHERE tenant_id = $1 AND forest_id = $2 AND removed_at IS NULL AND event_sequence < $4`,
			f.ForestID, at, seq); err != nil {
			return err
		}
		for _, table := range []string{"adcs_forest_read_pages", "adcs_forest_certs", "adcs_forest_trusts"} {
			if err := exec(`DELETE FROM `+table+` WHERE tenant_id = $1 AND forest_id = $2`, f.ForestID); err != nil {
				return err
			}
		}
		return nil
	case EventScheduleSet:
		f, err := decode[ScheduleSet](ev)
		if err != nil {
			return err
		}
		if !f.Enabled {
			if err := recallRead(ctx, tx, ev.TenantID, f.ForestID, seq, at, true); err != nil {
				return err
			}
		}
		if err := exec(`UPDATE adcs_forests SET schedule_enabled = $3, event_sequence = $4,
            read_id = CASE WHEN NOT $3 AND read_mode = 'scheduled' THEN NULL ELSE read_id END
            WHERE tenant_id = $1 AND forest_id = $2 AND removed_at IS NULL AND event_sequence < $4`, f.ForestID, f.Enabled, seq); err != nil {
			return err
		}
		return discardStalePages(ctx, tx, ev.TenantID, f.ForestID, seq)
	case EventReadAuthorized:
		q, err := decode[ReadAuthorized](ev)
		if err != nil {
			return err
		}
		if err := recallRead(ctx, tx, ev.TenantID, q.ForestID, seq, at, false); err != nil {
			return err
		}
		if err := exec(`UPDATE adcs_forests SET read_id = $3, read_requested_at = $4, event_sequence = $5,
            read_page = 0, read_mode = CASE WHEN $6 THEN 'scheduled' ELSE 'manual' END
            WHERE tenant_id = $1 AND forest_id = $2 AND removed_at IS NULL AND event_sequence < $5
              AND (NOT $6 OR schedule_enabled)`, q.ForestID, q.ReadID, at, seq, q.Scheduled); err != nil {
			return err
		}
		return discardStalePages(ctx, tx, ev.TenantID, q.ForestID, seq)
	case EventReadQueued:
		q, err := decode[ReadQueued](ev)
		if err != nil {
			return err
		}
		if err := exec(`UPDATE adcs_forests SET read_id = $3, read_requested_at = $4, event_sequence = $5, read_mode = 'legacy', read_page = 0
			WHERE tenant_id = $1 AND forest_id = $2 AND removed_at IS NULL AND event_sequence < $5`, q.ForestID, q.ReadID, at, seq); err != nil {
			return err
		}
		return discardStalePages(ctx, tx, ev.TenantID, q.ForestID, seq)
	case EventReadPage:
		return p.applyPage(ctx, tx, ev, seq)
	case EventProgramSaved:
		s, err := decode[ProgramSaved](ev)
		if err != nil {
			return err
		}
		plan, err := json.Marshal(s.Plan)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO adcs_programs (tenant_id, program_id, name, plan, created_by, created_at, event_sequence)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, program_id) DO UPDATE SET name = EXCLUDED.name, plan = EXCLUDED.plan, event_sequence = EXCLUDED.event_sequence
			WHERE adcs_programs.event_sequence < EXCLUDED.event_sequence`, s.ProgramID, s.Name, plan, by, at, seq)
	case EventProgramRemoved:
		r, err := decode[ProgramRef](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE adcs_programs SET removed_at = $3 WHERE tenant_id = $1 AND program_id = $2 AND removed_at IS NULL`, r.ProgramID, at)
	case EventGroupDecided:
		d, err := decode[GroupDecided](ev)
		if err != nil {
			return err
		}
		sites, err := json.Marshal(d.Covers)
		if err != nil {
			return err
		}
		decision := "refused"
		if d.Approved {
			decision = "approved"
		}
		return exec(`INSERT INTO adcs_groups (tenant_id, program_id, group_id, decision, decided_by, decided_at, reason, plan_digest, approved, event_sequence)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant_id, program_id, group_id) DO UPDATE SET decision = EXCLUDED.decision, decided_by = EXCLUDED.decided_by,
				decided_at = EXCLUDED.decided_at, reason = EXCLUDED.reason, plan_digest = EXCLUDED.plan_digest,
				approved = EXCLUDED.approved, event_sequence = EXCLUDED.event_sequence
			WHERE adcs_groups.event_sequence < EXCLUDED.event_sequence`,
			d.ProgramID, d.GroupID, decision, by, at, d.Reason, d.Digest, sites, seq)
	case EventGroupStarting:
		s, err := decode[GroupStarting](ev)
		if err != nil {
			return err
		}
		move, err := json.Marshal([]GroupMove{{ID: s.MoveID, Sites: nonNil(s.Sites), StartedBy: by, StartedAt: at}})
		if err != nil {
			return err
		}
		return exec(`UPDATE adcs_groups SET moves = moves || $4::jsonb, started_by = $5, started_at = $6, outcome = '', detail = '', event_sequence = $7
			WHERE tenant_id = $1 AND program_id = $2 AND group_id = $3 AND event_sequence < $7
			  AND NOT moves @> jsonb_build_array(jsonb_build_object('id', $8::text))`,
			s.ProgramID, s.GroupID, move, by, at, seq, s.MoveID)
	case EventGroupOutcome:
		o, err := decode[GroupOutcome](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE adcs_groups SET outcome = $4, detail = $5, event_sequence = $6,
				moves = CASE WHEN $4 = 'rolled_back' THEN (SELECT coalesce(jsonb_agg(CASE WHEN m->>'id' = $7 THEN m || '{"rolled_back": true}' ELSE m END), '[]'::jsonb)
					FROM jsonb_array_elements(moves) m) ELSE moves END
			WHERE tenant_id = $1 AND program_id = $2 AND group_id = $3 AND event_sequence < $6`,
			o.ProgramID, o.GroupID, o.Outcome, o.Detail, seq, o.MoveID)
	case EventExceptionAccepted:
		x, err := decode[ExceptionAccepted](ev)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO adcs_exceptions (tenant_id, program_id, forest_id, ca_config, serial, reason, accepted_by, accepted_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`, x.ProgramID, x.ForestID, x.CAConfig, x.Serial, x.Reason, by, at)
	default: // EventAuthorityRetired
		r, err := decode[AuthorityRetired](ev)
		if err != nil {
			return err
		}
		criteria, err := json.Marshal(nonNil(r.Criteria))
		if err != nil {
			return err
		}
		// The existing v1 event carries the decision's criteria. Only a
		// decision that explicitly checked the inventory can save a baseline.
		// An old event must remain limited even on a full replay. The forest
		// lock held by Retire keeps the published read fixed during capture.
		capture := slices.ContainsFunc(r.Criteria, func(c Criterion) bool {
			return c.Name == inventoryBaseline && c.Met
		})
		return exec(`INSERT INTO adcs_retirements
			(tenant_id,program_id,forest_id,ca_config,retired_by,retired_at,last_request_id,criteria,baseline_request_ids)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CASE WHEN $9 AND EXISTS (
				SELECT 1 FROM adcs_forests WHERE tenant_id=$1 AND forest_id=$3 AND $4=ANY(ca_configs)
				  AND event_sequence<$10 AND removed_at IS NULL AND ok_at IS NOT NULL
				  AND read_id IS NULL AND read_page=0 AND rows_rejected=0 AND last_error=''
			) THEN ARRAY(
				SELECT request_id FROM adcs_forest_certs
				WHERE tenant_id=$1 AND forest_id=$3 AND ca_config=$4 ORDER BY request_id
			) END) ON CONFLICT DO NOTHING`,
			r.ProgramID, r.ForestID, r.CAConfig, by, at, r.LastRequestID, criteria, capture, seq)
	}
}

// record appends one event and projects it, with whatever also has to happen,
// in one tenant transaction. A non-empty name makes a repeated call the same
// event.
func record(ctx context.Context, st *store.Store, log *events.Log, tenantID, name, eventType string, payload any,
	also func(context.Context, pgx.Tx) error) error {
	return recordChecked(ctx, st, log, tenantID, name, eventType, payload, nil, also)
}

// recordChecked holds the forest lock from the last authorization check
// through event publication, projection and any outbox work.
func recordChecked(ctx context.Context, st *store.Store, log *events.Log, tenantID, name, eventType string, payload any,
	check, also func(context.Context, pgx.Tx) error) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	id := ""
	if name != "" {
		id = uuid.NewSHA1(idSpace, []byte(tenantID+"\x00"+eventType+"\x00"+name)).String()
	}
	projection := NewProjection(st)
	return st.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if check != nil {
			if err := check(ctx, tx); err != nil {
				return err
			}
		}
		ev, err := log.Append(ctx, events.Event{ID: id, Type: eventType, TenantID: tenantID, Data: data})
		if err != nil {
			return err
		}
		if err := projection.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if also == nil {
			return nil
		}
		return also(ctx, tx)
	})
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}
