// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The events of the feature. Each carries the whole record as it is afterwards,
// so that applying an event twice changes nothing.
const (
	EventReleaseDrafted   = "policy_fleet.release.drafted"
	EventReleasePublished = "policy_fleet.release.published"
	EventSiteEnrolled     = "policy_fleet.site.enrolled"
	EventSiteRemoved      = "policy_fleet.site.removed"
	EventSiteAsked        = "policy_fleet.site.asked"
	EventSiteReported     = "policy_fleet.site.reported"
	EventRolloutStarted   = "policy_fleet.rollout.started"
	EventRolloutAdvanced  = "policy_fleet.rollout.advanced"
	EventRolloutPaused    = "policy_fleet.rollout.paused"
	EventRolloutHalted    = "policy_fleet.rollout.halted"
	EventRolloutResumed   = "policy_fleet.rollout.resumed"
	EventRolloutLeftOut   = "policy_fleet.rollout.left_out"
	EventRolloutCompleted = "policy_fleet.rollout.completed"
	EventRolloutTakenBack = "policy_fleet.rollout.taken_back"
	EventCenterAccepted   = "policy_fleet.center.accepted"
	EventCenterChanged    = "policy_fleet.center.kinds_changed"
	EventCenterEnded      = "policy_fleet.center.ended"
	EventOfferReceived    = "policy_fleet.center.offer_received"
	EventOfferRefused     = "policy_fleet.center.offer_refused"
	EventCheckFailed      = "policy_fleet.center.check_failed"
	EventApplyStarted     = "policy_fleet.center.apply_started"
	EventApplyFinished    = "policy_fleet.center.apply_finished"
	EventReleaseRefused   = "policy_fleet.center.release_refused"
	EventDriftChecked     = "policy_fleet.center.drift_checked"
	EventExemptionMade    = "policy_fleet.exemption.made"
	EventExemptionExpired = "policy_fleet.exemption.expired"
	EventExemptionClosed  = "policy_fleet.exemption.closed"
)

// AllEvents lists the event types, for the privacy rules.
var AllEvents = []string{EventReleaseDrafted, EventReleasePublished, EventSiteEnrolled, EventSiteRemoved, EventSiteAsked,
	EventSiteReported, EventRolloutStarted, EventRolloutAdvanced, EventRolloutPaused, EventRolloutHalted, EventRolloutResumed,
	EventRolloutLeftOut, EventRolloutCompleted, EventRolloutTakenBack, EventCenterAccepted, EventCenterChanged, EventCenterEnded,
	EventOfferReceived, EventOfferRefused, EventCheckFailed, EventApplyStarted, EventApplyFinished, EventReleaseRefused,
	EventDriftChecked, EventExemptionMade, EventExemptionExpired, EventExemptionClosed}

// KindOfEvent is the kind of record that an event of the feature carries, or "".
func KindOfEvent(eventType string) string {
	rest, ok := strings.CutPrefix(eventType, "policy_fleet.")
	if !ok {
		return ""
	}
	kind, _, _ := strings.Cut(rest, ".")
	return kind
}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

var projectedTables = []string{"policyfleet_records", "policyfleet_mentions"}

// Projection builds the read model from the events.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "policy_fleet" }

// Reset clears the read model before a full replay. The sealed access keys are
// not events and stay.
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

// Apply projects one event in its own tenant transaction.
func (p *Projection) Apply(ctx context.Context, ev eventspec.Event) error {
	if KindOfEvent(ev.Type) == "" && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	return p.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error { return p.ApplyTx(ctx, tx, ev) })
}

// ProjectsTenantLifecycle joins an organization's erasure to the Core's
// transaction: its rows, the sealed access keys too, go with it.
func (p *Projection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx erases the same rows when the history is read again.
func (p *Projection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	return p.ApplyTx(ctx, tx, ev)
}

// ApplyTx projects one event inside the caller's transaction.
func (p *Projection) ApplyTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	kind := KindOfEvent(ev.Type)
	if kind == "" && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
		return err
	}
	if ev.Type == projections.EventTenantOffboarded {
		for _, table := range append([]string{"policyfleet_credentials"}, projectedTables...) {
			if _, err := tx.Exec(ctx, `DELETE FROM public.`+table+` WHERE tenant_id = $1`, ev.TenantID); err != nil {
				return err
			}
		}
		return nil
	}
	if ev.Sequence == 0 || ev.Sequence > math.MaxInt64 {
		return fmt.Errorf("policyfleet: %s has no sequence", ev.Type)
	}
	seq := int64(ev.Sequence) // #nosec G115 -- bounded by MaxInt64 above.
	e := newEntity(kind)
	if e == nil {
		return fmt.Errorf("policyfleet: unknown event %s", ev.Type)
	}
	if err := json.Unmarshal(ev.Data, e); err != nil {
		return fmt.Errorf("policyfleet: decode %s: %w", ev.Type, err)
	}
	body, mentions, err := split(e)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO policyfleet_records (tenant_id, kind, record_id, record, created_at, updated_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $5, $6)
		ON CONFLICT (tenant_id, kind, record_id) DO UPDATE SET record = EXCLUDED.record, updated_at = EXCLUDED.updated_at,
			event_sequence = EXCLUDED.event_sequence
		WHERE policyfleet_records.event_sequence < EXCLUDED.event_sequence`, ev.TenantID, kind, e.id(), string(body), ev.Time.UTC(), seq)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM policyfleet_mentions WHERE tenant_id = $1 AND kind = $2 AND record_id = $3`,
		ev.TenantID, kind, e.id()); err != nil {
		return err
	}
	for position, value := range mentions {
		if value == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO policyfleet_mentions (tenant_id, kind, record_id, position, value) VALUES ($1, $2, $3, $4, $5)`,
			ev.TenantID, kind, e.id(), position, value); err != nil {
			return err
		}
	}
	return nil
}

// change reads, decides and records under one lock of the organization, so that
// two answers at once cannot write over each other, also on two replicas. do
// reads through the transaction and returns the events to record.
func (s *Service) change(ctx context.Context, tenantID string, do func(ctx context.Context, tx pgx.Tx) ([]pending, error)) error {
	projection := NewProjection(s.Store)
	return s.Store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "policy-fleet\x1f"+tenantID); err != nil {
			return err
		}
		out, err := do(ctx, tx)
		if err != nil {
			return err
		}
		for _, p := range out {
			data, err := json.Marshal(p.record)
			if err != nil {
				return err
			}
			ev, err := s.Log.Append(ctx, events.Event{Type: p.eventType, TenantID: tenantID, Data: data})
			if err != nil {
				return err
			}
			if err := projection.ApplyTx(ctx, tx, ev); err != nil {
				return err
			}
			if p.send != nil {
				if err := p.send(ctx, tx); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// pending is one event to record, and what has to leave with it.
type pending struct {
	eventType string
	record    entity
	send      func(ctx context.Context, tx pgx.Tx) error
}

func event(eventType string, record entity) pending {
	return pending{eventType: eventType, record: record}
}

// loadTx reads the records of one kind, newest first; id narrows to one.
func loadTx[T entity](ctx context.Context, tx pgx.Tx, tenantID, kind, id string) ([]T, error) {
	rows, err := tx.Query(ctx, `SELECT r.record_id::text, r.record,
			coalesce((SELECT jsonb_object_agg(m.position, m.value) FROM policyfleet_mentions m
				WHERE m.tenant_id = $1 AND m.kind = $2 AND m.record_id = r.record_id), '{}')
		FROM policyfleet_records r WHERE r.tenant_id = $1 AND r.kind = $2 AND ($3 = '' OR r.record_id::text = $3)
		ORDER BY r.created_at DESC, r.record_id LIMIT 500`, tenantID, kind, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var recordID string
		var body []byte
		var mentions map[int]string
		if err := rows.Scan(&recordID, &body, &mentions); err != nil {
			return nil, err
		}
		e, err := join(kind, body, mentions)
		if err != nil {
			return nil, err
		}
		typed, ok := e.(T)
		if !ok {
			return nil, errors.New("policyfleet: record of another kind")
		}
		out = append(out, typed)
	}
	return out, rows.Err()
}

func oneTx[T entity](ctx context.Context, tx pgx.Tx, tenantID, kind, id string) (T, error) {
	var none T
	all, err := loadTx[T](ctx, tx, tenantID, kind, id)
	if err != nil || len(all) == 0 || id == "" {
		if err == nil {
			err = ErrNotFound
		}
		return none, err
	}
	return all[0], nil
}

func list[T entity](ctx context.Context, s *Service, tenantID, kind string) ([]T, error) {
	var out []T
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = loadTx[T](ctx, tx, tenantID, kind, "")
		return err
	})
	return out, err
}

func one[T entity](ctx context.Context, s *Service, tenantID, kind, id string) (T, error) {
	var out T
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = oneTx[T](ctx, tx, tenantID, kind, id)
		return err
	})
	return out, err
}

func utc(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }
