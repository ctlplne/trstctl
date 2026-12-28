// SPDX-License-Identifier: LicenseRef-trstctl-EE

package appliancehsm

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func init() {
	store.RegisterPersonColumns([]string{"appliance_hsm_destinations.set_up_by", "appliance_hsm_keys.marked_by"}, nil)
}

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

var idSpace = uuid.MustParse("3b0a7c2e-91d4-4a86-b5f0-6e2d8c71a9f4")

// The events of the feature.
const (
	EventDestinationSet = "appliance_hsm.destination_set"
	EventJobPlanned     = "appliance_hsm.job_planned"
	EventJobReported    = "appliance_hsm.job_reported"
	EventRemovalQueued  = "appliance_hsm.removal_queued"
	EventRemovalMarked  = "appliance_hsm.removal_marked"
)

// The states of a key.
const (
	// StatePlanned is a key that a job may make; StateMade one that was made
	// and serves nothing.
	StatePlanned = "planned"
	StateMade    = "made"
	StateInUse   = "in_use"
	// StateKept is a key that was replaced and is kept until its overlap ends.
	StateKept     = "kept"
	StateRemoving = "removing"
	StateRemoved  = "removed"
	// StateRemains is a key that is gone from the BIG-IP and may still be in
	// its network HSM.
	StateRemains = "remains_in_hsm"
	StateCleared = "removed_from_hsm"
)

// DestinationSet records who decided that a destination keeps its keys in an HSM.
type DestinationSet struct {
	TargetID string `json:"target_id"`
	SetUpBy  string `json:"set_up_by"`
}

// JobPlanned records that a job was allowed to make a key of this name.
type JobPlanned struct {
	TargetID   string `json:"target_id"`
	IdentityID string `json:"identity_id,omitempty"`
	KeyObject  string `json:"key_object"`
	JobKey     string `json:"job_key"`
}

// JobReported is what a job did with keys in an HSM, from its signed result.
type JobReported struct {
	TargetID       string              `json:"target_id"`
	IdentityID     string              `json:"identity_id,omitempty"`
	JobKind        string              `json:"job_kind"`
	JobKey         string              `json:"job_key"`
	Attempt        int                 `json:"attempt"`
	Outcome        string              `json:"outcome"`
	Agent          string              `json:"agent"`
	Fingerprint    string              `json:"fingerprint,omitempty"`
	OverlapSeconds int64               `json:"overlap_seconds"`
	Report         connector.HSMReport `json:"report"`
}

// RemovalQueued records that the removal of keys was asked of a relay.
type RemovalQueued struct {
	TargetID   string   `json:"target_id"`
	JobKey     string   `json:"job_key"`
	KeyObjects []string `json:"key_objects"`
}

// RemovalMarked records that a person removed a remaining key from the HSM.
type RemovalMarked struct {
	TargetID  string `json:"target_id"`
	KeyObject string `json:"key_object"`
	MarkedBy  string `json:"marked_by"`
}

var projectedTables = []string{"appliance_hsm_destinations", "appliance_hsm_keys"}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

// Projection builds the read model from the events. Every step may be applied
// twice: the writer applies an event at once and the event tail applies it again.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "appliancehsm" }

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
	case EventDestinationSet, EventJobPlanned, EventJobReported, EventRemovalQueued, EventRemovalMarked:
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
		return out, fmt.Errorf("appliancehsm: decode %s: %w", ev.Type, err)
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
	return p.project(ctx, tx, ev)
}

// project writes one event of the feature into its own two tables.
func (p *Projection) project(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	if !mine(ev.Type) {
		return nil
	}
	if ev.Sequence == 0 || ev.Sequence > math.MaxInt64 {
		return errors.New("appliancehsm: " + ev.Type + " has no sequence")
	}
	seq := int64(ev.Sequence) // #nosec G115 -- bounded by MaxInt64 above.
	switch ev.Type {
	case EventDestinationSet:
		e, err := decode[DestinationSet](ev)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO appliance_hsm_destinations (tenant_id, target_id, set_up_by, set_up_at, event_sequence)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, target_id) DO UPDATE SET set_up_by = EXCLUDED.set_up_by,
			set_up_at = EXCLUDED.set_up_at, event_sequence = EXCLUDED.event_sequence
			WHERE appliance_hsm_destinations.event_sequence < EXCLUDED.event_sequence`, ev.TenantID, e.TargetID, e.SetUpBy, ev.Time, seq)
		return err
	case EventJobPlanned:
		e, err := decode[JobPlanned](ev)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO appliance_hsm_keys (tenant_id, target_id, key_object, identity_id, state, removal_job, event_sequence)
			VALUES ($1, $2, $3, $4, 'planned', $5, $6) ON CONFLICT (tenant_id, target_id, key_object) DO NOTHING`,
			ev.TenantID, e.TargetID, e.KeyObject, e.IdentityID, e.JobKey, seq)
		return err
	case EventJobReported:
		e, err := decode[JobReported](ev)
		if err != nil {
			return err
		}
		return applyReport(ctx, tx, ev.TenantID, e, ev.Time, seq)
	case EventRemovalQueued:
		e, err := decode[RemovalQueued](ev)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE appliance_hsm_keys SET state = 'removing', removal_job = $4, event_sequence = $5
			WHERE tenant_id = $1 AND target_id = $2 AND key_object = ANY($3) AND event_sequence < $5`,
			ev.TenantID, e.TargetID, e.KeyObjects, e.JobKey, seq)
		return err
	default:
		e, err := decode[RemovalMarked](ev)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE appliance_hsm_keys SET state = 'removed_from_hsm', marked_by = $4, marked_at = $5, event_sequence = $6
			WHERE tenant_id = $1 AND target_id = $2 AND key_object = $3 AND event_sequence < $6`,
			ev.TenantID, e.TargetID, e.KeyObject, e.MarkedBy, ev.Time, seq)
		return err
	}
}

// upsert writes one key as a report found it. An older event never overwrites a
// newer one, and what an earlier report knew stays where this one says nothing.
func upsert(ctx context.Context, tx pgx.Tx, tenantID, targetID string, o connector.HSMObjects, state, identityID string, seq int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO appliance_hsm_keys (tenant_id, target_id, key_object, identity_id, state, key_id, key_storage,
			key_partition, cert, chain, why, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (tenant_id, target_id, key_object) DO UPDATE SET state = EXCLUDED.state, why = EXCLUDED.why,
			identity_id = COALESCE(NULLIF(EXCLUDED.identity_id, ''), appliance_hsm_keys.identity_id),
			key_id = COALESCE(NULLIF(EXCLUDED.key_id, ''), appliance_hsm_keys.key_id),
			key_storage = COALESCE(NULLIF(EXCLUDED.key_storage, ''), appliance_hsm_keys.key_storage),
			key_partition = COALESCE(NULLIF(EXCLUDED.key_partition, ''), appliance_hsm_keys.key_partition),
			cert = COALESCE(NULLIF(EXCLUDED.cert, ''), appliance_hsm_keys.cert),
			chain = COALESCE(NULLIF(EXCLUDED.chain, ''), appliance_hsm_keys.chain),
			event_sequence = EXCLUDED.event_sequence
		WHERE appliance_hsm_keys.event_sequence < EXCLUDED.event_sequence`,
		tenantID, targetID, o.Key, identityID, state, o.KeyID, o.Storage, o.Partition, o.Cert, o.Chain, o.Why, seq)
	return err
}

// replaced starts the overlap of a key that a slot no longer serves.
func replaced(ctx context.Context, tx pgx.Tx, tenantID, targetID, keyObject string, until time.Time, seq int64) error {
	_, err := tx.Exec(ctx, `UPDATE appliance_hsm_keys SET state = 'kept', keep_until = $4, why = '', event_sequence = $5
		WHERE tenant_id = $1 AND target_id = $2 AND key_object = $3 AND state IN ('in_use', 'kept', 'removing') AND event_sequence < $5`,
		tenantID, targetID, keyObject, until, seq)
	return err
}

// keptRetry is when a key that could not be removed is tried again.
const keptRetry = 24 * time.Hour

func applyReport(ctx context.Context, tx pgx.Tx, tenantID string, e JobReported, at time.Time, seq int64) error {
	r := e.Report
	until := at.Add(time.Duration(e.OverlapSeconds) * time.Second)
	if r.Made != nil {
		state := StateMade
		if r.Bound {
			state = StateInUse
		}
		if err := upsert(ctx, tx, tenantID, e.TargetID, *r.Made, state, e.IdentityID, seq); err != nil {
			return err
		}
		previous, err := json.Marshal(r.Previous)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE appliance_hsm_keys SET unit = $4, fingerprint = $5, previous = $6, made_at = COALESCE(made_at, $7),
				read_at = $7, bound_at = CASE WHEN $8 THEN $7::timestamptz ELSE bound_at END,
				keep_until = CASE WHEN $8 THEN NULL ELSE $7::timestamptz END,
				removal_job = CASE WHEN $8 THEN '' ELSE $9 END
			WHERE tenant_id = $1 AND target_id = $2 AND key_object = $3 AND event_sequence = $10`,
			tenantID, e.TargetID, r.Made.Key, r.Unit, e.Fingerprint, previous, at, r.Bound, e.JobKey, seq); err != nil {
			return err
		}
		if r.Bound && r.Previous != nil && r.Previous.Key != r.Made.Key {
			if err := replaced(ctx, tx, tenantID, e.TargetID, r.Previous.Key, until, seq); err != nil {
				return err
			}
		}
	}
	if r.Restored != nil {
		if _, err := tx.Exec(ctx, `UPDATE appliance_hsm_keys SET state = 'in_use', keep_until = NULL, why = '', bound_at = $4,
				read_at = $4, event_sequence = $5 WHERE tenant_id = $1 AND target_id = $2 AND key_object = $3 AND event_sequence < $5`,
			tenantID, e.TargetID, r.Restored.Key, at, seq); err != nil {
			return err
		}
		if r.Previous != nil {
			if err := replaced(ctx, tx, tenantID, e.TargetID, r.Previous.Key, until, seq); err != nil {
				return err
			}
		}
	}
	for _, list := range []struct {
		keys  []connector.HSMObjects
		state string
	}{{r.Removed, StateRemoved}, {r.Remained, StateRemains}, {r.Kept, StateKept}} {
		for _, o := range list.keys {
			if err := upsert(ctx, tx, tenantID, e.TargetID, o, list.state, e.IdentityID, seq); err != nil {
				return err
			}
			var keep, removed *time.Time
			if list.state == StateKept {
				retry := at.Add(keptRetry)
				keep = &retry
			} else {
				removed = &at
			}
			if _, err := tx.Exec(ctx, `UPDATE appliance_hsm_keys SET keep_until = $4, removed_at = $5
				WHERE tenant_id = $1 AND target_id = $2 AND key_object = $3 AND event_sequence = $6`,
				tenantID, e.TargetID, o.Key, keep, removed, seq); err != nil {
				return err
			}
		}
	}
	return nil
}

// record appends one event and applies it, and also what goes with it, in one
// transaction. A name makes the event the same one when it is written again.
func record(ctx context.Context, st *store.Store, log *events.Log, tenantID, name, eventType string, payload any,
	also func(context.Context, pgx.Tx) error) error {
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
		ev, err := log.Append(ctx, events.Event{ID: id, Type: eventType, TenantID: tenantID, Data: data})
		if err != nil {
			return err
		}
		if err := projection.project(ctx, tx, ev); err != nil {
			return err
		}
		if also == nil {
			return nil
		}
		return also(ctx, tx)
	})
}
