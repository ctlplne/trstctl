// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The events of the feature.
const (
	EventInstanceSaved     = "cmdb_sync.instance.saved"
	EventInstancePreviewed = "cmdb_sync.instance.previewed"
	EventInstanceEnabled   = "cmdb_sync.instance.enabled"
	EventInstanceDisabled  = "cmdb_sync.instance.disabled"
	EventInstanceRemoved   = "cmdb_sync.instance.removed"
	EventInstanceState     = "cmdb_sync.instance.state"
	EventItemRecorded      = "cmdb_sync.item.recorded"
	EventCreateAttempted   = "cmdb_sync.create.attempted"
)

// InstanceSaved records the settings of an instance, which hold no secret.
type InstanceSaved struct {
	InstanceID string   `json:"instance_id"`
	Settings   Settings `json:"settings"`
}

// InstanceRef names an instance, and the settings that a preview showed or that
// were switched on.
type InstanceRef struct {
	InstanceID string `json:"instance_id"`
	Digest     string `json:"settings_digest,omitempty"`
}

// InstanceStateRecorded is how the writing to an instance goes, all of it.
type InstanceStateRecorded struct {
	InstanceID    string     `json:"instance_id"`
	PausedUntil   *time.Time `json:"paused_until,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	BackoffStep   int        `json:"backoff_step,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	CheckedAt     *time.Time `json:"checked_at,omitempty"`
	// CheckCursor is how far the running check for edits has come.
	CheckCursor string `json:"check_cursor,omitempty"`
}

// CreateAttempt marks the interval from just before a POST until a known
// record ID or an explicit recreate decision is saved. A definite refusal
// clears the attempt without waiting for an item to be recorded.
type CreateAttempt struct {
	InstanceID string `json:"instance_id"`
	ItemID     string `json:"item_id"`
	Refused    bool   `json:"refused"`
}

// Conflict is a field of trstctl's that somebody changed in ServiceNow.
type Conflict struct {
	Field  string    `json:"field"`
	Ours   string    `json:"ours"`
	Theirs string    `json:"theirs"`
	SeenAt time.Time `json:"seen_at"`
}

// Decision is what a person said about a conflict or a missing record.
type Decision struct {
	Field    string `json:"field,omitempty"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// Item is one configuration item as trstctl last wrote and read it.
type Item struct {
	InstanceID    string `json:"instance_id"`
	ItemID        string `json:"item_id"`
	CertificateID string `json:"certificate_id"`
	Fingerprint   string `json:"fingerprint"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	Digest        string `json:"digest,omitempty"`
	SysID         string `json:"sys_id,omitempty"`
	// Written is each field of trstctl's as it was last read back.
	Written map[string]string `json:"written,omitempty"`
	// Kept are fields that a person left to ServiceNow, with the value it had then.
	Kept      map[string]string `json:"kept,omitempty"`
	Conflicts []Conflict        `json:"conflicts,omitempty"`
	Error     string            `json:"error,omitempty"`
	Note      string            `json:"note,omitempty"`
	RetryAt   *time.Time        `json:"retry_at,omitempty"`
	SyncedAt  *time.Time        `json:"synced_at,omitempty"`
	// RelatedTo is the sys_id of the replaced certificate's record that this
	// one was joined to.
	RelatedTo string    `json:"related_to,omitempty"`
	Decision  *Decision `json:"decision,omitempty"`
}

// The statuses of an item.
const (
	StatusSynced    = "synced"
	StatusConflict  = "conflict"
	StatusDuplicate = "duplicate"
	StatusFailed    = "failed"
	StatusMissing   = "missing"
)

var projectedTables = []string{"cmdb_sync_instances", "cmdb_sync_items"}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

// Projection builds the read model from the events. Every step may be applied
// twice.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "cmdb_sync" }

// Reset clears the read model before a full replay. The sealed credentials are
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
	if !mine(ev.Type) && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	return p.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error { return p.ApplyTx(ctx, tx, ev) })
}

func mine(eventType string) bool {
	switch eventType {
	case EventInstanceSaved, EventInstancePreviewed, EventInstanceEnabled, EventInstanceDisabled,
		EventInstanceRemoved, EventInstanceState, EventItemRecorded, EventCreateAttempted:
		return true
	}
	return false
}

// ProjectsTenantLifecycle joins an organization's erasure to the Core's
// transaction: its rows, the sealed credentials too, go with it.
func (p *Projection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx erases the same rows when the history is read again.
func (p *Projection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	return p.ApplyTx(ctx, tx, ev)
}

func decode[T any](ev eventspec.Event) (T, error) {
	var out T
	if err := json.Unmarshal(ev.Data, &out); err != nil {
		return out, fmt.Errorf("cmdbsync: decode %s: %w", ev.Type, err)
	}
	return out, nil
}

// ApplyTx projects one event inside the caller's transaction.
func (p *Projection) ApplyTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	if !mine(ev.Type) && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
		return err
	}
	exec := func(query string, args ...any) error {
		_, err := tx.Exec(ctx, query, append([]any{ev.TenantID}, args...)...)
		return err
	}
	if ev.Type == projections.EventTenantOffboarded {
		for _, table := range append([]string{"cmdb_sync_credentials"}, projectedTables...) {
			if err := exec(`DELETE FROM public.` + table + ` WHERE tenant_id = $1`); err != nil {
				return err
			}
		}
		return nil
	}
	if ev.Sequence == 0 || ev.Sequence > math.MaxInt64 {
		return fmt.Errorf("cmdbsync: %s has no sequence", ev.Type)
	}
	seq := int64(ev.Sequence) // #nosec G115 -- bounded by MaxInt64 above.
	switch ev.Type {
	case EventInstanceSaved:
		s, err := decode[InstanceSaved](ev)
		if err != nil {
			return err
		}
		settings, err := json.Marshal(s.Settings)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO cmdb_sync_instances (tenant_id, instance_id, name, settings, created_at, event_sequence)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, instance_id) DO UPDATE SET name = EXCLUDED.name, settings = EXCLUDED.settings,
				event_sequence = EXCLUDED.event_sequence, previewed_digest = '', previewed_at = NULL, paused_until = NULL, last_error = '', backoff_step = 0
			WHERE cmdb_sync_instances.event_sequence < EXCLUDED.event_sequence`, s.InstanceID, s.Settings.Name, settings, ev.Time.UTC(), seq)
	case EventInstancePreviewed, EventInstanceEnabled, EventInstanceDisabled, EventInstanceRemoved:
		return p.applyInstanceRef(ctx, ev, exec, seq)
	case EventInstanceState:
		s, err := decode[InstanceStateRecorded](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE cmdb_sync_instances SET paused_until = $3, last_error = $4, backoff_step = $5, last_success_at = $6, checked_at = $7,
				check_cursor = $8, event_sequence = $9 WHERE tenant_id = $1 AND instance_id = $2 AND event_sequence < $9`,
			s.InstanceID, s.PausedUntil, s.LastError, s.BackoffStep, s.LastSuccessAt, s.CheckedAt, s.CheckCursor, seq)
	case EventCreateAttempted:
		attempt, err := decode[CreateAttempt](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE cmdb_sync_instances
    SET pending_creates = CASE WHEN $4 THEN array_remove(pending_creates, $3::text)
       WHEN $3::text = ANY(pending_creates) THEN pending_creates
       ELSE array_append(pending_creates, $3::text) END, event_sequence = $5
    WHERE tenant_id = $1 AND instance_id = $2 AND event_sequence < $5`,
			attempt.InstanceID, attempt.ItemID, attempt.Refused, seq)
	default: // EventItemRecorded
		item, err := decode[Item](ev)
		if err != nil {
			return err
		}
		// A stop, pause, settings change, failed read or another approval
		// cannot erase uncertainty about a create. Clear it in the same
		// transaction as the durable ID or a person's explicit decision.
		if item.SysID != "" || (item.Decision != nil && item.Decision.Decision == DecideRecreate) {
			if err := exec(`UPDATE cmdb_sync_instances SET pending_creates = array_remove(pending_creates, $3::text), event_sequence = $4
       WHERE tenant_id = $1 AND instance_id = $2 AND $3::text = ANY(pending_creates) AND event_sequence < $4`,
				item.InstanceID, item.ItemID, seq); err != nil {
				return err
			}
		}
		record, err := json.Marshal(item)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO cmdb_sync_items (tenant_id, instance_id, item_id, certificate_id, record, status, digest, sys_id, retry_at, updated_at, event_sequence)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
			WHERE EXISTS (SELECT 1 FROM cmdb_sync_instances WHERE tenant_id = $1 AND instance_id = $2)
			ON CONFLICT (tenant_id, instance_id, item_id) DO UPDATE SET certificate_id = EXCLUDED.certificate_id, record = EXCLUDED.record,
				status = EXCLUDED.status, digest = EXCLUDED.digest, sys_id = EXCLUDED.sys_id, retry_at = EXCLUDED.retry_at,
				updated_at = EXCLUDED.updated_at, event_sequence = EXCLUDED.event_sequence
			WHERE cmdb_sync_items.event_sequence < EXCLUDED.event_sequence`,
			item.InstanceID, item.ItemID, item.CertificateID, string(record), item.Status, item.Digest, item.SysID, item.RetryAt, ev.Time.UTC(), seq)
	}
}

func (p *Projection) applyInstanceRef(_ context.Context, ev eventspec.Event, exec func(string, ...any) error, seq int64) error {
	r, err := decode[InstanceRef](ev)
	if err != nil {
		return err
	}
	switch ev.Type {
	case EventInstancePreviewed:
		return exec(`UPDATE cmdb_sync_instances SET previewed_digest = $3, event_sequence = $4, previewed_at = $5
			WHERE tenant_id = $1 AND instance_id = $2 AND event_sequence < $4`, r.InstanceID, r.Digest, seq, ev.Time.UTC())
	case EventInstanceEnabled:
		by := ""
		if ev.Actor != nil {
			by = ev.Actor.Subject
		}
		return exec(`UPDATE cmdb_sync_instances SET state = 'enabled', enabled_by = $3, enabled_at = $4, disabled_at = NULL,
				paused_until = NULL, last_error = '', backoff_step = 0, event_sequence = $5
			WHERE tenant_id = $1 AND instance_id = $2 AND event_sequence < $5`, r.InstanceID, by, ev.Time.UTC(), seq)
	case EventInstanceDisabled:
		// A suspension records the exact settings that lost authority. Use
		// the existing stop event so an older reader also leaves them off.
		return exec(`UPDATE cmdb_sync_instances SET state = 'off', disabled_at = $3, paused_until = NULL,
				previewed_digest = '', previewed_at = NULL, event_sequence = $4,
				last_error = CASE WHEN $5 THEN $6 ELSE last_error END
			WHERE tenant_id = $1 AND instance_id = $2 AND event_sequence < $4`,
			r.InstanceID, ev.Time.UTC(), seq, r.Digest != "", reviewRequired)
	default: // EventInstanceRemoved
		for _, table := range []string{"cmdb_sync_items", "cmdb_sync_credentials", "cmdb_sync_instances"} {
			if err := exec(`DELETE FROM `+table+` WHERE tenant_id = $1 AND instance_id = $2`, r.InstanceID); err != nil {
				return err
			}
		}
		return nil
	}
}

// record appends one event and projects it in one tenant transaction.
func record(ctx context.Context, st *store.Store, log *events.Log, tenantID, eventType string, payload any) error {
	return recordWithID(ctx, st, log, tenantID, "", eventType, payload)
}

func recordWithID(ctx context.Context, st *store.Store, log *events.Log, tenantID, eventID, eventType string, payload any) error {
	return st.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return recordTx(ctx, tx, st, log, tenantID, eventID, eventType, payload)
	})
}

func recordTx(ctx context.Context, tx pgx.Tx, st *store.Store, log *events.Log, tenantID, eventID, eventType string, payload any) error {
	// Two requests using distinct instance IDs hold different edit
	// locks. Serialize the tenant's destination check through the save,
	// before event append. Rebuilding a projection never takes this path.
	if eventType == EventInstanceSaved {
		saved, ok := payload.(InstanceSaved)
		if !ok {
			return fmt.Errorf("cmdbsync: expected instance settings")
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "cmdb-destinations\x1f"+tenantID); err != nil {
			return err
		}
		if err := checkInstance(ctx, tx, tenantID, saved.InstanceID, saved.Settings); err != nil {
			return err
		}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev, err := log.Append(ctx, events.Event{ID: eventID, Type: eventType, TenantID: tenantID, Data: data})
	if err != nil {
		return err
	}
	return NewProjection(st).ApplyTx(ctx, tx, ev)
}
