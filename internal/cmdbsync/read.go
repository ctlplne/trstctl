// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Instance is one configured ServiceNow instance and how the writing to it goes.
type Instance struct {
	ID            string     `json:"id"`
	Settings      Settings   `json:"settings"`
	State         string     `json:"state"`
	EnabledBy     string     `json:"enabled_by,omitempty"`
	EnabledAt     *time.Time `json:"enabled_at,omitempty"`
	DisabledAt    *time.Time `json:"disabled_at,omitempty"`
	Previewed     bool       `json:"previewed"`
	PausedUntil   *time.Time `json:"paused_until,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	CheckedAt     *time.Time `json:"checked_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	// Counts is the number of records by status.
	Counts map[string]int `json:"counts"`
	// Waiting is how many records have a change that is not written yet; it is
	// filled for a single instance.
	Waiting int `json:"waiting"`

	backoffStep    int
	checkCursor    string
	pendingCreates []string
}

// A matching digest alone does not prove that the operator previewed
// these settings after stopping. An older installation can have a digest
// without a time, or a rollback binary can have kept an earlier time.
func (i Instance) matchesPreview(digest string, at *time.Time) bool {
	if i.State == StateOff && (i.DisabledAt == nil || at == nil || !at.After(*i.DisabledAt)) {
		return false
	}
	return digest == i.Settings.digest()
}

// The states of an instance.
const (
	StateDraft   = "draft"
	StateEnabled = "enabled"
	StateOff     = "off"
)

// Reader reads the records of a tenant.
type Reader struct{ Store *store.Store }

// Instances lists the tenant's instances by name, or one of them when id is set.
func (r Reader) Instances(ctx context.Context, tenantID, id string) ([]Instance, error) {
	return r.instances(ctx, tenantID, id, false, "")
}

const schedulePageSize = 50

// The operator list has no paging parameters. Only the scheduler reads
// batches. Walk them by immutable ID so a rename cannot skip a destination.
func (r Reader) instances(ctx context.Context, tenantID, id string, scheduling bool, after string) ([]Instance, error) {
	out := []Instance{}
	err := r.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT instance_id::text, settings, state, enabled_by, enabled_at, disabled_at, previewed_digest, previewed_at,
				paused_until, last_error, backoff_step, last_success_at, checked_at, check_cursor, created_at, pending_creates,
				(SELECT coalesce(jsonb_object_agg(status, n), '{}'::jsonb) FROM (SELECT status, count(*) AS n FROM cmdb_sync_items t
					WHERE t.tenant_id = i.tenant_id AND t.instance_id = i.instance_id GROUP BY status) c)
			FROM cmdb_sync_instances i WHERE tenant_id = $1 AND ($2 = '' OR instance_id::text = $2)
				AND (NOT $3 OR state = 'enabled')
				AND ($4 = '' OR instance_id > NULLIF($4, '')::uuid)
			ORDER BY CASE WHEN NOT $3 THEN name END, instance_id
			LIMIT CASE WHEN $3 THEN $5::int END`, tenantID, id, scheduling, after, schedulePageSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i Instance
			var settings, counts []byte
			var previewed string
			var previewedAt *time.Time
			if err := rows.Scan(&i.ID, &settings, &i.State, &i.EnabledBy, &i.EnabledAt, &i.DisabledAt, &previewed, &previewedAt,
				&i.PausedUntil, &i.LastError, &i.backoffStep, &i.LastSuccessAt, &i.CheckedAt, &i.checkCursor, &i.CreatedAt, &i.pendingCreates, &counts); err != nil {
				return err
			}
			if err := errors.Join(json.Unmarshal(settings, &i.Settings), json.Unmarshal(counts, &i.Counts)); err != nil {
				return err
			}
			i.Previewed = i.matchesPreview(previewed, previewedAt)
			out = append(out, i)
		}
		return rows.Err()
	})
	return out, err
}

// Instance returns one instance.
func (r Reader) Instance(ctx context.Context, tenantID, id string) (Instance, error) {
	all, err := r.Instances(ctx, tenantID, id)
	if err != nil {
		return Instance{}, err
	}
	if id == "" || len(all) != 1 {
		return Instance{}, ErrNotFound
	}
	return all[0], nil
}

const itemColumns = `record, item_id::text, instance_id::text, certificate_id::text, status, digest, sys_id`

// scanItem reads one record. A record that named an erased person holds only
// the placeholder; what trstctl needs to go on is in the other columns.
func scanItem(row pgx.Row) (Item, error) {
	var raw, itemID, instanceID, certificateID, status, digest, sysID string
	if err := row.Scan(&raw, &itemID, &instanceID, &certificateID, &status, &digest, &sysID); err != nil {
		return Item{}, err
	}
	var item Item
	if !strings.HasPrefix(raw, "{") {
		return Item{InstanceID: instanceID, ItemID: itemID, CertificateID: certificateID, Status: status, Digest: digest, SysID: sysID, Name: raw}, nil
	}
	err := json.Unmarshal([]byte(raw), &item)
	return item, err
}

// Items returns records of an instance after the cursor, by item ID.
func (r Reader) Items(ctx context.Context, tenantID, instanceID, status, after string, limit int) ([]Item, error) {
	out := []Item{}
	err := r.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+itemColumns+` FROM cmdb_sync_items WHERE tenant_id = $1 AND instance_id = $2
			AND ($3 = '' OR status = $3) AND ($4 = '' OR item_id::text > $4) ORDER BY item_id::text LIMIT $5`,
			tenantID, instanceID, status, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanItem(rows)
			if err != nil {
				return err
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

// Item returns one record.
func (r Reader) Item(ctx context.Context, tenantID, instanceID, itemID string) (Item, error) {
	var item Item
	err := r.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		item, err = scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+` FROM cmdb_sync_items
			WHERE tenant_id = $1 AND instance_id = $2 AND item_id::text = $3`, tenantID, instanceID, itemID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return item, ErrNotFound
	}
	return item, err
}
