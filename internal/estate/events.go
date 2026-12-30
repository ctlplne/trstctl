// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"context"
	"encoding/json"
	"errors"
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
	EventShareAllowed            = "estate.share.allowed"
	EventShareEnded              = "estate.share.ended"
	EventInstallationRegistered  = "estate.installation.registered"
	EventInstallationRemoved     = "estate.installation.removed"
	EventCollectRequested        = "estate.collect.requested"
	EventInstallationScheduleSet = "estate.installation.schedule.set"
	EventCollectOnceRequested    = "estate.collect.once.requested"
	EventCollectStarted          = "estate.collect.started"
	EventCollectFailed           = "estate.collect.failed"
	EventImportStarted           = "estate.import.started"
	EventImportChunk             = "estate.import.chunk"
	EventImportCompleted         = "estate.import.completed"
	EventConflictDecided         = "estate.conflict.decided"
	EventViewerSet               = "estate.viewer.set"
	EventShareFetched            = "estate.share.fetched"
	EventShareConfirmed          = "estate.share.confirmed"
)

// ShareAllowed records what may go out, to whom and until when.
type ShareAllowed struct {
	ShareID   string    `json:"share_id"`
	Center    string    `json:"center"`
	Reader    string    `json:"reader"`
	Data      []string  `json:"data"`
	ExpiresAt time.Time `json:"expires_at"`
	// KeyFingerprint is the signing keys that the card of this agreement carried.
	KeyFingerprint string `json:"key_fingerprint"`
}

// ShareFetched records what one fetch of an agreement's export took.
type ShareFetched struct {
	ShareID string         `json:"share_id"`
	Reader  string         `json:"reader"`
	Digest  string         `json:"digest"`
	Entries int            `json:"entries"`
	Parts   map[string]int `json:"parts"`
}

// ShareConfirmed records that somebody who may agree stands behind an agreement again.
type ShareConfirmed struct {
	ShareID string `json:"share_id"`
}

// ShareEnded records that an agreement ended.
type ShareEnded struct {
	ShareID string `json:"share_id"`
}

// InstallationRegistered records a registration; the bearer is not part of it.
type InstallationRegistered struct {
	InstallationID  string   `json:"installation_id"`
	Name            string   `json:"name"`
	BusinessUnit    string   `json:"business_unit"`
	Method          string   `json:"method"`
	URL             string   `json:"url"`
	ShareID         string   `json:"share_id"`
	Center          string   `json:"center"`
	PublicJWKS      string   `json:"public_jwks"`
	Data            []string `json:"data"`
	IntervalMinutes int      `json:"interval_minutes"`
	CAPEM           string   `json:"ca_pem"`
	Egress          []string `json:"private_egress_cidrs"`
}

// InstallationRef names an installation: its removal and a requested collection.
type InstallationRef struct {
	InstallationID string `json:"installation_id"`
}

// InstallationScheduleSet is explicit permission to collect from one
// registered network endpoint until the operator stops or removes it.
type InstallationScheduleSet struct {
	InstallationID string `json:"installation_id"`
	Enabled        bool   `json:"enabled"`
}

// CollectStarted spends a manual request and reserves the next interval for
// automatic collection. NextAt is ignored unless a schedule is on.
type CollectStarted struct {
	InstallationID string    `json:"installation_id"`
	NextAt         time.Time `json:"next_at"`
}

// CollectFailed records why a collection brought nothing.
type CollectFailed struct {
	InstallationID string    `json:"installation_id"`
	Error          string    `json:"error"`
	NextAt         time.Time `json:"next_at"`
}

// ImportStarted opens an import; a newer one supersedes it. Base is the digest
// of the data that its changes were computed against: it applies to nothing else.
type ImportStarted struct {
	InstallationID string `json:"installation_id"`
	ImportID       string `json:"import_id"`
	Base           string `json:"base"`
}

// ImportChunk carries part of what an import changes.
type ImportChunk struct {
	InstallationID string   `json:"installation_id"`
	ImportID       string   `json:"import_id"`
	Facts          []Fact   `json:"facts"`
	Removed        []string `json:"removed"`
}

// ImportCompleted makes an import's changes the installation's current data.
type ImportCompleted struct {
	InstallationID string    `json:"installation_id"`
	ImportID       string    `json:"import_id"`
	TakenAt        time.Time `json:"taken_at"`
	Digest         string    `json:"digest"`
	Missing        []string  `json:"missing"`
}

// ConflictDecided records which value a person chose, among which, and why.
type ConflictDecided struct {
	Identity   string   `json:"identity"`
	Attribute  string   `json:"attribute"`
	Value      string   `json:"value"`
	Reason     string   `json:"reason"`
	Considered []string `json:"considered"`
}

// ViewerSet records the business units a reader may see; none takes them all away.
type ViewerSet struct {
	Subject       string   `json:"subject"`
	BusinessUnits []string `json:"business_units"`
}

// projectedTables are refilled by a rebuild; estate_credentials is not among them.
var projectedTables = []string{"estate_fetches", "estate_shares", "estate_installations", "estate_facts", "estate_facts_staging",
	"estate_history", "estate_decisions", "estate_viewers"}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

// Projection builds the read model from the events. Every step may be applied
// twice: the writer applies an event at once and the event tail applies it again.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "estate" }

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

// Apply projects one event in its own tenant transaction.
func (p *Projection) Apply(ctx context.Context, ev eventspec.Event) error {
	if !mine(ev.Type) && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	return p.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error { return p.ApplyTx(ctx, tx, ev) })
}

func mine(eventType string) bool {
	switch eventType {
	case EventShareAllowed, EventShareEnded, EventInstallationRegistered, EventInstallationRemoved, EventCollectRequested,
		EventCollectFailed, EventImportStarted, EventImportChunk, EventImportCompleted, EventConflictDecided, EventViewerSet,
		EventShareFetched, EventShareConfirmed, EventInstallationScheduleSet, EventCollectOnceRequested, EventCollectStarted:
		return true
	}
	return false
}

func decode[T any](ev eventspec.Event) (T, error) {
	var out T
	if err := json.Unmarshal(ev.Data, &out); err != nil {
		return out, fmt.Errorf("estate: decode %s: %w", ev.Type, err)
	}
	return out, nil
}

// ProjectsTenantLifecycle joins an organization's erasure to the Core's
// transaction: its estate rows, the sealed access keys too, go with it.
func (p *Projection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx erases the same rows when the history is read again.
func (p *Projection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	return p.ApplyTx(ctx, tx, ev)
}

func (p *Projection) offboard(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if err := p.store.SetTenantGUCTx(ctx, tx, tenantID); err != nil {
		return err
	}
	for _, table := range append([]string{"estate_credentials", "estate_uploads"}, projectedTables...) {
		if _, err := tx.Exec(ctx, `DELETE FROM public.`+table+` WHERE tenant_id = $1`, tenantID); err != nil {
			return err
		}
	}
	return nil
}

// ApplyTx projects one event inside the caller's transaction.
func (p *Projection) ApplyTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	if ev.Type == projections.EventTenantOffboarded {
		return p.offboard(ctx, tx, ev.TenantID)
	}
	if !mine(ev.Type) {
		return nil
	}
	if ev.Sequence == 0 || ev.Sequence > math.MaxInt64 {
		return fmt.Errorf("estate: %s has no sequence", ev.Type)
	}
	seq := int64(ev.Sequence) // #nosec G115 -- bounded by MaxInt64 above.
	if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
		return err
	}
	exec := func(query string, args ...any) error {
		_, err := tx.Exec(ctx, query, append([]any{ev.TenantID}, args...)...)
		return err
	}
	switch ev.Type {
	case EventShareAllowed:
		s, err := decode[ShareAllowed](ev)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO estate_shares (tenant_id, share_id, center, reader, data, expires_at, created_at, agreed_by, key_fingerprint)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
			s.ShareID, s.Center, s.Reader, s.Data, s.ExpiresAt, ev.Time.UTC(), actorOf(ev), s.KeyFingerprint)
	case EventShareConfirmed:
		s, err := decode[ShareConfirmed](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE estate_shares SET agreed_by = $3 WHERE tenant_id = $1 AND share_id = $2 AND ended_at IS NULL`, s.ShareID, actorOf(ev))
	case EventShareFetched:
		f, err := decode[ShareFetched](ev)
		if err != nil {
			return err
		}
		parts, err := json.Marshal(f.Parts)
		if err != nil {
			return err
		}
		// The same data taken again by the same reader on one day is one record.
		return exec(`INSERT INTO estate_fetches (tenant_id, share_id, day, digest, reader, parts, entries, fetches, first_at, last_at, event_sequence)
			VALUES ($1, $2, ($3::timestamptz AT TIME ZONE 'UTC')::date, $4, $5, $6, $7, 1, $3, $3, $8)
			ON CONFLICT (tenant_id, share_id, day, digest, reader) DO UPDATE SET fetches = estate_fetches.fetches + 1,
				last_at = EXCLUDED.last_at, event_sequence = EXCLUDED.event_sequence
			WHERE estate_fetches.event_sequence < EXCLUDED.event_sequence`,
			f.ShareID, ev.Time.UTC(), f.Digest, f.Reader, string(parts), f.Entries, seq)
	case EventShareEnded:
		s, err := decode[ShareEnded](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE estate_shares SET ended_at = $3 WHERE tenant_id = $1 AND share_id = $2 AND ended_at IS NULL`, s.ShareID, ev.Time.UTC())
	case EventInstallationRegistered:
		r, err := decode[InstallationRegistered](ev)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO estate_installations (tenant_id, installation_id, name, business_unit, method, url, share_id, center,
				public_jwks, data, interval_minutes, ca_pem, private_egress, registered_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) ON CONFLICT DO NOTHING`,
			r.InstallationID, r.Name, r.BusinessUnit, r.Method, r.URL, r.ShareID, r.Center, r.PublicJWKS, nonNil(r.Data),
			r.IntervalMinutes, r.CAPEM, nonNil(r.Egress), ev.Time.UTC())
	case EventInstallationRemoved:
		r, err := decode[InstallationRef](ev)
		if err != nil {
			return err
		}
		if err := exec(`UPDATE estate_installations SET removed_at = $3, pending_import = NULL, next_collect_at = NULL,
				schedule_enabled = false, collect_once = false
			WHERE tenant_id = $1 AND installation_id = $2 AND removed_at IS NULL`, r.InstallationID, ev.Time.UTC()); err != nil {
			return err
		}
		for _, table := range []string{"estate_facts", "estate_facts_staging", "estate_history", "estate_uploads"} {
			if err := exec(`DELETE FROM `+table+` WHERE tenant_id = $1 AND installation_id = $2`, r.InstallationID); err != nil {
				return err
			}
		}
		return nil
	case EventCollectRequested:
		// A request left by an older binary remains in the audit history. It
		// cannot authorize a new fetch after an upgrade or history replay.
		_, err := decode[InstallationRef](ev)
		return err
	case EventInstallationScheduleSet:
		r, err := decode[InstallationScheduleSet](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE estate_installations SET schedule_enabled = $3, schedule_sequence = $4,
				next_collect_at = CASE WHEN $3 OR collect_once THEN $5::timestamptz END
			WHERE tenant_id = $1 AND installation_id = $2 AND method = 'network' AND removed_at IS NULL AND schedule_sequence < $4`,
			r.InstallationID, r.Enabled, seq, ev.Time.UTC())
	case EventCollectOnceRequested:
		r, err := decode[InstallationRef](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE estate_installations SET collect_once = true, collect_sequence = $3, next_collect_at = $4
			WHERE tenant_id = $1 AND installation_id = $2 AND method = 'network' AND removed_at IS NULL AND collect_sequence < $3`,
			r.InstallationID, seq, ev.Time.UTC())
	case EventCollectStarted:
		r, err := decode[CollectStarted](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE estate_installations SET collect_once = false, collect_sequence = $3,
				next_collect_at = CASE WHEN schedule_enabled THEN $4::timestamptz END
			WHERE tenant_id = $1 AND installation_id = $2 AND method = 'network' AND removed_at IS NULL AND collect_sequence < $3`,
			r.InstallationID, seq, r.NextAt)
	case EventCollectFailed:
		f, err := decode[CollectFailed](ev)
		if err != nil {
			return err
		}
		return exec(`UPDATE estate_installations SET last_attempt_at = $3, last_error = $4,
				next_collect_at = CASE WHEN collect_once THEN next_collect_at WHEN schedule_enabled THEN $5::timestamptz END
			WHERE tenant_id = $1 AND installation_id = $2 AND removed_at IS NULL AND (last_attempt_at IS NULL OR last_attempt_at < $3)`,
			f.InstallationID, ev.Time.UTC(), f.Error, f.NextAt)
	case EventImportStarted:
		s, err := decode[ImportStarted](ev)
		if err != nil {
			return err
		}
		if err := exec(`DELETE FROM estate_facts_staging WHERE tenant_id = $1 AND installation_id = $2 AND EXISTS (
			SELECT 1 FROM estate_installations i WHERE i.tenant_id = $1 AND i.installation_id = $2 AND i.import_sequence < $3)`,
			s.InstallationID, seq); err != nil {
			return err
		}
		return exec(`UPDATE estate_installations SET pending_import = $3, import_sequence = $4
			WHERE tenant_id = $1 AND installation_id = $2 AND removed_at IS NULL AND import_sequence < $4 AND digest = $5`,
			s.InstallationID, s.ImportID, seq, s.Base)
	case EventImportChunk:
		return p.applyChunk(ctx, tx, ev)
	case EventImportCompleted:
		return p.applyCompleted(ctx, tx, ev)
	case EventConflictDecided:
		d, err := decode[ConflictDecided](ev)
		if err != nil {
			return err
		}
		by := actorOf(ev)
		return exec(`INSERT INTO estate_decisions (tenant_id, identity, attribute, value, reason, considered, decided_by, decided_at, event_sequence)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (tenant_id, identity, attribute) DO UPDATE SET value = EXCLUDED.value, reason = EXCLUDED.reason,
				considered = EXCLUDED.considered, decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at,
				event_sequence = EXCLUDED.event_sequence WHERE estate_decisions.event_sequence < EXCLUDED.event_sequence`,
			d.Identity, d.Attribute, d.Value, d.Reason, nonNil(d.Considered), by, ev.Time.UTC(), seq)
	default: // EventViewerSet
		v, err := decode[ViewerSet](ev)
		if err != nil {
			return err
		}
		return exec(`INSERT INTO estate_viewers (tenant_id, subject, business_units, event_sequence) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, subject) DO UPDATE SET business_units = EXCLUDED.business_units, event_sequence = EXCLUDED.event_sequence
			WHERE estate_viewers.event_sequence < EXCLUDED.event_sequence`, v.Subject, nonNil(v.BusinessUnits), seq)
	}
}

const factColumns = `identity, class, name, algorithm, key_bits, issuer, subject, not_after, owner, application, business_unit,
	status, strength, quantum_vulnerable, out_of_policy, unknown_algorithm, migration_target, locations, observed_at, evidence, digest`

// applyChunk stages part of the pending import. A chunk of a superseded or
// completed import is ignored.
func (p *Projection) applyChunk(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	c, err := decode[ImportChunk](ev)
	if err != nil {
		return err
	}
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT coalesce(pending_import = $3, false) FROM estate_installations
		WHERE tenant_id = $1 AND installation_id = $2`, ev.TenantID, c.InstallationID, c.ImportID).Scan(&pending); err != nil || !pending {
		return ignoreNoRows(err)
	}
	facts := c.Facts
	for _, key := range c.Removed {
		facts = append(facts, Fact{Key: key, Removed: true})
	}
	rows, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO estate_facts_staging (tenant_id, installation_id, import_id, item_key, removed, `+factColumns+`)
		SELECT $1, $2, $3, r.item_key, r.removed, r.identity, r.class, r.name, r.algorithm, r.key_bits, r.issuer, r.subject, r.not_after,
			r.owner, r.application, r.business_unit, r.status, r.strength, r.quantum_vulnerable, r.out_of_policy, r.unknown_algorithm,
			r.migration_target, coalesce(r.locations, '{}'), r.observed_at, r.evidence, r.digest
		FROM jsonb_to_recordset($4::jsonb) AS r(item_key text, removed boolean, identity text, class text, name text, algorithm text,
			key_bits integer, issuer text, subject text, not_after timestamptz, owner text, application text, business_unit text,
			status text, strength text, quantum_vulnerable boolean, out_of_policy boolean, unknown_algorithm boolean,
			migration_target text, locations text[], observed_at timestamptz, evidence text, digest text)
		ON CONFLICT DO NOTHING`, ev.TenantID, c.InstallationID, c.ImportID, string(rows))
	return err
}

// applyCompleted swaps the staged changes in, in one transaction, and records a
// point of the installation's history.
func (p *Projection) applyCompleted(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	c, err := decode[ImportCompleted](ev)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE estate_installations SET pending_import = NULL, taken_at = $4, received_at = $5, digest = $6,
			missing = $7, last_attempt_at = $5, last_error = ''
		WHERE tenant_id = $1 AND installation_id = $2 AND pending_import = $3`,
		ev.TenantID, c.InstallationID, c.ImportID, c.TakenAt, ev.Time.UTC(), c.Digest, nonNil(c.Missing))
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	for _, query := range []string{
		`DELETE FROM estate_facts f USING estate_facts_staging s WHERE f.tenant_id = $1 AND f.installation_id = $2
			AND s.tenant_id = $1 AND s.installation_id = $2 AND s.import_id = $3 AND s.item_key = f.item_key`,
		`INSERT INTO estate_facts (tenant_id, installation_id, item_key, ` + factColumns + `)
			SELECT tenant_id, installation_id, item_key, ` + factColumns + ` FROM estate_facts_staging
			WHERE tenant_id = $1 AND installation_id = $2 AND import_id = $3 AND NOT removed`,
		`DELETE FROM estate_facts_staging WHERE tenant_id = $1 AND installation_id = $2 AND import_id = $3`,
	} {
		if _, err := tx.Exec(ctx, query, ev.TenantID, c.InstallationID, c.ImportID); err != nil {
			return err
		}
	}
	// A point is kept when a count changed, and at least one a day, so that the
	// line reaches back however often the installation is collected from.
	_, err = tx.Exec(ctx, `WITH now AS (SELECT count(*) AS items, count(*) FILTER (WHERE `+atRisk("f", "$3")+`) AS at_risk,
				count(*) FILTER (WHERE quantum_vulnerable) AS exposed, count(*) FILTER (WHERE unknown_algorithm) AS unknown
			FROM estate_facts f WHERE tenant_id = $1 AND installation_id = $2),
		last AS (SELECT at, items, at_risk, quantum_vulnerable, unknown_algorithm FROM estate_history
			WHERE tenant_id = $1 AND installation_id = $2 ORDER BY at DESC LIMIT 1)
		INSERT INTO estate_history (tenant_id, installation_id, at, items, at_risk, quantum_vulnerable, unknown_algorithm)
		SELECT $1, $2, $3, items, at_risk, exposed, unknown FROM now WHERE NOT EXISTS (SELECT 1 FROM last l
			WHERE l.at > $3::timestamptz - interval '1 day' AND (l.items, l.at_risk, l.quantum_vulnerable, l.unknown_algorithm)
				= (now.items, now.at_risk, now.exposed, now.unknown)) ON CONFLICT DO NOTHING`,
		ev.TenantID, c.InstallationID, ev.Time.UTC())
	return err
}

// atRisk is the one definition of "at risk": weak, out of policy, or expiring
// within 30 days of the given instant.
func atRisk(alias, at string) string {
	return `(` + alias + `.strength = 'weak' OR ` + alias + `.out_of_policy OR coalesce(` + alias + `.not_after < ` + at + `::timestamptz + interval '30 days', false))`
}

// record appends one event and projects it in one tenant transaction.
func record(ctx context.Context, st *store.Store, log *events.Log, tenantID, eventType string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	projection := NewProjection(st)
	return st.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		ev, err := log.Append(ctx, events.Event{Type: eventType, TenantID: tenantID, Data: data})
		if err != nil {
			return err
		}
		return projection.ApplyTx(ctx, tx, ev)
	})
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func ignoreNoRows(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}

func actorOf(ev eventspec.Event) string {
	if ev.Actor == nil {
		return ""
	}
	return ev.Actor.Subject
}
