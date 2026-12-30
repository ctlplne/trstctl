// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// An export of 100,000 entries takes longer to work off than a request may last,
// so it is checked when it arrives, kept, and read by the worker, which says how
// far it is. A worker that stops leaves it for the next one.

const (
	uploadHeld    = "held"
	uploadQueued  = "queued"
	uploadWorking = "working"
	uploadDone    = "done"
	uploadFailed  = "failed"

	// A reader that has not reported for this long is gone.
	uploadStale = 90 * time.Second
	uploadBeat  = 15 * time.Second
)

// Upload is how far the newest export of one installation is.
type Upload struct {
	State      string    `json:"state"`
	Source     string    `json:"source"`
	ReceivedAt time.Time `json:"received_at"`
	TakenAt    time.Time `json:"data_taken_at"`
	Entries    int       `json:"entries"`
	ToRecord   int       `json:"to_record"`
	Recorded   int       `json:"recorded"`
	Added      int       `json:"added"`
	Changed    int       `json:"changed"`
	Removed    int       `json:"removed"`
	Unchanged  bool      `json:"unchanged"`
	Error      string    `json:"error,omitempty"`
}

// Accepted answers that an export arrived and will be read.
type Accepted struct {
	InstallationID string    `json:"installation_id"`
	DataTakenAt    time.Time `json:"data_taken_at"`
	State          string    `json:"state"`
}

// An old spool entry has no matching receipt. Scheduled work also needs
// the exact schedule under which it was collected. A later opt-in must
// never revive bundles that were waiting when that schedule was stopped.
// Both aliases are scoped to the same tenant and installation by each query.
const authorizedUpload = `u.authorized_at IS NOT NULL AND u.authorized_at = u.received_at
	AND i.removed_at IS NULL AND (u.schedule_sequence IS NULL OR
		(i.schedule_enabled AND i.schedule_sequence > 0 AND i.schedule_sequence = u.schedule_sequence))`

// Uploads reads how far each installation's newest export is.
func (s *Service) Uploads(ctx context.Context, tenantID string) (map[string]Upload, error) {
	out := map[string]Upload{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT u.installation_id::text, u.state, u.source, u.received_at, u.data_taken_at, u.entries, u.to_record, u.recorded,
				u.added, u.changed, u.removed, u.unchanged, u.error, `+authorizedUpload+`
			FROM estate_uploads u JOIN estate_installations i ON i.tenant_id = $1 AND i.installation_id = u.installation_id
			WHERE u.tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var u Upload
			var authorized bool
			if err := rows.Scan(&id, &u.State, &u.Source, &u.ReceivedAt, &u.TakenAt, &u.Entries, &u.ToRecord, &u.Recorded,
				&u.Added, &u.Changed, &u.Removed, &u.Unchanged, &u.Error, &authorized); err != nil {
				return err
			}
			if !authorized && (u.State == uploadQueued || u.State == uploadWorking) {
				u.State = uploadHeld
				u.Error = "This export is on hold. Submit a signed file again or request a new collection."
			}
			out[id] = u
		}
		return rows.Err()
	})
	return out, err
}

// Receive checks an export's signature, agreement and date and keeps it for the
// worker. What can be refused without reading the document is refused at once.
func (s *Service) Receive(ctx context.Context, tenantID, installationID string, bundle Bundle, source string) (Accepted, error) {
	if source != MethodFile {
		return Accepted{}, refuse("A network export requires an authorized collection.")
	}
	return s.receive(ctx, tenantID, installationID, bundle, source, nil)
}

func (s *Service) receive(ctx context.Context, tenantID, installationID string, bundle Bundle, source string, schedule *int64) (Accepted, error) {
	out := Accepted{InstallationID: installationID, State: uploadQueued}
	i, err := (Register{s.Store}).Installation(ctx, tenantID, installationID)
	if err != nil {
		return out, err
	}
	header, _, err := verify(i, bundle, s.now())
	if err != nil {
		return out, err
	}
	out.DataTakenAt = header.TakenAt.UTC().Truncate(time.Microsecond)
	newest, err := s.newest(ctx, tenantID, i.ShareID)
	if err != nil {
		return out, err
	}
	if newest != nil && out.DataTakenAt.Before(*newest) {
		return out, older(out.DataTakenAt, *newest)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return out, err
	}
	var kept int64
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO estate_uploads (tenant_id, installation_id, bundle, source, state, received_at, data_taken_at, authorized_at, schedule_sequence)
			VALUES ($1, $2, $3, $4, 'queued', $5, $6, $5, $8)
			ON CONFLICT (tenant_id, installation_id) DO UPDATE SET bundle = EXCLUDED.bundle, source = EXCLUDED.source, state = 'queued',
				authorized_at = EXCLUDED.authorized_at, schedule_sequence = EXCLUDED.schedule_sequence,
				received_at = EXCLUDED.received_at, data_taken_at = EXCLUDED.data_taken_at, claimed_at = NULL, entries = 0,
				to_record = 0, recorded = 0, added = 0, changed = 0, removed = 0, unchanged = false, error = ''
			WHERE estate_uploads.state <> 'working' OR estate_uploads.claimed_at < $7
				OR estate_uploads.authorized_at IS DISTINCT FROM estate_uploads.received_at`,
			tenantID, installationID, raw, source, s.now(), out.DataTakenAt, s.now().Add(-uploadStale), schedule)
		kept = tag.RowsAffected()
		return err
	})
	if err == nil && kept == 0 {
		err = refuseAs(http.StatusConflict, "The last export of %s is still being read. Wait until it is done, then send this one.", i.Name)
	}
	return out, err
}

// claim takes one waiting export of a tenant, or one whose reader stopped.
func (s *Service) claim(ctx context.Context, tenantID string) (installationID, source string, raw []byte, err error) {
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE estate_uploads SET state = 'working', claimed_at = $2
			WHERE tenant_id = $1 AND installation_id = (SELECT u.installation_id FROM estate_uploads u
				JOIN estate_installations i ON i.tenant_id = $1 AND i.installation_id = u.installation_id
				WHERE u.tenant_id = $1 AND (u.state = 'queued' OR (u.state = 'working' AND u.claimed_at < $3))
					AND `+authorizedUpload+`
				ORDER BY u.received_at LIMIT 1 FOR UPDATE OF u, i SKIP LOCKED)
			RETURNING installation_id::text, source, bundle`, tenantID, s.now(), s.now().Add(-uploadStale)).Scan(&installationID, &source, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return installationID, source, raw, err
}

// ReadUploads works off every waiting export, one of each organization in turn, so that an
// organization that keeps on uploading holds up no other.
func (s *Service) ReadUploads(ctx context.Context) error {
	tenants, err := s.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for len(tenants) > 0 && ctx.Err() == nil {
		waiting := tenants[:0]
		for _, t := range tenants {
			if ctx.Err() != nil {
				break
			}
			id, source, raw, err := s.claim(ctx, t.TenantID)
			if err == nil && id != "" {
				err = s.readUpload(ctx, t.TenantID, id, source, raw)
				if err == nil {
					waiting = append(waiting, t)
				}
			}
			failures = append(failures, err)
		}
		tenants = waiting
	}
	return errors.Join(failures...)
}

func (s *Service) update(ctx context.Context, tenantID, query string, args ...any) error {
	return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, query, append([]any{tenantID}, args...)...)
		return err
	})
}

// readUpload reads one claimed export and records how it went.
func (s *Service) readUpload(ctx context.Context, tenantID, installationID, source string, raw []byte) error {
	// The import is recorded in the name of the system, under its own identifier.
	work := uuid.NewString()
	beating, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(uploadBeat)
		defer ticker.Stop()
		for {
			select {
			case <-beating.Done():
				return
			case <-ticker.C:
				if err := s.update(beating, tenantID, `UPDATE estate_uploads SET claimed_at = $3
					WHERE tenant_id = $1 AND installation_id = $2 AND state = 'working'`, installationID, s.now()); err != nil && beating.Err() == nil && s.Logger != nil {
					s.Logger.Warn("estate reader could not report", slog.String("work", work), slog.String("error", err.Error()))
				}
			}
		}
	}()
	defer func() {
		stop()
		<-done
	}()
	var bundle Bundle
	var out Imported
	err := json.Unmarshal(raw, &bundle)
	if err == nil {
		last := time.Time{}
		out, err = s.read(ctx, tenantID, installationID, bundle, func(entries, toRecord, recorded int) {
			if time.Since(last) < time.Second && recorded < toRecord {
				return
			}
			last = time.Now()
			if err := s.update(ctx, tenantID, `UPDATE estate_uploads SET entries = $3, to_record = $4, recorded = $5, claimed_at = $6
				WHERE tenant_id = $1 AND installation_id = $2`, installationID, entries, toRecord, recorded, s.now()); err != nil && s.Logger != nil {
				s.Logger.Warn("estate progress was not recorded", slog.String("error", err.Error()))
			}
		})
	}
	if ctx.Err() != nil {
		// Stopping: the next reader takes it over.
		return nil
	}
	if err != nil {
		sentence := s.sentence(installationID, err)
		if source == MethodNetwork {
			if err := s.collectFailed(ctx, tenantID, installationID, sentence); err != nil {
				return err
			}
		}
		return s.update(ctx, tenantID, `UPDATE estate_uploads SET state = 'failed', bundle = NULL, error = $3
			WHERE tenant_id = $1 AND installation_id = $2`, installationID, sentence)
	}
	return s.update(ctx, tenantID, `UPDATE estate_uploads SET state = 'done', bundle = NULL, added = $3, changed = $4, removed = $5, unchanged = $6
		WHERE tenant_id = $1 AND installation_id = $2`, installationID, out.Added, out.Changed, out.Removed, out.Unchanged)
}

// sentence says why something failed, without what only an operator should see.
func (s *Service) sentence(installationID string, err error) string {
	var said refusal
	if errors.As(err, &said) {
		return said.sentence
	}
	if s.Logger != nil {
		s.Logger.Warn("estate data could not be kept", slog.String("installation", installationID), slog.String("error", err.Error()))
	}
	return "The data arrived but could not be kept. Send it again."
}
