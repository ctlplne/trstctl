// SPDX-License-Identifier: LicenseRef-trstctl-EE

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

// Uploads reads how far each installation's newest export is.
func (s *Service) Uploads(ctx context.Context, tenantID string) (map[string]Upload, error) {
	out := map[string]Upload{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT installation_id::text, state, source, received_at, data_taken_at, entries, to_record, recorded,
			added, changed, removed, unchanged, error FROM estate_uploads WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var u Upload
			if err := rows.Scan(&id, &u.State, &u.Source, &u.ReceivedAt, &u.TakenAt, &u.Entries, &u.ToRecord, &u.Recorded,
				&u.Added, &u.Changed, &u.Removed, &u.Unchanged, &u.Error); err != nil {
				return err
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
	out := Accepted{InstallationID: installationID, State: uploadQueued}
	if err := s.writable(); err != nil {
		return out, err
	}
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
		tag, err := tx.Exec(ctx, `INSERT INTO estate_uploads (tenant_id, installation_id, bundle, source, state, received_at, data_taken_at)
			VALUES ($1, $2, $3, $4, 'queued', $5, $6)
			ON CONFLICT (tenant_id, installation_id) DO UPDATE SET bundle = EXCLUDED.bundle, source = EXCLUDED.source, state = 'queued',
				received_at = EXCLUDED.received_at, data_taken_at = EXCLUDED.data_taken_at, claimed_at = NULL, entries = 0,
				to_record = 0, recorded = 0, added = 0, changed = 0, removed = 0, unchanged = false, error = ''
			WHERE estate_uploads.state <> 'working' OR estate_uploads.claimed_at < $7`,
			tenantID, installationID, raw, source, s.now(), out.DataTakenAt, s.now().Add(-uploadStale))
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
			WHERE tenant_id = $1 AND installation_id = (SELECT installation_id FROM estate_uploads
				WHERE tenant_id = $1 AND (state = 'queued' OR (state = 'working' AND claimed_at < $3))
				ORDER BY received_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING installation_id::text, source, bundle`, tenantID, s.now(), s.now().Add(-uploadStale)).Scan(&installationID, &source, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return installationID, source, raw, err
}

// ReadUploads works off every waiting export, one of each organization in turn, so that an
// organization that keeps on uploading holds up no other. Once the license has ended, what
// waits stays as it is.
func (s *Service) ReadUploads(ctx context.Context) error {
	if s.writable() != nil {
		return nil
	}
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
