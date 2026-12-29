// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/pamholds"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// pamRecordingsSeam hands the licensed recording search the recordings of the
// broker, which is assembled after the API.
type pamRecordingsSeam struct{ srv *Server }

func (p pamRecordingsSeam) Available() bool {
	return p.srv.pam != nil && p.srv.pam.recordings != nil
}

func (p pamRecordingsSeam) Frames(ctx context.Context, tenantID, sessionID string, from, limit, maxBytes int) ([]json.RawMessage, int, error) {
	if !p.Available() {
		return nil, from, api.ErrPAMUnavailable
	}
	return p.srv.pam.recordingFrames(ctx, tenantID, sessionID, from, limit, maxBytes)
}

func (p pamRecordingsSeam) RecordSearch(ctx context.Context, tenantID string, search projections.PAMRecordingSearched) error {
	if !p.Available() {
		return api.ErrPAMUnavailable
	}
	return p.srv.pam.appendDeterministic(ctx, tenantID, uuid.NewString(), projections.EventPAMRecordingSearched, search)
}

// RecordRead records that a licensed case read the recording, as playback does.
func (p pamRecordingsSeam) RecordRead(ctx context.Context, tenantID, sessionID, actor string) error {
	if !p.Available() {
		return api.ErrPAMUnavailable
	}
	return p.srv.pam.recordRead(ctx, tenantID, sessionID, actor, "frames")
}

func (p pamRecordingsSeam) HoldForCase(ctx context.Context, tenantID, sessionID, actor, caseID string) error {
	return p.srv.withPAMRecording(ctx, tenantID, sessionID, func(ctx context.Context, book pamholds.Book, rec store.PAMRecording) error {
		if rec.Status == "deleted" {
			return fmt.Errorf("%w: the recording was deleted by retention", api.ErrPAMTerminal)
		}
		return book.Place(ctx, rec, actor, caseID, "", "")
	})
}

func (p pamRecordingsSeam) ReleaseForCase(ctx context.Context, tenantID, sessionID, actor, caseID string) error {
	return p.srv.withPAMRecording(ctx, tenantID, sessionID, func(ctx context.Context, book pamholds.Book, rec store.PAMRecording) error {
		_, err := book.Remove(ctx, rec, actor, func(h store.PAMRecordingHold) bool { return h.CaseID == caseID })
		return err
	})
}

// pamRecordingSearchOption attaches the licensed search, or nothing.
func (s *Server) pamRecordingSearchOption(d Deps) api.Option {
	if d.PAMRecordingSearchFactory == nil {
		return api.WithPAMRecordingSearch(nil)
	}
	return api.WithPAMRecordingSearch(d.PAMRecordingSearchFactory(editionseam.PAMRecordingSearchDeps{
		Store: d.Store, Recordings: pamRecordingsSeam{srv: s},
	}))
}
