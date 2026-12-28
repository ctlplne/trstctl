// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/projections"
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

func (p pamRecordingsSeam) SetLegalHold(ctx context.Context, tenantID, sessionID, actor string, hold bool, reason string) error {
	_, err := p.srv.SetPAMRecordingLegalHold(ctx, tenantID, sessionID, actor, hold, reason)
	return err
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
