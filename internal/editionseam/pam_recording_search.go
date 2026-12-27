// SPDX-License-Identifier: BUSL-1.1

package editionseam

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// PAMRecordings is what a licensed search may do with the core's session
// recordings: read their frames page by page and record that it searched.
type PAMRecordings interface {
	// Available reports whether this deployment serves session recordings.
	Available() bool
	Frames(ctx context.Context, tenantID, sessionID string, from, limit, maxBytes int) ([]json.RawMessage, int, error)
	RecordSearch(ctx context.Context, tenantID string, search projections.PAMRecordingSearched) error
}

type PAMRecordingSearchDeps struct {
	Store      *store.Store
	Recordings PAMRecordings
}

// PAMRecordingSearchFactory is attached only by the licensed composition root.
type PAMRecordingSearchFactory func(PAMRecordingSearchDeps) api.PAMRecordingSearchService
