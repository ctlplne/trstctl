// SPDX-License-Identifier: BUSL-1.1

package editionseam

import (
	"context"
	"encoding/json"
)

// PAMCaseRecordings is what a licensed case may do with the core's session
// recordings: read their frames, record that somebody read them, and place or
// release the free legal hold. The caller checks the person's rights first.
type PAMCaseRecordings interface {
	// Available reports whether this deployment serves session recordings.
	Available() bool
	Frames(ctx context.Context, tenantID, sessionID string, from, limit, maxBytes int) ([]json.RawMessage, int, error)
	// RecordRead records, as playback does, that actor read the recording.
	RecordRead(ctx context.Context, tenantID, sessionID, actor string) error
	SetLegalHold(ctx context.Context, tenantID, sessionID, actor string, hold bool, reason string) error
}
