// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/tenantview"
)

// Both histories are newest first. The row ID breaks timestamp ties
// without shifting the next page when new rows arrive.
func pamHistoryPosition(limit int, cursor string) (*time.Time, string, error) {
	if limit < 1 || limit > 100 {
		return nil, "", fmt.Errorf("%w: page size must be 1-100", api.ErrPAMInvalid)
	}
	var before *time.Time
	beforeID := ""
	if cursor != "" {
		if len(cursor) > 256 {
			return nil, "", api.ErrPAMInvalid
		}
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, "", api.ErrPAMInvalid
		}
		parts := strings.Split(string(raw), "|")
		if len(parts) != 2 {
			return nil, "", api.ErrPAMInvalid
		}
		at, err := time.Parse(time.RFC3339Nano, parts[0])
		if err != nil {
			return nil, "", api.ErrPAMInvalid
		}
		id, err := uuid.Parse(parts[1])
		if err != nil || id == uuid.Nil || id.String() != parts[1] {
			return nil, "", api.ErrPAMInvalid
		}
		before = &at
		beforeID = parts[1]
	}
	return before, beforeID, nil
}

func pamHistoryCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(time.RFC3339Nano) + "|" + id))
}

func (s *pamService) ListPAMCommandActions(ctx context.Context, tenantID, sessionID string, limit int, cursor string) ([]api.PAMCommandAction, string, error) {
	if !validUUID(sessionID) {
		return nil, "", api.ErrPAMInvalid
	}
	if _, err := s.store.GetPAMSession(ctx, tenantID, sessionID); err != nil {
		return nil, "", err
	}
	before, beforeID, err := pamHistoryPosition(limit, cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.store.ListPAMCommandActions(ctx, tenantID, sessionID, limit+1, before, beforeID)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = pamHistoryCursor(last.ObservedAt, last.ID)
	}
	items := make([]api.PAMCommandAction, 0, len(rows))
	for _, r := range rows {
		effective := r.Status
		if effective == "pending" && r.ReviewExpiresAt != nil && !s.clock().Before(*r.ReviewExpiresAt) {
			effective = "review_deadline_elapsed"
		}
		// C0543: the job is shown by the tenant's own form of its row ID.
		items = append(items, api.PAMCommandAction{Decision: shownPAMDecision(tenantID, r.Decision), SourceEventID: r.SourceEventID, ApprovalRequestID: r.ApprovalRequestID, ApprovalIntentDigest: r.ApprovalIntentDigest, EffectiveStatus: effective})
	}
	return items, next, nil
}

func (s *Server) ListPAMCommandActions(ctx context.Context, tenantID, sessionID string, limit int, cursor string) ([]api.PAMCommandAction, string, error) {
	if s.pam == nil {
		return nil, "", api.ErrPAMUnavailable
	}
	return s.pam.ListPAMCommandActions(ctx, tenantID, sessionID, limit, cursor)
}

// shownPAMDecision is a stored decision with its agent job shown by the
// tenant's own form of the outbox row ID.
func shownPAMDecision(tenantID string, d accessrules.Decision) accessrules.Decision {
	d.JobID = tenantview.MaskID(tenantID, tenantview.OutboxID, d.JobID)
	return d
}
