// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// RestoreNotice tells administrators that this deployment was restored from a
// backup and that what happened after the backup is undone.
type RestoreNotice struct {
	// Pending is true until an administrator confirms the notice.
	Pending bool `json:"pending"`
	// CutAt is the moment the backup was cut: the deployment went back to it.
	CutAt          string `json:"cut_at,omitempty"`
	RestoredAt     string `json:"restored_at,omitempty"`
	AcknowledgedAt string `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string `json:"acknowledged_by,omitempty"`
	Guidance       string `json:"guidance,omitempty"`
}

const restoreNoticeGuidance = "Whatever was revoked, removed or changed after the backup is undone: a revoked certificate is active again, " +
	"and a person or token that you removed can sign in again. Check revocations first, then people and tokens, " +
	"then certificates issued after the backup, then settings. The checklist is in docs/disaster-recovery.md, section \"After a restore\"."

func restoreNoticeView(n *store.RestoreNotice) RestoreNotice {
	if n == nil {
		return RestoreNotice{}
	}
	view := RestoreNotice{
		Pending: n.AcknowledgedAt == nil,
		CutAt:   n.CutAt.UTC().Format(time.RFC3339), RestoredAt: n.RestoredAt.UTC().Format(time.RFC3339),
		AcknowledgedBy: n.AcknowledgedBy,
	}
	if n.AcknowledgedAt != nil {
		view.AcknowledgedAt = n.AcknowledgedAt.UTC().Format(time.RFC3339)
	}
	if view.Pending {
		view.Guidance = restoreNoticeGuidance
	}
	return view
}

func (a *API) getRestoreNotice(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	notice, err := a.store.LatestRestoreNotice(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, restoreNoticeView(notice))
}

func (a *API) acknowledgeRestoreNotice(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		notice, err := a.store.LatestRestoreNotice(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		if notice != nil && notice.AcknowledgedAt == nil {
			if err := a.orch.AcknowledgeRestoreNotice(ctx, tenantID, notice.CutAt, time.Now()); err != nil {
				return 0, nil, err
			}
			if notice, err = a.store.LatestRestoreNotice(ctx, tenantID); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusOK, restoreNoticeView(notice), nil
	})
}
