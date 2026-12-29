// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
)

// refusalsBeforeNotice is how often a target may refuse the same work before the people who
// watch are told. A right that is being granted settles itself within two attempts.
const refusalsBeforeNotice = 3

// refusedByTarget keeps what a target answered beside the queued command, so that the job
// that waits says why, and tells the people who watch at the third refusal. what names the
// work, such as "writing app/db to the target prod".
func refusedByTarget(ctx context.Context, st *store.Store, m orchestrator.Message, what string, err error) error {
	words := secretsync.RefusalText(err)
	if words == "" || orchestrator.IsDeliveryDeferred(err) || st == nil || m.ID == 0 {
		return err
	}
	before, readErr := st.OutboxRefusalByID(ctx, m.TenantID, m.ID)
	if readErr != nil {
		return errors.Join(err, readErr)
	}
	refused := orchestrator.Refused(err, words)
	if before.Count+1 < refusalsBeforeNotice {
		return refused
	}
	key := "target-refuses:" + m.IdempotencyKey
	alert, encodeErr := json.Marshal(notify.Alert{
		Kind: notify.KindTargetRefuses, TenantID: m.TenantID, OperationID: key, Subject: what,
		Severity: notify.AlertSeverityWarning,
		Detail: "The target has refused " + what + " three times: " + words +
			". trstctl goes on trying; change the right or the setting that the target names.",
	})
	if encodeErr != nil {
		return errors.Join(err, encodeErr)
	}
	if noticeErr := st.EnqueueNoticeOnce(ctx, m.TenantID, notify.DestinationSecretSync, key, alert); noticeErr != nil {
		return errors.Join(refused, noticeErr)
	}
	return refused
}

// turnedDown reports that the provider answered and refused the request, as opposed to an
// answer that was lost or that may have followed a change.
func turnedDown(err error) bool {
	var status *cloudhttp.StatusError
	return errors.As(err, &status) && status.StatusCode >= 400 && status.StatusCode < 500 &&
		status.StatusCode != http.StatusRequestTimeout && status.StatusCode != http.StatusTooManyRequests
}
