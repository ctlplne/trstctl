// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

// observeAttemptsBeforeSkip is how many attempts an alert waits for its
// observers before its channels go ahead without them: a PSA ticket must not
// hold back the alert's own channels for long.
const observeAttemptsBeforeSkip = 3

// observeAlert hands a notification row's alert to the attached observers
// before its channels see it (MSP-3). An observer error retries the row a few
// times; after that the channels go ahead and the error is logged.
func (d *issuanceDispatcher) observeAlert(ctx context.Context, m orchestrator.Message) error {
	if len(d.alertObservers) == 0 {
		return nil
	}
	var alert notify.Alert
	if json.Unmarshal(m.Payload, &alert) != nil {
		return nil
	}
	if alert.TenantID == "" {
		alert.TenantID = m.TenantID
	}
	if alert.TenantID != m.TenantID {
		return nil
	}
	for _, observer := range d.alertObservers {
		err := observer.ObserveAlert(ctx, m.TenantID, m.IdempotencyKey, alert)
		if err == nil {
			continue
		}
		if m.Attempts < observeAttemptsBeforeSkip {
			return fmt.Errorf("server: observe alert: %w", err)
		}
		slog.Default().Warn("an alert observer failed; the alert's channels go ahead without it",
			"destination", m.Destination, "kind", alert.Kind, "attempt", m.Attempts)
	}
	return nil
}
