// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
)

// QueueSignInNotice tells the administrators other than the one who did it that the way
// into the organization changed. key makes a retry converge on one notice.
func (o *Orchestrator) QueueSignInNotice(ctx context.Context, tenantID, key, by, sentence string) error {
	if o.outbox == nil {
		return nil
	}
	admins, err := o.store.ListTenantMembersByRole(ctx, tenantID, "admin")
	if err != nil {
		return fmt.Errorf("orchestrator: read the administrators to notify: %w", err)
	}
	var recipients []notify.AlertRecipient
	for _, admin := range admins {
		if admin.Email != "" && admin.Subject != by {
			recipients = append(recipients, notify.AlertRecipient{Kind: "administrator", Subject: admin.Subject, DisplayName: admin.DisplayName, Email: admin.Email})
		}
	}
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindSignInChanged, TenantID: tenantID, OperationID: "sign-in-" + key,
		Subject: "The sign-in of your organization", Detail: sentence, Severity: notify.AlertSeverityWarning, EscalationRecipients: recipients})
	if err != nil {
		return err
	}
	return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: notify.DestinationOwnership,
			IdempotencyKey: "sign-in:" + key, Payload: payload})
		return err
	})
}
