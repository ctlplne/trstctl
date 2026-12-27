// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ProviderActionEvent is the history event of something a provider did in a customer from the
// deployment host.
func ProviderActionEvent(tenantID string, action projections.ProviderHostAction) (events.Event, error) {
	data, err := json.Marshal(action)
	if err != nil {
		return events.Event{}, err
	}
	return events.Event{Type: projections.EventProviderHostAction, TenantID: tenantID, Data: data,
		Actor: &events.Actor{Subject: action.By + " (provider)"}}, nil
}

// RecordProviderHostAction puts a provider's host command into the customer's history and tells
// the customer's administrators.
func (o *Orchestrator) RecordProviderHostAction(ctx context.Context, tenantID string, action projections.ProviderHostAction) error {
	event, err := ProviderActionEvent(tenantID, action)
	if err != nil {
		return err
	}
	recorded, err := o.log.Append(ctx, event)
	if err != nil {
		return fmt.Errorf("orchestrator: record the provider's host command: %w", err)
	}
	return o.QueueProviderNotice(ctx, tenantID, "host-action:"+recorded.ID, HostActionSentence(action))
}

// QueueProviderNotice tells the customer's administrators, by the workspace's channels, what
// their provider did or asks. key makes a retry converge on one notice.
func (o *Orchestrator) QueueProviderNotice(ctx context.Context, tenantID, key, sentence string) error {
	if o.outbox == nil {
		return nil
	}
	return QueueProviderNotice(ctx, o.store, o.outbox, tenantID, key, sentence)
}

// QueueProviderNotice is the same for a host command that runs without the control plane's
// orchestrator.
func QueueProviderNotice(ctx context.Context, st *store.Store, outbox *Outbox, tenantID, key, sentence string) error {
	admins, err := st.ListTenantMembersByRole(ctx, tenantID, "admin")
	if err != nil {
		return fmt.Errorf("orchestrator: read the administrators to notify: %w", err)
	}
	var recipients []notify.AlertRecipient
	for _, admin := range admins {
		if admin.Email != "" {
			recipients = append(recipients, notify.AlertRecipient{Kind: "administrator", Subject: admin.Subject, DisplayName: admin.DisplayName, Email: admin.Email})
		}
	}
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindProviderAccess, TenantID: tenantID, OperationID: "provider-" + key,
		Subject: "Your provider", Detail: sentence, Severity: notify.AlertSeverityWarning, EscalationRecipients: recipients})
	if err != nil {
		return err
	}
	return st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: notify.DestinationOwnership,
			IdempotencyKey: "provider:" + key, Payload: payload})
		return err
	})
}

// HostActionSentence says in words what a host command did.
func HostActionSentence(action projections.ProviderHostAction) string {
	what := map[string]string{
		projections.HostActionToken:       "made an access token for " + action.Subject,
		projections.HostActionSigninReset: "made a passphrase reset link for " + action.Subject,
		projections.HostActionGrant:       "changed what " + action.Subject + " may do to this workspace",
	}[action.Action]
	text := fmt.Sprintf("Your provider (%s) %s on its host. Reason: %s.", action.By, what, strings.TrimRight(action.Reason, "."))
	if len(action.Scopes) > 0 {
		text += " Rights: " + strings.Join(action.Scopes, ", ") + "."
	}
	if action.ExpiresAt != nil {
		text += " It ends " + action.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC") + "."
	}
	return text + " Open Home in the console to see it."
}
