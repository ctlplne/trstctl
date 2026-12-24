// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// RecordEndpointContainmentFailure makes one signed non-stopped host result
// and its operator notification durable together. A retry after the NATS
// append uses the same event ID and reconstructs the missing SQL projection
// and outbox intent; it cannot silently create a different incident.
func (o *Orchestrator) RecordEndpointContainmentFailure(ctx context.Context,
	tenantID, eventID string, r store.ConnectorDeliveryReceipt) (store.ConnectorDeliveryReceipt, error) {
	if eventID == "" || r.ID == "" || r.OutboxID == nil || r.IdentityID == nil ||
		r.Destination != DestinationEndpointContainment || !containmentNeedsAlert(r.Status) ||
		r.Fingerprint == "" {
		return store.ConnectorDeliveryReceipt{}, errors.New("orchestrator: containment failure needs an exact receipt, job, identity and leaf")
	}
	pl := projections.ConnectorDeliveryRecorded{
		ID: r.ID, OutboxRef: projections.EventOutboxRefOf(tenantID, r.OutboxID), IdentityID: r.IdentityID,
		Destination: r.Destination, Connector: r.Connector, Target: r.Target,
		Fingerprint: r.Fingerprint, Status: r.Status, Attempts: r.Attempts,
		Reason: r.Reason, Detail: r.Detail, IdempotencyKey: r.IdempotencyKey,
	}
	payload, err := json.Marshal(pl)
	if err != nil {
		return store.ConnectorDeliveryReceipt{}, err
	}
	var retained events.Event
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if o.outbox == nil {
			return errors.New("orchestrator: containment notification outbox is unavailable")
		}
		var err error
		retained, err = o.log.Append(ctx, events.Event{ID: eventID,
			Type: projections.EventConnectorDeliveryRecorded, TenantID: tenantID,
			SchemaVersion: projections.ConnectorDeliveryRefSchemaVersion, Data: payload})
		if err != nil {
			return err
		}
		if retained.ID != eventID || retained.TenantID != tenantID ||
			retained.Type != projections.EventConnectorDeliveryRecorded || !projections.SameOutboxEventBytes(tenantID, retained.Data, payload, "outbox_id") {
			return fmt.Errorf("%w: containment failure event differs from retained receipt", store.ErrIdempotencyConflict)
		}
		if err := o.proj.ApplyTx(ctx, tx, retained); err != nil {
			return err
		}
		_, err = o.enqueueContainmentFailureAlert(ctx, tx, tenantID, eventID, pl)
		return err
	})
	if err != nil {
		return store.ConnectorDeliveryReceipt{}, err
	}
	r.TenantID, r.EventSequence = tenantID, retained.Sequence
	r.CreatedAt, r.UpdatedAt = retained.Time, retained.Time
	return r, nil
}

// enqueueContainmentFailureAlert queues the alert of one failed try and reports whether it was new.
// The tries of one containment share a receipt. The first raises its alert under the receipt's key;
// a later one that ends differently is another message and takes the key of its own event. Were it
// refused as a conflict, the host's report would never be taken, and the agent, which repeats a
// report until it is, would do no other work.
func (o *Orchestrator) enqueueContainmentFailureAlert(ctx context.Context, tx pgx.Tx, tenantID, eventID string,
	pl projections.ConnectorDeliveryRecorded) (bool, error) {
	entry, err := endpointContainmentFailureAlertEntry(tenantID, pl)
	if err != nil {
		return false, err
	}
	inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, entry)
	var taken *OutboxCommandConflictError
	if !errors.As(err, &taken) {
		return inserted, err
	}
	var alert notify.Alert
	if err := json.Unmarshal(entry.Payload, &alert); err != nil {
		return false, err
	}
	entry.IdempotencyKey += ":" + eventID
	alert.OperationID = entry.IdempotencyKey
	if entry.Payload, err = json.Marshal(alert); err != nil {
		return false, err
	}
	return o.outbox.EnqueueIfAbsent(ctx, tx, entry)
}

func endpointContainmentFailureAlertEntry(tenantID string, pl projections.ConnectorDeliveryRecorded) (Entry, error) {
	if tenantID == "" || pl.ID == "" || pl.OutboxRef == nil || pl.IdentityID == nil ||
		pl.Destination != DestinationEndpointContainment || !containmentNeedsAlert(pl.Status) {
		return Entry{}, errors.New("orchestrator: containment failure alert has no exact failed job")
	}
	key := "containment-failed:" + pl.ID
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindEndpointContainmentFailed, TenantID: tenantID,
		OperationID: key, IdentityID: *pl.IdentityID, Subject: pl.Target,
		Severity: notify.AlertSeverityCritical, CertificateFingerprint: pl.Fingerprint,
		DeploymentReceiptID: pl.ID,
		Detail:              containmentFailureDetail(pl),
	})
	if err != nil {
		return Entry{}, err
	}
	return Entry{TenantID: tenantID, Destination: notify.DestinationContainment,
		IdempotencyKey: key, Payload: payload}, nil
}

// The event log remains the recovery source if a process dies after append but
// before PostgreSQL commits the failure receipt and notification together.
func (o *Orchestrator) reconcileEndpointContainmentFailureAlert(ctx context.Context, ev events.Event) (int, error) {
	if err := projections.ValidateSchemaVersion(ev); err != nil {
		return 0, err
	}
	var pl projections.ConnectorDeliveryRecorded
	if err := json.Unmarshal(ev.Data, &pl); err != nil {
		return 0, err
	}
	if pl.Destination != DestinationEndpointContainment || !containmentNeedsAlert(pl.Status) {
		return 0, nil
	}
	var inserted bool
	err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		var err error
		inserted, err = o.enqueueContainmentFailureAlert(ctx, tx, ev.TenantID, ev.ID, pl)
		return err
	})
	if inserted {
		return 1, err
	}
	return 0, err
}

// keyCompromiseRequestKeyPrefix starts the incident key the console gives a
// reviewed key-compromise response. An API caller that chose another key
// already holds it, so only these keys are repeated in the alert.
const keyCompromiseRequestKeyPrefix = "identity-compromise-"

// containmentHostReasons are the closed refusal reasons the server records for
// a shipped agent's signed refusal. Anything else is not repeated in the alert.
var containmentHostReasons = map[string]bool{
	"host rejected the queued containment intent":                        true,
	"host profile has no containment binding for this exact target":      true,
	"host containment profile is unusable":                               true,
	"host containment executor is unavailable":                           true,
	"host containment probe could not run or confirm the listener state": true,
	"host containment report could not be encoded":                       true,
}

// containmentFailureDetail says what the host answered, in the server's own
// closed words, and how to reopen a combined key-compromise response.
func containmentFailureDetail(pl projections.ConnectorDeliveryRecorded) string {
	detail := "The host did not prove that the named certificate stopped serving."
	switch pl.Status {
	case servedstatus.ConnectorContainmentDifferentLeaf:
		detail += " Host answer: the listener serves a different certificate than the reviewed leaf, so nothing was stopped."
	case servedstatus.ConnectorContainmentUnverified:
		detail += " Host answer: the stop action ran, but the listener state could not be confirmed."
	default:
		var refusal struct {
			Reason string `json:"reason"`
			Agent  string `json:"agent"`
			Report struct {
				StopStatus string `json:"stop_status"`
			} `json:"report"`
		}
		if json.Unmarshal([]byte(pl.Detail), &refusal) == nil && containmentHostReasons[refusal.Reason] {
			detail += " Host answer: " + refusal.Reason + "."
		}
		if relay.ValidStopStatus(refusal.Report.StopStatus) && refusal.Report.StopStatus != "" {
			detail += " The stop action ended with " + refusal.Report.StopStatus + "; its output is in the failure log of agent " +
				refusal.Agent + " on its host (trstctl-agent --show-deploy-failures, step \"" + relay.DeployStepContainmentStop + "\")."
		}
	}
	detail += " Inspect the signed containment receipt and listener. Correct the host profile or service, then review a fresh containment preview and submit a new idempotency key. Publish and verify CA revocation separately."
	if pl.IdentityID != nil && strings.HasPrefix(pl.IdempotencyKey, keyCompromiseRequestKeyPrefix) {
		detail += " Resume this key-compromise response at /certificates?tab=crlct&incident_identity=" +
			url.QueryEscape(*pl.IdentityID) + "&incident_key=" + url.QueryEscape(pl.IdempotencyKey) + "."
	}
	return detail
}

func containmentNeedsAlert(status string) bool {
	switch status {
	case servedstatus.ConnectorContainmentFailed,
		servedstatus.ConnectorContainmentUnverified,
		servedstatus.ConnectorContainmentDifferentLeaf:
		return true
	default:
		return false
	}
}
