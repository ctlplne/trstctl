// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// Return evidence for the signed-in reader. The GET route has already scoped
// the inbox and masked the outbox ID. Never parse the ID as a JSON number or
// construct a new ID from internal counters, names or email addresses.
func mcpNotificationFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var row struct {
		notificationResponse
		Count *int `json:"attempts"`
	}
	invalid := errors.New("invalid notification inventory row")
	if json.Unmarshal(raw, &row) != nil || row.CreatedAt.IsZero() || row.Count == nil || *row.Count < 0 {
		return mcpserver.Finding{}, invalid
	}
	id, err := strconv.ParseInt(row.ID, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != row.ID {
		return mcpserver.Finding{}, invalid
	}
	status, err := parseNotificationStatus(row.Status)
	if err != nil || status == "" || status != row.Status {
		return mcpserver.Finding{}, invalid
	}
	// A reader can open a pending notice. A later failed delivery remains in
	// the retry queue. Only report a recorded delivery when there is evidence.
	delivery := status
	if status == "read" {
		delivery = "pending"
		if row.DeliveredAt != nil {
			delivery = "sent"
		}
	}
	attrs := map[string]string{
		"notification_id": row.ID, "kind": mcpNoticeKind(row.Kind), "status": status, "delivery_status": delivery,
		"attempts": strconv.Itoa(*row.Count), "has_retry_history": strconv.FormatBool(row.HasRetryHistory),
		"created_at": row.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	switch row.Severity {
	case notify.AlertSeverityLow, notify.AlertSeverityInformational, notify.AlertSeverityWarning, notify.AlertSeverityCritical:
		attrs["severity"] = row.Severity
	}
	if row.LastError != "" {
		attrs["failure_class"] = store.NotificationFailureClass(row.LastError)
	}
	for k, v := range map[string]string{"identity_id": row.IdentityID, "owner_id": row.OwnerID, "certificate_id": row.CertificateID} {
		if ref, err := guuid.Parse(v); err == nil && ref != guuid.Nil && ref.String() == v {
			attrs[k] = v
		}
	}
	setTime := func(k string, v *time.Time) {
		if v != nil && !v.IsZero() {
			attrs[k] = v.UTC().Format(time.RFC3339Nano)
		}
	}
	setTime("read_at", row.ReadAt)
	setTime("delivered_at", row.DeliveredAt)
	setTime("not_after", row.NotAfter)
	if r := row.Response; r != nil {
		switch r.State {
		case "waiting", "accepted", "handed_off", "escalated", "changed", "exhausted", "resolved":
			attrs["response_state"] = r.State
		default:
			return mcpserver.Finding{}, invalid
		}
		attrs["assigned_to_you"] = strconv.FormatBool(r.Assigned)
		setTime("response_due_at", &r.DueAt)
		setTime("accepted_at", r.AcceptedAt)
		setTime("decided_at", r.At)
	}
	return mcpInventoryRecord("notification", row.ID, "notifications", "Notification "+row.ID, row.CreatedAt, attrs), nil
}

// The original alert can contain producer-specific strings. Let only the
// public event vocabulary reach the assistant.
func mcpNoticeKind(kind string) string {
	switch kind {
	case notify.KindCertificateExpiry, notify.KindRenewalFailed, notify.KindRenewalRecovered, notify.KindRevokedInService, notify.KindUnexpectedIssuance,
		notify.KindCredentialDrift, notify.KindHostFileChanged, notify.KindCompromiseDeclared, notify.KindEmergencyCertificate, notify.KindResponseIntegration, notify.KindNotificationChannelTest,
		notify.KindApprovalRequest, notify.KindEmergencyAccess, notify.KindEmergencyRespondersChanged, notify.KindSigningKeyStopped,
		notify.KindEndpointVerificationFailed, notify.KindEndpointUnreachable, notify.KindCAHorizon,
		notify.KindCAValidityCompression, notify.KindRevocationHealth, notify.KindOwnershipReattestation,
		notify.KindOwnershipHandoff, notify.KindOwnershipRoleRequest, notify.KindAccessReviewWaiting, notify.KindCaseHoldEnded, notify.KindKeyCompromised, notify.KindProviderAccess, notify.KindSitesHandedOver, notify.KindComplianceReportReady, notify.KindRestoreDrillFailed,
		notify.KindRestoreDrillSkipped, notify.KindRestoreDrillObjective, notify.KindUrgentRisk,
		notify.KindSessionRiskAlert, notify.KindRecordingIncomplete, notify.KindCheckoutRotationBlocked,
		notify.KindSessionAccountRotationBlocked, notify.KindHoneyTokenTriggered, notify.KindHoneyTokenWatchGap,
		notify.KindEndpointContainmentFailed, notify.KindAgentResultNotRecorded, notify.KindHeldKeyNotProven, notify.KindAgentKeyReused, notify.KindAgentOffline, notify.KindChannelFailing, notify.KindCertificateEnded, notify.KindDeliveryFailed, notify.KindCAReplacement, notify.KindScopedSyncDeliveryFailed, notify.KindBillingSyncHeld, notify.KindTargetRefuses, notify.KindSecretChangedOutside,
		notify.KindBillingSyncFailed, notify.KindPSATicketFailed, notify.KindValidationRecordLeft, notify.KindRevocationRefused, notify.KindCMDBConflict, notify.KindPolicyDrift:
		return kind
	default:
		return "other"
	}
}
