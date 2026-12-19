import type { Notification } from "@/lib/api";

export function notificationSubject(
  notification: Notification,
  t: (key: "assistant.records.noticeOwnership" | "assistant.records.noticeHandoff") => string,
): string {
  if (notification.subject) return notification.subject;
  if (notification.kind === "ownership.reattestation_requested") return t("assistant.records.noticeOwnership");
  if (notification.kind === "ownership.handoff") return t("assistant.records.noticeHandoff");
  return notification.certificate_id || notification.destination;
}

// A later escalation may follow an acceptance when the responder
// loses permission. Do not tell the operator that nobody replied.
export function expiryResponseLabel(response: NonNullable<Notification["response"]>, ownerID: Notification["owner_id"]) {
  if (response.state === "accepted" && response.recovery?.state === "resolved") return "notifications.response.resolved";
  if (response.state === "accepted" && response.recovery?.state === "reopened") return "notifications.response.reopened";
  if (response.accepted_at && response.state === "escalated") return "notifications.response.accessEscalated";
  if (response.accepted_at && response.state === "exhausted") return "notifications.response.accessExhausted";
  if (response.state === "exhausted" && !ownerID) return "notifications.response.unassignedExhausted";
  return `notifications.response.${response.state}` as const;
}

export function inactiveExpiryReminder(notification: Notification): boolean {
  return notification.last_error === "notification_expiry_reopening_inactive";
}

export function canRetryDelivery(notification: Notification): boolean {
  return notification.status === "dead" && !inactiveExpiryReminder(notification) && notification.last_error !== "notification_test_destination_changed";
}

export function deliveryFailureKey(reason: Notification["last_error"]) {
  if (reason === "notification_expiry_reopening_inactive") return "notifications.failure.inactiveReminder";
  if (reason === "notification_test_destination_changed") return "notifications.failure.changed";
  if (reason === "notification_destination_blocked") return "notifications.failure.blocked";
  if (reason === "notification_expiry_contact_changed") return "notifications.failure.expiryContact";
  if (reason === "notification_receiver_not_configured") return "notifications.failure.missing";
  return null;
}

export function heldExpiry(notification: Notification): boolean {
  return notification.last_error === "notification_expiry_contact_changed" && notification.status !== "sent";
}

// An inbox read can mask a pending outbox status. Reading never proves
// delivery, and only an exhausted command may be manually requeued.
export function retryingDelivery(notification: Notification): boolean {
  return (
    (notification.status === "pending" || notification.status === "read") &&
    !notification.delivered_at &&
    !!notification.last_error &&
    !inactiveExpiryReminder(notification) &&
    !heldExpiry(notification)
  );
}

export function deliveryProblem(notification: Notification): boolean {
  if (inactiveExpiryReminder(notification)) return false;
  return notification.status === "dead" || heldExpiry(notification) || retryingDelivery(notification);
}

// The personal command deliberately omits directory data. Use only the team
// record from the same page, certificate and owner at the original scan.
// Never infer the contact from a reused hostname or today's assignment.
export function withExpiryOwner(notice: Notification, page: Notification[]): Notification {
  if (notice.destination !== "notification.expiry_owner" || notice.owner_name || !notice.tenant_id || !notice.owner_id || !notice.certificate_id) return notice;
  const team = page.find(
    (row) =>
      row.destination === "notification.expiry" &&
      row.tenant_id === notice.tenant_id &&
      row.certificate_id === notice.certificate_id &&
      row.owner_id === notice.owner_id &&
      row.serial === notice.serial &&
      row.not_after === notice.not_after,
  );
  return team?.owner_name ? { ...notice, owner_name: team.owner_name } : notice;
}

function needsAttention(notification: Notification): boolean {
  // Keep canceled mail in History. It must never outrank the current warning.
  if (inactiveExpiryReminder(notification)) return false;
  if (notification.response || deliveryProblem(notification)) return true;
  // A test borrows a severity to exercise routing. Only delivery problems
  // are actionable. Untried and successful tests remain in History.
  if (notification.destination === "notification.test") return false;
  return (notification.severity === "critical" || notification.severity === "warning") && notification.status !== "read" && !notification.read_at;
}

export function meaningfulAttention(notifications: Notification[]): Notification[] {
  const byRisk = new Map<string, Notification>();
  for (const notification of notifications) {
    if (!needsAttention(notification)) continue;
    // A display name cannot identify a risk: a replacement identity can reuse
    // the same hostname, and one certificate can have different kinds of alert.
    // Distinct operations remain distinct even when they refer to one leaf.
    // Personal and team sends require independent delivery proof. Collapse
    // repetitions within each route, never across those two destinations.
    // Without that stable identity, preserve the individual notification.
    const key = notification.response
      ? `expiry:${notification.id}`
      : notification.operation_id
        ? JSON.stringify([notification.tenant_id, "operation", notification.operation_id])
        : notification.certificate_id
          ? JSON.stringify([
              notification.tenant_id,
              notification.certificate_id,
              notification.kind || notification.destination,
              notification.destination === "notification.expiry_owner",
            ])
          : `notification:${notification.id}`;
    const current = byRisk.get(key);
    if (!current || priority(notification) > priority(current)) byRisk.set(key, notification);
  }
  return [...byRisk.values()].sort(
    (left, right) => priority(right) - priority(left) || String(left.not_after || left.created_at).localeCompare(String(right.not_after || right.created_at)),
  );
}

function priority(notification: Notification): number {
  if (deliveryProblem(notification)) return 4;
  if (notification.severity === "critical") return 3;
  if (notification.severity === "warning") return 2;
  return 1;
}
