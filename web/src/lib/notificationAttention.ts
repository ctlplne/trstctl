import { z } from "zod";
import type { Notification } from "@/lib/api";
import type { MessageKey } from "@/i18n/messages";

export function notificationSubject(
  notification: Notification,
  t: (key: "assistant.records.noticeOwnership" | "assistant.records.noticeHandoff" | "notifications.approval.title") => string,
): string {
  if (notification.kind === "approval.requested") {
    const approval = verifiedApproval(notification);
    return approval?.resource_name || approval?.operation || t("notifications.approval.title");
  }
  if (notification.subject) return notification.subject;
  if (notification.kind === "ownership.reattestation_requested") return t("assistant.records.noticeOwnership");
  if (notification.kind === "ownership.handoff") return t("assistant.records.noticeHandoff");
  return notification.certificate_id || notification.destination;
}

// A later escalation may follow an acceptance when the responder
// loses permission. Do not tell the operator that nobody replied.
export function expiryResponseLabel(response: NonNullable<Notification["response"]>, ownerID: Notification["owner_id"], replaced = false) {
  if (response.state === "accepted" && replaced && response.recovery?.state !== "reopened") return "notifications.response.acceptedReplaced";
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

export function stoppedNotice(notification: Notification) {
  if (inactiveExpiryReminder(notification)) return "notifications.failure.inactiveReminder";
  if (notification.last_error === "notification_site_closed" || (notification.site_closed && !notification.delivered_at && notification.status !== "sent"))
    return "notifications.siteClosed";
  if (
    notification.kind === "approval.requested" &&
    notification.destination === "notification.approval" &&
    notification.last_error === "notification_approval_inactive"
  )
    return "notifications.approval.inactive";
  return undefined;
}

let deadlineSchema: ReturnType<typeof z.iso.datetime> | undefined;

// The server binds the digest and checks review grants. Reject mismatched
// receipts and older responses without the exact authorized request.
export function verifiedApproval(notice: Notification) {
  const approval = notice.approval;
  if (
    notice.kind !== "approval.requested" ||
    notice.destination !== "notification.approval" ||
    !approval ||
    (approval.status === "pending" && stoppedNotice(notice)) ||
    !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(approval.request_id) ||
    notice.operation_id !== "approval-" + approval.request_id ||
    notice.idempotency_key !== "approval-request:" + approval.request_id ||
    typeof approval.resource_id !== "string" ||
    !approval.resource_id.trim() ||
    (approval.resource_name !== undefined && typeof approval.resource_name !== "string") ||
    (approval.operation !== undefined && typeof approval.operation !== "string") ||
    notice.subject !== approval.resource_id ||
    typeof approval.resource_kind !== "string" ||
    !approval.resource_kind.trim() ||
    typeof approval.action !== "string" ||
    !approval.action.trim() ||
    !["pending", "approved", "denied", "consumed", "superseded", "expired"].includes(approval.status) ||
    !(deadlineSchema ??= z.iso.datetime({ offset: true })).safeParse(approval.expires_at).success ||
    !Number.isFinite(Date.parse(approval.expires_at))
  )
    return undefined;
  if (
    (approval.resource_kind === "mcp_tool" || approval.resource_id.startsWith("mcp:")) &&
    (approval.resource_kind !== "mcp_tool" || approval.action !== "execute" || !/^mcp:[a-f0-9]{64}$/.test(approval.resource_id))
  )
    return undefined;
  return approval;
}

export function pendingApproval(notice: Notification) {
  const approval = verifiedApproval(notice);
  return approval?.status === "pending" && Date.parse(approval.expires_at) > Date.now() ? approval : undefined;
}

export function canRetryDelivery(notification: Notification): boolean {
  if (notification.kind === "approval.requested" && !pendingApproval(notification)) return false;
  return notification.status === "dead" && !stoppedNotice(notification) && notification.last_error !== "notification_test_destination_changed";
}

const mailFailureKeys: Record<string, MessageKey> = {
  notification_mail_unreachable: "notifications.failure.mailUnreachable",
  notification_mail_name_not_found: "notifications.failure.mailNameNotFound",
  notification_mail_tls_refused: "notifications.failure.mailTlsRefused",
  notification_mail_sign_in_refused: "notifications.failure.mailSignInRefused",
  notification_mail_recipient_refused: "notifications.failure.mailRecipientRefused",
  notification_mail_refused: "notifications.failure.mailRefused",
  notification_channel_unreachable: "notifications.failure.channelUnreachable",
  notification_channel_name_not_found: "notifications.failure.channelNameNotFound",
  notification_channel_tls_refused: "notifications.failure.channelTlsRefused",
  notification_channel_sign_in_refused: "notifications.failure.channelSignInRefused",
  notification_channel_refused: "notifications.failure.channelRefused",
  external_delivery_timeout: "notifications.failure.timeout",
};

/** The sentence for a mail that did not go out: what stopped and what to check. */
export function mailFailureKey(reason: Notification["last_error"]): MessageKey | null {
  return (reason && mailFailureKeys[reason]) || null;
}

export function deliveryFailureKey(reason: Notification["last_error"]) {
  if (reason === "notification_site_closed") return "notifications.siteClosed";
  if (reason === "notification_approval_inactive") return "notifications.approval.inactive";
  if (reason === "notification_expiry_reopening_inactive") return "notifications.failure.inactiveReminder";
  if (reason === "notification_test_destination_changed") return "notifications.failure.changed";
  if (reason === "notification_destination_blocked") return "notifications.failure.blocked";
  if (reason === "notification_expiry_contact_changed") return "notifications.failure.expiryContact";
  if (reason === "notification_receiver_not_configured") return "notifications.failure.missing";
  if (reason === "notification_no_channel_expired") return "notifications.failure.noChannelExpired";
  return mailFailureKey(reason);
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
    !stoppedNotice(notification) &&
    !heldExpiry(notification)
  );
}

export function deliveryProblem(notification: Notification): boolean {
  if (stoppedNotice(notification)) return false;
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
  if (stoppedNotice(notification)) return false;
  // Nothing is left to do about a site that was taken out of service.
  if (notification.site_closed) return false;
  // A warning about a certificate that a newer one has replaced is settled.
  if (notification.certificate_renewed) return false;
  // A failed renewal that was retried and verified has ended. It stays in the history.
  if (notification.recovered) return false;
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

type Say = (key: MessageKey, values?: Record<string, string | number>) => string;

/** What stopped a channel, what to check, the host and port it is set to use, and the receiver's code. */
export function channelReason(say: Say, problem: { class: string; target?: string; detail?: string }): string {
  const key = mailFailureKey(problem.class);
  return [
    key ? say(key) : "",
    problem.target ? say("notifications.failure.where", { target: problem.target }) : "",
    problem.detail ? say("notifications.failure.code", { code: problem.detail }) : "",
  ]
    .filter(Boolean)
    .join(" ");
}
