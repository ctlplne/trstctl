import { useEffect, useReducer } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission, wildcardPermission } from "@/lib/access";
import type { Me, Notification } from "@/lib/api";
import { pendingApproval, verifiedApproval } from "@/lib/notificationAttention";

// Never use approval data from a stale or differently scoped read. MCP
// approvals require a tenant administrator even if notifications are writable.
export function visibleNotice(notice: Notification, user: Me | null, unavailable: boolean): Notification {
  if (notice.kind !== "approval.requested") return notice;
  const approval = verifiedApproval(notice);
  if (
    !approval ||
    unavailable ||
    !user?.subject ||
    !hasPermission(user, "notifications:read") ||
    user.tenant_id !== notice.tenant_id ||
    (approval.resource_kind === "mcp_tool" && !hasPermission(user, wildcardPermission))
  ) {
    return { ...notice, approval: undefined, subject: undefined, detail: undefined };
  }
  return notice;
}

// A deadline can pass before the next poll. Clicking also checks the current
// clock. The service makes the final decision under the current review state.
export function useApprovalDeadline(page: Notification[], detail: Notification | null) {
  const [revision, tick] = useReducer((n: number) => n + 1, 0);
  useEffect(() => {
    const now = Date.now();
    let next = Infinity;
    for (const notice of detail ? [...page, detail] : page) {
      const approval = pendingApproval(notice);
      if (approval) next = Math.min(next, Date.parse(approval.expires_at));
    }
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(tick, Math.min(next - now, 2147483647));
    window.addEventListener("focus", tick);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", tick);
    };
  }, [page, detail, revision]);
}

export function ApprovalNotice({ notification, compact, detailed }: { notification: Notification; compact?: boolean; detailed?: boolean }) {
  const { t, formatDateTime } = useTranslation();
  const approval = verifiedApproval(notification);
  if (!approval)
    return (
      <div className="grid gap-1 text-sm">
        <span className="font-medium">{t("notifications.approval.unavailable")}</span>
        {!compact ? <p>{t("notifications.approval.reviewHelp")}</p> : null}
      </div>
    );
  const pending = pendingApproval(notification);
  const status = approval.status === "pending" && !pending ? "expired" : approval.status;
  if (compact) return <span className="text-sm">{t(`notifications.approval.${status}`)}</span>;
  return (
    <section aria-label={t("notifications.approval.title")} className="grid gap-2 text-sm">
      <dl className="grid gap-3 sm:grid-cols-3">
        <div>
          <dt className="text-caption text-muted-foreground">{t("notifications.approval.operation")}</dt>
          <dd className="wrap-anywhere font-medium">{approval.operation || approval.action}</dd>
        </div>
        <div>
          <dt className="text-caption text-muted-foreground">{t("notifications.approval.decision")}</dt>
          <dd className="font-medium">{t(`notifications.approval.${status}`)}</dd>
        </div>
        <div>
          <dt className="text-caption text-muted-foreground">{t("notifications.approval.deadline")}</dt>
          <dd>{formatDateTime(approval.expires_at)}</dd>
        </div>
        {detailed ? (
          <div className="sm:col-span-3">
            <dt className="text-caption text-muted-foreground">{t("approvals.design.requestId")}</dt>
            <dd className="wrap-anywhere font-mono">{approval.request_id}</dd>
          </div>
        ) : null}
      </dl>
      {pending ? (
        <Link className="w-fit font-medium text-primary underline underline-offset-4" to={"/approvals?request=" + encodeURIComponent(pending.request_id)}>
          {t("notifications.approval.open")}
        </Link>
      ) : (
        <p>{t("notifications.approval.closed")}</p>
      )}
      {detailed ? <p className="text-muted-foreground">{t("notifications.approval.notice")}</p> : null}
    </section>
  );
}
