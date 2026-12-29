import { BellRing, History, RadioTower, RotateCcw, Route, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Notification } from "@/lib/api";
import {
  canRetryDelivery,
  channelReason,
  deliveryFailureKey,
  expiryResponseLabel,
  heldExpiry,
  meaningfulAttention,
  notificationSubject,
  retryingDelivery,
} from "@/lib/notificationAttention";
export { meaningfulAttention } from "@/lib/notificationAttention";
import { ApprovalNotice } from "./ApprovalNotice";
import { Button } from "@/components/ui/button";
import { useCan } from "@/components/rbac";
import { EmptyState } from "@/components/EmptyState";
import { StatusBadge } from "@/components/StatusBadge";
import { useTranslation } from "@/i18n/I18nProvider";
import { Eyebrow } from "@/components/typography";

export type AlertCenterView = "attention" | "failures" | "history" | "routing" | "channels";

const viewIDs: readonly AlertCenterView[] = ["attention", "failures", "history", "routing", "channels"];

export function alertViewFromSearchParam(value: string | null): AlertCenterView {
  return viewIDs.find((view) => view === value) ?? "attention";
}

const views: Array<{
  id: AlertCenterView;
  key:
    | "notifications.center.attention"
    | "notifications.center.failures"
    | "notifications.center.history"
    | "notifications.center.routing"
    | "notifications.center.channels";
}> = [
  { id: "attention", key: "notifications.center.attention" },
  { id: "failures", key: "notifications.center.failures" },
  { id: "history", key: "notifications.center.history" },
  { id: "routing", key: "notifications.center.routing" },
  { id: "channels", key: "notifications.center.channels" },
];

export function AlertCenterTabs({
  active,
  onChange,
  failureCount,
  attentionCount,
}: {
  active: AlertCenterView;
  onChange: (view: AlertCenterView) => void;
  failureCount: number;
  attentionCount: number;
}) {
  const { t } = useTranslation();
  return (
    <div role="tablist" aria-label={t("notifications.center.views")} className="flex min-w-0 gap-1 overflow-x-auto border-b border-border">
      {views.map((view) => {
        const count = view.id === "attention" ? attentionCount : view.id === "failures" ? failureCount : 0;
        return (
          <button
            key={view.id}
            type="button"
            role="tab"
            aria-selected={active === view.id}
            aria-controls={`alert-center-panel-${view.id}`}
            onClick={() => onChange(view.id)}
            className={`min-h-11 whitespace-nowrap border-b-2 px-3 text-sm font-medium transition-colors ${active === view.id ? "border-brand-accent text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}
          >
            {count > 0 ? t("notifications.center.tabWithCount", { label: t(view.key), count }) : t(view.key)}
          </button>
        );
      })}
    </div>
  );
}

function DeliveryFailureFact({ notification }: { notification: Notification }) {
  const { t } = useTranslation();
  const key = deliveryFailureKey(notification.last_error);
  const reason = channelReason(t, { class: notification.last_error ?? "", target: notification.failure_target, detail: notification.failure_detail });
  return key ? <Fact label={t("notifications.failure.cause")} value={reason || t(key)} /> : null;
}

export function NeedsAttention({
  notifications,
  busyId,
  onDetails,
  onRequeue,
}: {
  notifications: Notification[];
  busyId: string | null;
  onDetails: (notification: Notification) => void;
  onRequeue: (notification: Notification) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const canWrite = useCan("notifications:write");
  const urgent = meaningfulAttention(notifications);
  if (urgent.length === 0) {
    return <EmptyState title={t("notifications.center.clearTitle")}>{t("notifications.center.clearBody")}</EmptyState>;
  }
  return (
    <section aria-labelledby="attention-chain-heading" className="grid min-w-0 max-w-full gap-3">
      <div className="grid gap-1">
        <h2 id="attention-chain-heading" className="text-title font-semibold">
          {urgent.length === 1 ? t("notifications.center.attentionOne") : t("notifications.center.attentionCount", { count: urgent.length })}
        </h2>
        <p className="max-w-3xl text-sm text-muted-foreground">{t("notifications.center.attentionHelp")}</p>
      </div>
      <div className="grid min-w-0 max-w-full gap-3">
        {urgent.map((notification) => (
          <article key={notification.id} className="min-w-0 max-w-full rounded-panel border border-border bg-card p-comfortable shadow-none">
            <div className="grid min-w-0 gap-4">
              <div className="grid min-w-0 gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  {notification.status === "dead" ? (
                    <TriangleAlert className="h-4 w-4 text-status-critical" aria-hidden="true" />
                  ) : (
                    <BellRing className="h-4 w-4 text-status-warning" aria-hidden="true" />
                  )}
                  <h3 className="min-w-0 wrap-anywhere font-semibold">{notificationSubject(notification, t)}</h3>
                  <StatusBadge
                    value={notification.severity || notification.status}
                    label={notification.severity || notification.status}
                    tone={notification.status === "dead" || notification.severity === "critical" ? "critical" : "warning"}
                  />
                </div>
                {notification.kind === "approval.requested" ? (
                  <ApprovalNotice notification={notification} />
                ) : (
                  <p className="min-w-0 wrap-anywhere text-sm text-muted-foreground">
                    {notification.destination === "notification.expiry_owner"
                      ? t("notifications.expiry.message", { text: notification.detail || t("notifications.center.defaultImpact") })
                      : notification.detail || t("notifications.center.defaultImpact")}
                  </p>
                )}
              </div>
              <div className="grid min-w-0 gap-4 sm:grid-cols-3">
                {notification.kind !== "approval.requested" ? (
                  <>
                    <Fact
                      label={t(notification.deployment_recorded_at ? "notifications.context.historicalDeadline" : "notifications.center.deadline")}
                      value={notification.not_after ? formatDateTime(notification.not_after) : t("notifications.center.noDeadline")}
                    />
                    <Fact
                      label={
                        notification.kind === "certificate.expiry" || notification.destination === "notification.expiry_owner"
                          ? t("notifications.expiry.ownerAtScan")
                          : t("notifications.center.owner")
                      }
                      value={notification.owner_name || notification.owner_email || notification.owner_id || t("notifications.center.ownerMissing")}
                    />
                  </>
                ) : null}
                <Fact
                  label={t("notifications.center.automation")}
                  value={
                    heldExpiry(notification)
                      ? t("notifications.failure.heldAutomation")
                      : notification.response && notification.delivered_at
                        ? `${t("notifications.receipts.named_recipient")} · ${formatDateTime(notification.delivered_at)}`
                        : automationLabel(notification, t)
                  }
                />
                {notification.response ? (
                  <Fact
                    label={t("notifications.response.title")}
                    value={`${t(expiryResponseLabel(notification.response, notification.owner_id, notification.certificate_renewed))} ${notification.response.actor || notification.response.responder || t("notifications.response.unavailable")}`}
                  />
                ) : null}
                {notification.response?.state === "waiting" ? (
                  <p className="text-sm font-medium">
                    {t("notifications.response.deadline", { time: formatDateTime(notification.response.due_at, undefined, { timeStyle: "long" }) })}
                  </p>
                ) : null}
                <DeliveryFailureFact notification={notification} />
              </div>
              <div className="flex flex-wrap gap-2">
                {notification.identity_id ? (
                  <Link
                    className="inline-flex items-center rounded-md px-3 py-2 text-sm font-medium text-primary underline underline-offset-4"
                    to={`/identities?identity=${encodeURIComponent(notification.identity_id)}`}
                  >
                    {t("notifications.context.openIdentity")}
                  </Link>
                ) : null}
                <Button type="button" size="sm" variant="outline" onClick={() => onDetails(notification)}>
                  {t("notifications.center.review")}
                </Button>
                {canWrite && canRetryDelivery(notification) ? (
                  <Button type="button" size="sm" disabled={busyId === notification.id} onClick={() => onRequeue(notification)}>
                    <RotateCcw className="h-4 w-4" aria-hidden="true" />
                    {t("notifications.center.retry")}
                  </Button>
                ) : null}
              </div>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

export function AlertCenterPanel({ view, children }: { view: AlertCenterView; children: ReactNode }) {
  return (
    <div id={`alert-center-panel-${view}`} role="tabpanel" className="pt-4">
      {children}
    </div>
  );
}

export function ViewIntroduction({ view }: { view: "failures" | "history" | "routing" | "channels" }) {
  const { t } = useTranslation();
  const icons = { failures: TriangleAlert, history: History, routing: Route, channels: RadioTower };
  const Icon = icons[view];
  return (
    <div className="flex max-w-3xl gap-3">
      <Icon className="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground" aria-hidden="true" />
      <p className="text-sm text-muted-foreground">{t(`notifications.center.${view}Help`)}</p>
    </div>
  );
}

function automationLabel(
  notification: Notification,
  t: (
    key:
      | "notifications.center.failedAutomation"
      | "notifications.center.queuedAutomation"
      | "notifications.failure.retryAutomation"
      | "notifications.center.acceptedAutomation"
      | "notifications.center.recordedAutomation",
  ) => string,
): string {
  if (notification.status === "dead") return t("notifications.center.failedAutomation");
  if (retryingDelivery(notification)) return t("notifications.failure.retryAutomation");
  if (notification.status === "pending") return t("notifications.center.queuedAutomation");
  if (notification.status === "sent") return t("notifications.center.acceptedAutomation");
  return t("notifications.center.recordedAutomation");
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <dl className="grid min-w-0 gap-1 text-sm">
      <Eyebrow as="dt">{label}</Eyebrow>
      <dd className="min-w-0 wrap-anywhere font-medium">{value}</dd>
    </dl>
  );
}
