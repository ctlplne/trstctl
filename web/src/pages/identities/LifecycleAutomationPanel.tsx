import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { EarlyRenewal } from "./EarlyRenewal";

import { Eyebrow } from "@/components/typography";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Identity, type LifecycleAutomationPlan } from "@/lib/api";
import { apiProblemContext } from "@/lib/apiProblem";
import { useApiQuery } from "@/lib/query";

type Props = {
  transitionReason?: string;
  selectionReason?: string;
  onAccepted: (identity: Identity) => void;
  failedCheck?: Identity;
  failedIssuance?: Identity;
  hasFailedIssuance: boolean;
  onReviewRenewal: (identity: Identity, label: string, reason: string) => void;
};

function durationDays(value: string, seconds?: number): number | null {
  // Whole-day copy is exact only for positive day multiples. Preserve the
  // server's duration for short lifetimes and mixed units, including legacy
  // responses without the seconds field.
  if (typeof seconds === "number") {
    return Number.isFinite(seconds) && seconds > 0 && seconds % 86_400 === 0 ? seconds / 86_400 : null;
  }
  const match = /^(\d+)h(?:0m)?(?:0s)?$/.exec(value);
  const hours = match ? Number(match[1]) : 0;
  return hours > 0 && hours % 24 === 0 ? hours / 24 : null;
}

function isLifecycleAutomationPlan(value: unknown): value is LifecycleAutomationPlan {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<LifecycleAutomationPlan>;
  return Boolean(
    candidate.scheduler &&
    typeof candidate.scheduler.renew_before === "string" &&
    typeof candidate.scheduler.alert_before === "string" &&
    candidate.summary &&
    Array.isArray(candidate.items),
  );
}

/** The grid of identities is below this panel, so a long queue must not push it away. */
const shownRenewals = 10;

export function LifecycleAutomationPanel({
  failedCheck,
  failedIssuance,
  hasFailedIssuance,
  onReviewRenewal,
  transitionReason,
  selectionReason,
  onAccepted,
}: Props) {
  const { user } = useAuth();
  const signingFailed = Boolean(failedIssuance || hasFailedIssuance);
  const { t, formatDateTime } = useTranslation();
  const [loadingID, setLoadingID] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const [identityError, setIdentityError] = useState<{ id: string; message: string } | null>(null);
  const {
    data: plan,
    error,
    loading,
    refetch: load,
  } = useApiQuery(
    ["lifecycle-automation-plan"],
    async () => {
      const nextPlan: unknown = await api.lifecycleAutomationPlan();
      if (!isLifecycleAutomationPlan(nextPlan)) throw new Error(t("identities.automation.loadFailed"));
      return nextPlan;
    },
    { retry: false, live: { intervalMs: 10_000 } },
  );

  async function reviewRenewal(item: LifecycleAutomationPlan["items"][number], retry: boolean) {
    if (loadingID || item.blockers.length > 0 || transitionReason) return;
    setLoadingID(item.identity_id);
    setIdentityError(null);
    try {
      // The automation plan can include identities beyond the grid's current
      // cursor page. Read the exact identity before opening its preview.
      const identity = await api.getIdentity(item.identity_id);
      if (identity.id !== item.identity_id) throw new Error(t("identities.automation.identityMismatch"));
      onReviewRenewal(identity, retry ? t("identities.automation.retryAction") : t("identities.automation.startAction"), item.reason);
    } catch (err) {
      setIdentityError({ id: item.identity_id, message: apiProblemContext(err, t("identities.automation.identityUnavailable")) });
    } finally {
      setLoadingID(null);
    }
  }

  const pending = (plan?.items ?? []).filter((item) => item.due || item.identity_status === "renewal_failed" || item.blockers.length > 0);
  const renewDays = plan ? durationDays(plan.scheduler.renew_before, plan.scheduler.renew_before_seconds) : null;
  const alertDays = plan ? durationDays(plan.scheduler.alert_before, plan.scheduler.alert_before_seconds) : null;
  const schedulerMessage =
    plan?.scheduler.status === "deferred"
      ? t("identities.automation.deferred")
      : plan?.scheduler.status === "disabled"
        ? t("identities.automation.disabled")
        : t("identities.automation.running");

  return (
    <section aria-labelledby="lifecycle-automation-heading" className="ui-panel mb-4 min-w-0 max-w-full overflow-hidden">
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <Eyebrow as="p">{t("identities.automation.eyebrow")}</Eyebrow>
          <h2 id="lifecycle-automation-heading" className="mt-1 text-title font-semibold">
            {t("identities.automation.heading")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("identities.automation.answer")}</p>
        </div>
        <Button type="button" size="sm" variant="outline" loading={loading} onClick={() => void load()}>
          {t("identities.automation.refresh")}
        </Button>
      </div>

      {error ? (
        <div className="px-5 py-4 text-sm" role="status">
          <p className="font-medium text-risk-critical">{t("identities.automation.unavailable")}</p>
          <p className="mt-1 text-muted-foreground">{error}</p>
        </div>
      ) : loading && !plan ? (
        <p className="px-5 py-4 text-sm text-muted-foreground" role="status">
          {t("identities.automation.loading")}
        </p>
      ) : plan ? (
        <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-5 px-5 py-4" data-testid="lifecycle-automation-body">
          <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-3 lg:grid-cols-[minmax(0,1.5fr)_repeat(3,minmax(7rem,0.5fr))]">
            <div className="min-w-0 rounded-control bg-muted/50 p-3">
              <p className="text-sm font-semibold">{schedulerMessage}</p>
              <p className="mt-1 text-sm text-muted-foreground">
                {renewDays == null
                  ? t("identities.automation.renewConfigured", { duration: plan.scheduler.renew_before })
                  : t("identities.automation.renewDays", { count: renewDays })}{" "}
                {alertDays == null
                  ? t("identities.automation.alertConfigured", { duration: plan.scheduler.alert_before })
                  : t("identities.automation.alertDays", { count: alertDays })}
              </p>
              <p className="mt-2 text-sm text-muted-foreground">{t("identities.automation.shortLived")}</p>
              <p className="mt-2 text-sm text-muted-foreground">{t("identities.automation.ariFirst")}</p>
            </div>
            <Metric label={t("identities.automation.monitored")} value={plan.summary.monitored} />
            <Metric label={t("identities.automation.dueNow")} value={plan.summary.due_now} to="#lifecycle-pending" />
            <Metric
              label={t("identities.automation.failed")}
              value={
                plan.summary.renewal_failed + (plan.summary.installations_unconfirmed ?? 0) + (plan.summary.deliveries_failed ?? 0) + plan.summary.outbox_failed
              }
              to="#lifecycle-pending"
            />
          </div>

          <div className="grid min-w-0 gap-2 wrap-break-word text-sm text-muted-foreground">
            <p>
              {t("identities.automation.maintenance")}
              {plan.scheduler.maintenance_deferral ? t("identities.automation.maintenanceDeferral", { reason: plan.scheduler.maintenance_deferral }) : ""}
              {plan.scheduler.next_open ? t("identities.automation.nextOpen", { time: formatDateTime(plan.scheduler.next_open) }) : ""}
            </p>
            <p>{t("identities.automation.cancelLimit")}</p>
          </div>

          {signingFailed && (
            <p role="status" className="wrap-break-word text-sm text-risk-critical">
              {failedIssuance && <strong>{failedIssuance.name} </strong>}
              {t("identities.application.state.failed")}{" "}
              <Link className="font-medium underline" to={failedIssuance ? "?identity=" + encodeURIComponent(failedIssuance.id) : "/operations"}>
                {failedIssuance ? t("source.view.details.d1bf045bb5") : t("identities.automation.openRuns")}
              </Link>
            </p>
          )}
          {(plan.summary.deliveries_failed ?? 0) > 0 && (
            <p role="status" className="text-sm text-risk-critical">
              <Link className="font-medium underline" to="?attention=undelivered">
                {t("home.attention.undelivered", { count: plan.summary.deliveries_failed ?? 0 })}
              </Link>
            </p>
          )}
          {failedCheck && (
            <p role="status" className="wrap-break-word text-sm text-risk-critical">
              {t("identities.automation.failedCheck", { name: failedCheck.name })}{" "}
              <Link className="font-medium underline" to={"?identity=" + encodeURIComponent(failedCheck.id)}>
                {t("source.view.details.d1bf045bb5")}
              </Link>
            </p>
          )}
          {plan.summary.outbox_failed > 0 && (
            <p role="status" className="text-sm text-risk-critical">
              {t("identities.automation.failedJob")}{" "}
              <Link className="font-medium underline" to="/operations">
                {t("identities.automation.openRuns")}
              </Link>
            </p>
          )}

          {pending.length > 0 ? (
            <div id="lifecycle-pending" className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-2">
              <h3 className="text-sm font-semibold">{t("identities.automation.pendingHeading")}</h3>
              {pending.slice(0, showAll ? pending.length : shownRenewals).map((item) => {
                const retry = item.identity_status === "renewal_failed";
                const reasonID = `renewal-hold-${item.identity_id}`;
                const hold = item.blockers.length ? t("identities.automation.onHold") + " " + item.blockers.join(" ") : undefined;
                const explanation = hold || transitionReason || (loadingID !== null && t("identities.lifecycle.busy"));
                return (
                  <div
                    key={item.identity_id}
                    className="flex min-w-0 flex-wrap items-center justify-between gap-3 border-t border-border py-3 first:border-t-0"
                  >
                    <div className="min-w-0">
                      <p className="break-all text-sm font-medium">{item.identity_name}</p>
                      {item.identity_name.startsWith("*.") && (
                        <p className="mt-1 text-xs font-medium text-status-warning">{t("identities.wildcard.renewalGuard")}</p>
                      )}
                      <p className="wrap-break-word text-xs text-muted-foreground">
                        {item.owner_name} · {item.reason}
                        {item.not_after ? t("identities.automation.expires", { time: formatDateTime(item.not_after) }) : ""}
                      </p>
                      {explanation && (
                        <p id={reasonID} className="mt-1 wrap-break-word text-xs text-risk-warning">
                          {explanation} {hold && transitionReason}
                        </p>
                      )}
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={Boolean(explanation)}
                      aria-describedby={explanation ? reasonID : undefined}
                      loading={loadingID === item.identity_id}
                      onClick={() => void reviewRenewal(item, retry)}
                    >
                      {retry ? t("identities.automation.retryAction") : t("identities.automation.startAction")}
                    </Button>
                    {identityError?.id === item.identity_id && (
                      <p role="alert" className="w-full text-sm text-risk-critical">
                        {identityError.message}
                      </p>
                    )}
                  </div>
                );
              })}
              {pending.length > shownRenewals && !showAll ? (
                <Button type="button" size="sm" variant="outline" className="justify-self-start" onClick={() => setShowAll(true)}>
                  {t("identities.automation.showAll", { count: pending.length })}
                </Button>
              ) : null}
            </div>
          ) : plan.summary.renewal_failed > 0 || plan.summary.due_now > 0 ? (
            <Link className="text-sm font-medium text-brand-accent underline" to="/operations">
              {t("identities.automation.openRuns")}
            </Link>
          ) : !failedCheck && !signingFailed && plan.summary.outbox_failed === 0 ? (
            <p className="text-sm text-muted-foreground">{t("identities.automation.noneDue")}</p>
          ) : null}

          {user && (
            <EarlyRenewal
              key={JSON.stringify([user.tenant_id, user.subject, user.permissions])}
              items={plan.items}
              account={user}
              restriction={selectionReason}
              onAccepted={onAccepted}
            />
          )}
          <details className="min-w-0 border-t border-border pt-3 text-sm">
            <summary className="cursor-pointer wrap-break-word font-medium">{t("identities.automation.details")}</summary>
            <div className="mt-3 grid min-w-0 grid-cols-[minmax(0,1fr)] gap-3 text-muted-foreground md:grid-cols-2">
              <div className="min-w-0 wrap-break-word">
                <p className="font-medium text-foreground">{t("identities.automation.queueHeading")}</p>
                <p>
                  {t("identities.automation.queueCounts", {
                    pending: plan.summary.outbox_pending,
                    processing: plan.summary.outbox_processing,
                    failed: plan.summary.outbox_failed,
                  })}
                </p>
                <p className="mt-2">{t("identities.automation.previewSafe")}</p>
              </div>
              <div className="min-w-0 wrap-break-word">
                <p className="font-medium text-foreground">{t("identities.automation.recoveryHeading")}</p>
                <div className="mt-1 flex min-w-0 flex-wrap gap-x-3 gap-y-1">
                  <Link className="wrap-break-word font-medium text-brand-accent hover:underline" to="/operations">
                    {t("identities.automation.openRuns")}
                  </Link>
                  <Link className="wrap-break-word font-medium text-brand-accent hover:underline" to="/connectors">
                    {t("identities.automation.openConnectors")}
                  </Link>
                  <Link className="wrap-break-word font-medium text-brand-accent hover:underline" to="/notifications">
                    {t("identities.automation.openAlerts")}
                  </Link>
                </div>
              </div>
            </div>
          </details>
        </div>
      ) : null}
    </section>
  );
}

/** A count that has a list names it: the link opens the list of exactly those identities below the panel. */
function Metric({ label, value, to }: { label: string; value: number; to?: string }) {
  const body = (
    <>
      <p className="text-2xl font-semibold tabular-nums">{value}</p>
      <p className="mt-1 text-xs text-muted-foreground">{label}</p>
    </>
  );
  const box = "min-w-0 rounded-control border border-border p-3";
  return to && value > 0 ? (
    <a href={to} className={`${box} block hover:bg-muted/40`}>
      {body}
    </a>
  ) : (
    <div className={box}>{body}</div>
  );
}
