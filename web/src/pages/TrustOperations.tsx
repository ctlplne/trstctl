import { deadlineTime } from "@/lib/deadline";
import { hasAnyPermission, hasPermission } from "@/lib/access";
import { countAcrossPages, countPhrase } from "@/lib/countAcrossPages";
import { deliveryProblem } from "@/lib/notificationAttention";
import { permissionAnyForPath } from "@/lib/navigation";
import { useAuth } from "@/auth/AuthProvider";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, BellRing, Bot, CircleGauge, FileCheck2, PlugZap, ServerCog, ShieldAlert, Users } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { LoadingState } from "@/components/StatePrimitives";
import { api, type ContextualRiskPriority } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { useCapabilityExecution } from "@/lib/capabilities";
import { effectiveOwnerForRisk, type EffectiveOwner } from "@/lib/effectiveOwnership";
import { useTranslation } from "@/i18n/I18nProvider";

function summaryCount(summary: Record<string, unknown> | undefined, key: string): number {
  const value = Number(summary?.[key]);
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

function readyChannel(channel: { configured: boolean; enabled: boolean }): boolean {
  return channel.configured && channel.enabled;
}

function domainKey(kind: string): "nav.module.certificates" | "nav.module.secrets" | "nav.space.workload" | "nav.space.posture" {
  const normalized = kind.toLowerCase();
  if (normalized.includes("cert") || normalized === "x509") return "nav.module.certificates";
  if (normalized.includes("secret") || normalized.includes("token") || normalized.includes("api_key")) return "nav.module.secrets";
  if (normalized.includes("sign")) return "nav.space.posture";
  return "nav.space.workload";
}

function riskDeadline(priority: ContextualRiskPriority, t: ReturnType<typeof useTranslation>["t"]): string {
  const deadline = deadlineTime(priority.expires_at);
  if (deadline === null) return t("trustOperations.deadline.unknown");
  const days = Math.ceil((deadline - Date.now()) / 86_400_000);
  if (days < 0) return t("trustOperations.deadline.expired");
  if (days === 0) return t("trustOperations.deadline.today");
  return t(days === 1 ? "trustOperations.deadline.one" : "trustOperations.deadline.many", { count: String(days) });
}

function ownerLabel(owner: EffectiveOwner, t: ReturnType<typeof useTranslation>["t"]): string {
  switch (owner.state) {
    case "named":
      return t("trustOperations.owner.named", { owner: owner.name });
    case "present":
      return t("trustOperations.owner.present");
    case "missing":
      return t("trustOperations.owner.missing");
    case "unknown":
      return t("trustOperations.owner.unknown");
  }
}

/** TrustOperations is the calm cross-domain cockpit. It composes existing
 * tenant-scoped read models; it does not invent another risk, owner, alert, or
 * worker authority. The linked pages remain the places where operators mutate
 * each system and inspect exact evidence. */
const openIncident = (row: { status: string }) => row.status !== "completed" && row.status !== "rolled_back";

export function TrustOperations() {
  const { t } = useTranslation();
  const { user, loading: accountLoading } = useAuth();
  const canVisit = (to: string) => hasAnyPermission(user, permissionAnyForPath(to));
  const can = {
    access: hasPermission(user, "access:read"),
    audit: hasPermission(user, "audit:read"),
    connectors: hasPermission(user, "connectors:read"),
    incidents: hasPermission(user, "incidents:read"),
    nhi: hasPermission(user, "nhi:read"),
    notifications: hasPermission(user, "notifications:read"),
    risk: hasPermission(user, "risk:read"),
  };
  const limited = !Object.values(can).every(Boolean);
  const incidentList = useCapabilityExecution("F31", "listIncidentExecutions");
  // The first rows, highest score first. An estate has tens of thousands.
  const risks = useApiQuery(["risk", "contextual-priorities", { limit: 10 }], () => api.contextualRiskPriorities({ limit: 10 }), {
    enabled: can.risk,
    live: { intervalMs: 30_000 },
  });
  const urgent = (can.risk ? (risks.data?.priorities ?? []) : []).filter((row) => row.severity === "critical" || row.severity === "high").slice(0, 5);
  const urgentSummary = risks.data?.urgent_summary;
  // The queue shows the first rows; the title counts every urgent credential the server found.
  const urgentTotal =
    urgentSummary?.status === "complete" && Number.isSafeInteger(urgentSummary.urgent) ? Math.max(urgentSummary.urgent, urgent.length) : urgent.length;
  const listed = urgent.flatMap((row) => [row.credential_id, row.subject]).sort();
  const incidents = useApiQuery(["incident-executions", "open-count"], () => countAcrossPages(api.incidentExecutions, openIncident), {
    enabled: can.incidents && !incidentList.checking && incidentList.runnable,
    live: { intervalMs: 30_000 },
  });
  const notifications = useApiQuery(
    ["notifications", "delivery-problem-count"],
    // The same test as the failures view of Alerts and delivery: given up, held or being retried.
    () => countAcrossPages(api.notifications, deliveryProblem),
    {
      enabled: can.notifications,
      live: { intervalMs: 30_000 },
    },
  );
  const channels = useApiQuery(["notification-channels"], api.notificationChannels, { enabled: can.notifications, live: { intervalMs: 60_000 } });
  const policies = useApiQuery(["notification-routing-policies"], api.notificationRoutingPolicies, {
    enabled: can.notifications,
    live: { intervalMs: 60_000 },
  });
  // The owners of those rows, and the counts of all records.
  const ownership = useApiQuery(
    ["ownership-attribution", { match: listed }],
    () => api.ownershipAttribution(listed.length > 0 ? { match: listed } : { limit: 0 }),
    { enabled: can.nhi, live: { intervalMs: 60_000 } },
  );
  const workers = useApiQuery(["operations", "bulkheads"], api.bulkheadStats, { enabled: can.access, live: { intervalMs: 30_000 } });
  const audit = useApiQuery(["audit-events", { limit: 1 }], () => api.auditEvents({ limit: 1 }), { enabled: can.audit, live: { intervalMs: 60_000 } });
  const connectors = useApiQuery(
    ["connector-deliveries", "failure-count"],
    async () => ({ count: (await api.connectorDeliveries({ limit: 1, attention: true })).failed ?? 0, more: false }),
    {
      enabled: can.connectors,
      live: { intervalMs: 30_000 },
    },
  );
  const agentJobs = useApiQuery(["agent-job-posture"], api.agentJobPosture, { enabled: can.access, live: { intervalMs: 30_000 } });
  const system = useApiQuery(["platform-system"], api.platformSystem, { enabled: can.access, live: { intervalMs: 60_000 } });

  const sources = [
    can.risk ? risks : null,
    can.incidents && incidentList.runnable ? incidents : null,
    can.notifications ? notifications : null,
    can.notifications ? channels : null,
    can.notifications ? policies : null,
    can.nhi ? ownership : null,
    can.access ? workers : null,
    can.audit ? audit : null,
    can.connectors ? connectors : null,
    can.access ? agentJobs : null,
    can.access ? system : null,
  ];
  const loading = accountLoading || (can.incidents && incidentList.checking) || sources.some((source) => source?.loading);
  const incidentsUnavailable = can.incidents && (!incidentList.runnable || incidents.error !== null);
  const sourceUnavailable = incidentsUnavailable || sources.some((source) => source?.error);
  const openIncidents = incidents.data?.count ?? 0;
  const openIncidentsText = countPhrase(incidents.data ?? { count: 0, more: false });
  const deadDeliveries = notifications.data?.count ?? 0;
  const deadDeliveriesText = countPhrase(notifications.data ?? { count: 0, more: false });
  const ownerGaps = summaryCount(ownership.data?.summary, "orphaned");
  const readyChannels = (channels.data?.items ?? []).filter(readyChannel).length;
  const routingReady = readyChannels > 0 && (policies.data?.items ?? []).length > 0;
  const workerHealthy = Boolean(workers.data?.served) && (workers.data?.pools ?? []).every((pool) => pool.rejected === 0 && pool.panicked === 0);
  const connectorFailures = connectors.data?.count ?? 0;
  const connectorFailuresText = countPhrase(connectors.data ?? { count: 0, more: false });
  const waitingAgentJobs = (agentJobs.data?.queues ?? []).reduce((sum, queue) => sum + queue.pending, 0);
  const agentHealthy = Boolean(agentJobs.data?.served) && waitingAgentJobs === 0 && (agentJobs.data?.receipts?.rejected ?? 0) === 0;
  const systemDependencies = system.data?.dependencies ?? [];
  const systemReady =
    system.data !== null &&
    system.data.signer_mode !== "none" &&
    systemDependencies.length > 0 &&
    (system.data.ready ?? systemDependencies.every((dependency) => dependency.ready));
  const primaryTo =
    can.notifications && deadDeliveries > 0
      ? "/notifications?view=failures"
      : urgent.length > 0
        ? "/risk?sort=score"
        : canVisit("/operations")
          ? "/operations"
          : null;

  return (
    <section aria-labelledby="trust-operations-heading" className="space-y-6">
      <PageHeader
        title={t("trustOperations.title")}
        titleId="trust-operations-heading"
        description={t("trustOperations.answer")}
        technicalDetails={t("trustOperations.technical")}
        actions={
          primaryTo ? (
            <Link
              to={primaryTo}
              className="inline-flex min-h-10 items-center gap-2 rounded-control bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground hover:bg-primary/90"
            >
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              {t("trustOperations.review")}
            </Link>
          ) : null
        }
      />

      {loading ? (
        <LoadingState>{t("trustOperations.loading")}</LoadingState>
      ) : (
        <>
          <section aria-labelledby="trust-operations-attention-heading" className="ui-panel space-y-4 p-comfortable">
            <div>
              <h2 id="trust-operations-attention-heading" className="text-title font-semibold">
                {sourceUnavailable || limited
                  ? t("trustOperations.attentionUnknown")
                  : urgent.length > 0
                    ? t("trustOperations.attentionTitle", { count: String(urgentTotal) })
                    : t("trustOperations.attentionHealthy")}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">
                {limited
                  ? t("trustOperations.limited")
                  : sourceUnavailable
                    ? t("trustOperations.attentionUnknownHelp")
                    : urgent.length > 0
                      ? t("trustOperations.attentionHelp")
                      : t("trustOperations.attentionHealthyHelp")}
              </p>
            </div>
            {sourceUnavailable ? (
              <ul className="grid gap-1 text-sm text-muted-foreground sm:grid-cols-2">
                {can.risk && risks.error ? <li>{t("trustOperations.source.risk")}</li> : null}
                {incidentsUnavailable ? <li>{t("trustOperations.source.incidents")}</li> : null}
                {can.notifications && notifications.error ? <li>{t("trustOperations.source.notifications")}</li> : null}
                {can.nhi && ownership.error ? <li>{t("trustOperations.source.ownership")}</li> : null}
                {can.access && workers.error ? <li>{t("trustOperations.source.workers")}</li> : null}
                {can.connectors && connectors.error ? <li>{t("trustOperations.source.connectors")}</li> : null}
                {can.access && agentJobs.error ? <li>{t("trustOperations.source.agents")}</li> : null}
                {can.audit && audit.error ? <li>{t("trustOperations.source.audit")}</li> : null}
                {can.access && system.error ? <li>{t("trustOperations.source.system")}</li> : null}
                {can.notifications && (channels.error || policies.error) ? <li>{t("trustOperations.source.routing")}</li> : null}
              </ul>
            ) : null}
            {urgent.length > 0 ? (
              <ul aria-label={t("trustOperations.attentionLabel")} className="divide-y divide-border">
                {urgent.map((priority) => (
                  <li
                    key={priority.credential_id}
                    className="grid gap-3 py-4 first:pt-0 last:pb-0 lg:grid-cols-[minmax(12rem,1fr)_minmax(12rem,1fr)_auto] lg:items-center"
                  >
                    <div className="min-w-0">
                      <strong className="block truncate text-body">{priority.subject}</strong>
                      <span className="mt-1 block text-caption text-muted-foreground">{t(domainKey(priority.kind))}</span>
                    </div>
                    <dl className="grid gap-1 text-sm sm:grid-cols-2">
                      <div>
                        <dt className="sr-only">{t("trustOperations.deadlineLabel")}</dt>
                        <dd>{riskDeadline(priority, t)}</dd>
                      </div>
                      <div>
                        <dt className="sr-only">{t("trustOperations.ownerLabel")}</dt>
                        <dd>{ownerLabel(effectiveOwnerForRisk(priority, can.nhi ? ownership.data : null, !can.nhi || ownership.error !== null), t)}</dd>
                      </div>
                      <div className="sm:col-span-2 text-muted-foreground">
                        <dt className="sr-only">{t("trustOperations.nextActionLabel")}</dt>
                        <dd>{priority.recommended_action}</dd>
                      </div>
                    </dl>
                    <Link to="/risk?sort=score" className="text-sm font-semibold text-brand-accent hover:underline">
                      {t("trustOperations.remediate")}
                    </Link>
                  </li>
                ))}
              </ul>
            ) : null}
            {urgentTotal > urgent.length ? (
              <p className="text-sm text-muted-foreground">
                {t("trustOperations.attentionMore", { shown: String(urgent.length), total: String(urgentTotal) })}{" "}
                <Link to="/risk?sort=score" className="font-semibold text-brand-accent hover:underline">
                  {t("trustOperations.attentionSeeAll")}
                </Link>
              </p>
            ) : null}
          </section>

          <section aria-labelledby="trust-operations-health-heading" className="space-y-3">
            <div>
              <h2 id="trust-operations-health-heading" className="text-title font-semibold">
                {t("trustOperations.healthTitle")}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">{t("trustOperations.healthHelp")}</p>
            </div>
            <ul aria-label={t("trustOperations.healthLabel")} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {can.incidents && canVisit("/incidents") ? (
                <HealthLink
                  to="/incidents"
                  icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />}
                  label={
                    incidentsUnavailable
                      ? t("trustOperations.incidents.unavailable")
                      : t(openIncidents === 1 && !incidents.data?.more ? "trustOperations.incidents.one" : "trustOperations.incidents.many", {
                          count: openIncidentsText,
                        })
                  }
                  urgent={incidentsUnavailable || openIncidents > 0}
                />
              ) : null}
              {can.nhi && canVisit("/owners?status=orphaned") ? (
                <HealthLink
                  to="/owners?status=orphaned"
                  icon={<Users className="h-4 w-4" aria-hidden="true" />}
                  label={
                    ownership.error
                      ? t("trustOperations.ownership.unavailable")
                      : t(ownerGaps === 1 ? "trustOperations.ownership.one" : "trustOperations.ownership.many", { count: String(ownerGaps) })
                  }
                  urgent={ownership.error !== null || ownerGaps > 0}
                />
              ) : null}
              {can.notifications && canVisit("/notifications?view=failures") ? (
                <HealthLink
                  to="/notifications?view=failures"
                  icon={<BellRing className="h-4 w-4" aria-hidden="true" />}
                  label={
                    notifications.error
                      ? t("trustOperations.alerts.unavailable")
                      : t(deadDeliveries === 1 && !notifications.data?.more ? "trustOperations.alerts.one" : "trustOperations.alerts.many", {
                          count: deadDeliveriesText,
                        })
                  }
                  urgent={notifications.error !== null || deadDeliveries > 0}
                />
              ) : null}
              {can.access && canVisit("/operations") ? (
                <HealthLink
                  to="/operations"
                  icon={<CircleGauge className="h-4 w-4" aria-hidden="true" />}
                  label={
                    workers.error
                      ? t("trustOperations.workers.unavailable")
                      : t(workerHealthy ? "trustOperations.workers.healthy" : "trustOperations.workers.review")
                  }
                  urgent={workers.error !== null || !workerHealthy}
                />
              ) : null}
              {can.connectors && canVisit("/connectors") ? (
                <HealthLink
                  to="/connectors"
                  icon={<PlugZap className="h-4 w-4" aria-hidden="true" />}
                  label={
                    connectors.error
                      ? t("trustOperations.connectors.unavailable")
                      : t(connectorFailures === 1 && !connectors.data?.more ? "trustOperations.connectors.one" : "trustOperations.connectors.many", {
                          count: connectorFailuresText,
                        })
                  }
                  urgent={connectors.error !== null || connectorFailures > 0}
                />
              ) : null}
              {can.access && canVisit("/agents") ? (
                <HealthLink
                  to="/agents"
                  icon={<Bot className="h-4 w-4" aria-hidden="true" />}
                  label={
                    agentJobs.error
                      ? t("trustOperations.agents.unavailable")
                      : agentHealthy
                        ? t("trustOperations.agents.healthy")
                        : t(waitingAgentJobs === 1 ? "trustOperations.agents.one" : "trustOperations.agents.many", { count: String(waitingAgentJobs) })
                  }
                  urgent={agentJobs.error !== null || !agentHealthy}
                />
              ) : null}
              {can.audit && canVisit("/audit") ? (
                <HealthLink
                  to="/audit"
                  icon={<FileCheck2 className="h-4 w-4" aria-hidden="true" />}
                  label={audit.error ? t("trustOperations.audit.unavailable") : t("trustOperations.audit.readable")}
                  urgent={audit.error !== null}
                />
              ) : null}
              {can.access && canVisit("/platform") ? (
                <HealthLink
                  to="/platform"
                  icon={<ServerCog className="h-4 w-4" aria-hidden="true" />}
                  label={
                    system.error ? t("trustOperations.system.unavailable") : t(systemReady ? "trustOperations.system.ready" : "trustOperations.system.review")
                  }
                  urgent={system.error !== null || !systemReady}
                />
              ) : null}
            </ul>
          </section>

          {can.notifications ? (
            <section aria-labelledby="trust-operations-routing-heading" className="border-t border-border pt-5">
              <h2 id="trust-operations-routing-heading" className="text-title font-semibold">
                {t("trustOperations.routingTitle")}
              </h2>
              <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
                {channels.error || policies.error
                  ? t("trustOperations.routingUnknown")
                  : routingReady
                    ? t("trustOperations.routingReady", { channels: String(readyChannels), policies: String(policies.data?.items?.length ?? 0) })
                    : t("trustOperations.routingUnsafe", { channels: String(readyChannels), policies: String(policies.data?.items?.length ?? 0) })}
              </p>
              <Link to="/notifications" className="mt-3 inline-block text-sm font-semibold text-brand-accent hover:underline">
                {t("trustOperations.routingReview")}
              </Link>
            </section>
          ) : null}
        </>
      )}
    </section>
  );
}

function HealthLink({ to, icon, label, urgent }: { to: string; icon: ReactNode; label: string; urgent: boolean }) {
  return (
    <li>
      <Link to={to} className="ui-panel flex min-h-20 items-center gap-3 p-4 hover:border-brand-accent/50">
        <span className={urgent ? "text-risk-critical" : "text-brand-accent"}>{icon}</span>
        <span className="text-sm font-semibold">{label}</span>
      </Link>
    </li>
  );
}
