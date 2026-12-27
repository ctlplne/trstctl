import { deadlineTime } from "@/lib/deadline";
import { ProviderHostActions } from "@/components/ProviderHostActions";
import { ProviderRequestsWaiting } from "@/components/ProviderRequestsWaiting";
import { onboardingStepCount } from "@/lib/onboardingSteps";
import { OwnerRoleRequests } from "@/components/ownership/OwnerRoleRequests";
import { useState, type ReactNode } from "react";
import { countAcrossPages, countPhrase, countTile, type Counted } from "@/lib/countAcrossPages";
import { Link } from "react-router-dom";
import { Activity, AlertTriangle, Boxes, Bot, FileSignature, KeyRound, Rocket, ScrollText, ShieldCheck, ShieldAlert, Siren } from "lucide-react";
import {
  api,
  type AuditEvent,
  type CertificateHealthDashboard,
  type ContextualRiskPriority,
  type NHIInventory as NHIInventoryResponse,
  type RotationRun,
} from "@/lib/api";
import { isAccessDenied } from "@/lib/apiTransport";
import { hasAnyPermission, hasPermission } from "@/lib/access";
import { permissionAnyForPath } from "@/lib/navigation";
import { useAuth } from "@/auth/AuthProvider";
import { useCertificateHealth } from "@/lib/useCertificateHealth";
import { useApiQuery } from "@/lib/query";
import type { MessageKey } from "@/i18n/messages";
import { ChangedHostFiles, useHostFileChanges } from "@/components/ChangedHostFiles";
import { OpenIncidentLines } from "@/components/incidents/IncidentRecords";
import { AttentionLines, ChannelProblemLines, OfflineHostLines, WarningsReminder } from "@/pages/dashboard/HomeReminders";
import { useCapabilityExecution } from "@/lib/capabilities";
import { effectiveOwnerForRisk, type EffectiveOwner } from "@/lib/effectiveOwnership";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Donut,
  Sparkline,
  StackedTimeBarChart,
  TimeBarChart,
  type ChartTone,
  type DonutSegment,
  type StackedTimeBarDatum,
  type TimeBarDatum,
} from "@/components/charts";
import { ErrorState, LoadingState, PermissionDeniedState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/EmptyState";
import { tenantSetupQueryKey } from "@/lib/onboardingState";
import { PageHeader } from "@/components/PageHeader";
import { ReadinessPanel } from "@/components/certs";
import { NhiInventory } from "@/components/nhi";
import { NotificationCenter } from "@/components/notifications";
import { RevokedStillServedPanel } from "@/components/RevokedStillServedPanel";
import { OutcomeWorkflows } from "@/components/OutcomeWorkflows";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { formatDateTime, formatShortDate, type FormatPolicy } from "@/i18n/format";

function emptyNhiInventory(): NHIInventoryResponse {
  return {
    generated_at: new Date(0).toISOString(),
    items: [],
    summary: {},
    record_summary: {
      counting_mode: "durable_source_records_not_unique_credentials",
      total_records: 0,
      managed_identity_records: 0,
      certificate_records: 0,
      api_token_records: 0,
      agent_records: 0,
      discovery_finding_records: 0,
    },
    coverage: [],
  };
}

function readNhiInventory(): Promise<NHIInventoryResponse> {
  const client = api as typeof api & { nhiInventory?: (options?: { limit?: number }) => Promise<NHIInventoryResponse> };
  if (!client.nhiInventory) return Promise.resolve(emptyNhiInventory());
  // Home shows the counts only.
  return Promise.resolve(client.nhiInventory({ limit: 0 })).then((response) => response ?? emptyNhiInventory());
}

function dashboardRiskKind(kind?: string | null): string {
  switch (kind?.toLowerCase()) {
    case "certificate":
    case "x509":
      return translateNow("risk.kind.certificate");
    case "ssh":
    case "ssh_certificate":
      return translateNow("risk.kind.sshKey");
    case "api_key":
      return translateNow("risk.kind.apiKey");
    case "token":
      return translateNow("risk.kind.token");
    case "secret":
      return translateNow("risk.kind.secret");
    case "spiffe":
    case "workload_identity":
      return translateNow("risk.kind.workloadIdentity");
    default:
      return translateNow("risk.kind.credential");
  }
}

function dashboardRiskReason(priority: ContextualRiskPriority): string {
  switch (priority.priority_reasons?.[0]) {
    case "high_blast_radius":
    case "resource_blast_radius":
      return translateNow("risk.reason.wideImpact");
    case "replace_key":
      return translateNow("risk.reason.replaceKey");
    case "weak_crypto_context":
      return translateNow("risk.reason.weakCrypto");
    case "orphaned_owner":
      return translateNow("risk.reason.noOwner");
    case "near_expiry":
      return translateNow("risk.reason.nearExpiry");
    case "stale_rotation":
      return translateNow("risk.reason.overdueRotation");
    case "privileged_credential":
    case "high_privilege":
      return translateNow("risk.reason.highPrivilege");
    default:
      return translateNow("risk.reason.other");
  }
}

/* S-N0 (DA-01/DA-12): real mode renders served data only. The readers below
 * feature-detect their api functions (the api object is mocked per-suite in
 * tests) and resolve to a null/empty fallback instead of throwing, following
 * the readNhiInventory precedent above. */

function readSecretsCount(): Promise<Counted | null> {
  const client = api as typeof api & {
    secretPage?: (o?: { limit?: number; cursor?: string }) => Promise<{ items?: unknown[]; next_cursor?: string }>;
  };
  const read = client.secretPage;
  if (!read) return Promise.resolve(null);
  return countAcrossPages(read, () => true).catch((error: unknown) => {
    if (isAccessDenied(error)) throw error;
    return null;
  });
}

function readOpenIncidents(): Promise<Counted | null> {
  const client = api as typeof api & {
    incidentExecutions?: (o?: { limit?: number; cursor?: string }) => Promise<{ items?: Array<{ status?: string }>; next_cursor?: string }>;
  };
  const read = client.incidentExecutions;
  if (!read) return Promise.resolve(null);
  return countAcrossPages(read, (x) => x.status !== "completed" && x.status !== "rolled_back").catch((error: unknown) => {
    if (isAccessDenied(error)) throw error;
    return null;
  });
}

function readRecentAudit(): Promise<AuditEvent[]> {
  const client = api as typeof api & { auditEvents?: (o?: { limit?: number }) => Promise<AuditEvent[]> };
  if (!client.auditEvents) return Promise.resolve([]);
  return Promise.resolve(client.auditEvents({ limit: 6 })).then((events) => events ?? []);
}

function readCodeSigningHealth(): Promise<{ total: number; failures: number } | null> {
  const client = api as typeof api & {
    codeSigningIdentities?: () => Promise<{ total?: number; failed_count?: number; items?: Array<{ status?: string; transparency?: string }> }>;
  };
  if (!client.codeSigningIdentities) return Promise.resolve(null);
  return Promise.resolve(client.codeSigningIdentities())
    .then((result) => ({
      total: Number.isFinite(result?.total) ? Number(result.total) : (result?.items ?? []).length,
      failures: Math.max(
        Number.isFinite(result?.failed_count) ? Number(result.failed_count) : 0,
        (result?.items ?? []).filter((item) => item.status === "failed" || item.transparency === "failed").length,
      ),
    }))
    .catch((error: unknown) => {
      if (isAccessDenied(error)) throw error;
      return null;
    });
}

function readDiscoveryHealth(): Promise<{ sources: string; openFindings: string; failedRuns: number; more: boolean } | null> {
  const client = api as typeof api & {
    discoveryMonitoring?: (options?: { limit?: number }) => Promise<{
      summary?: { source_count?: number; open_finding_count?: number; failed_run_count?: number };
      next_cursor?: string;
    }>;
  };
  if (!client.discoveryMonitoring) return Promise.resolve(null);
  return Promise.resolve(client.discoveryMonitoring({ limit: 100 }))
    .then((result) => {
      if (!result?.summary) return null;
      return {
        sources: `${Number(result.summary.source_count ?? 0)}${result.next_cursor ? "+" : ""}`,
        openFindings: `${Number(result.summary.open_finding_count ?? 0)}${result.next_cursor ? "+" : ""}`,
        failedRuns: Number(result.summary.failed_run_count ?? 0),
        more: Boolean(result.next_cursor),
      };
    })
    .catch((error: unknown) => {
      if (isAccessDenied(error)) throw error;
      return null;
    });
}

function dashboardWorkspace(kind?: string | null): string {
  const normalized = kind?.toLowerCase() ?? "";
  if (normalized.includes("cert") || normalized === "x509") return translateNow("nav.module.certificates");
  if (normalized.includes("secret") || normalized.includes("token") || normalized.includes("api_key")) return translateNow("nav.module.secrets");
  if (normalized.includes("sign")) return translateNow("nav.space.posture");
  return translateNow("nav.space.workload");
}

function dashboardConsequence(priority: Pick<ContextualRiskPriority, "priority_reasons">): string {
  const reasons = priority.priority_reasons ?? [];
  if (reasons.includes("replace_key")) return translateNow("dashboard.attention.consequence.key");
  if (reasons.includes("near_expiry")) return translateNow("dashboard.attention.consequence.expiry");
  if (reasons.includes("orphaned_owner")) return translateNow("dashboard.attention.consequence.owner");
  if (reasons.includes("weak_crypto_context")) return translateNow("dashboard.attention.consequence.crypto");
  if (reasons.includes("high_blast_radius") || reasons.includes("resource_blast_radius")) return translateNow("dashboard.attention.consequence.impact");
  if (reasons.includes("stale_rotation")) return translateNow("dashboard.attention.consequence.rotation");
  return translateNow("dashboard.attention.consequence.review");
}

function dashboardOwner(owner: EffectiveOwner): string {
  switch (owner.state) {
    case "named":
      return translateNow("dashboard.attention.ownerNamed", { owner: owner.name });
    case "present":
      return translateNow("dashboard.attention.ownerPresent");
    case "missing":
      return translateNow("dashboard.attention.ownerMissing");
    case "unknown":
      return translateNow("dashboard.attention.ownerUnknown");
  }
}

function dashboardDeadline(expiresAt?: string): string {
  const deadline = deadlineTime(expiresAt);
  if (deadline === null) return translateNow("dashboard.attention.deadlineUnknown");
  const days = Math.ceil((deadline - Date.now()) / dayMs);
  if (days < 0) return translateNow("dashboard.attention.deadlineExpired");
  if (days === 0) return translateNow("dashboard.attention.deadlineToday");
  return translateNow(days === 1 ? "dashboard.attention.deadlineOne" : "dashboard.attention.deadlineMany", { count: String(days) });
}

const pqcAlgorithmPattern = /^(ml-kem|ml-dsa|slh-dsa|hybrid)/i;

// The tiles and charts below show the server's counts of every certificate. They used to
// count the first page of the inventory, so above twenty certificates they said twenty.

function pqcReadyCount(health: CertificateHealthDashboard): number {
  return (health.key_algorithms ?? []).filter((row) => pqcAlgorithmPattern.test(row.name)).reduce((sum, row) => sum + row.count, 0);
}

/** The active certificates by key algorithm: the four most common ones and the others together. */
function algorithmMix(health: CertificateHealthDashboard): Array<{ algo: string; n: number }> {
  const rows = (health.key_algorithms ?? []).map((row) => ({ algo: row.name, n: row.count }));
  if (rows.length <= 5) return rows;
  const others = rows.slice(4).reduce((sum, row) => sum + row.n, 0);
  return [...rows.slice(0, 4), { algo: translateNow("dashboard.algorithmMix.others"), n: others }];
}

/** Active certificates by the time that is left, without expired and deliberately short-lived ones. */
function expiryBands(health: CertificateHealthDashboard): Array<{ label: string; n: number; tone: "crit" | "warn" | "ok" }> {
  const { active, expected_ephemeral, expired, unknown_expiry_count, expiring_7d, expiring_7d_renewing = 0, expiring_30d, expiring_90d } = health.summary;
  return [
    { label: translateNow("source.7d.bf8cc07ad6"), n: expiring_7d, tone: expiring_7d > expiring_7d_renewing ? "crit" : "ok" },
    { label: translateNow("source.7.30d.59a2cd28cb"), n: expiring_30d - expiring_7d, tone: "warn" },
    { label: translateNow("source.30.90d.4e79b75fb1"), n: expiring_90d - expiring_30d, tone: "ok" },
    { label: translateNow("source.90d.3ba89ead35"), n: active - expected_ephemeral - expired - unknown_expiry_count - expiring_90d, tone: "ok" },
  ];
}

/** Dashboard is the single pane of glass over every non-human identity. Both
 * tenants and the isolated preview render through the same served read-model
 * shapes; previewData supplies those shapes only in the explicit demo build. */
export function Dashboard() {
  const { user, loading } = useAuth();
  const { t } = useTranslation();
  if (loading) return <LoadingState>{t("app.loading")}</LoadingState>;
  const fullOverview = ["certs:read", "risk:read", "identities:read", "nhi:read", "discovery:read", "lifecycle:read"].every((p) => hasPermission(user, p));
  if (fullOverview) return <DashboardOverview />;
  const tasks = [
    ["/request", "nav.item.requestCredential"],
    ["/profiles", "nav.item.profiles"],
    ["/risk", "nav.item.risk"],
    ["/identities", "nav.item.identities"],
    ["/trust-operations", "trustOperations.title"],
    ["/secrets/engines", hasPermission(user, "secrets:read") ? "secrets.route.engines" : "secrets.awsHoney.heading"],
  ] as const;
  return (
    <section aria-labelledby="dashboard-heading" className="space-y-6">
      <PageHeader title={t("nav.item.dashboard")} titleId="dashboard-heading" description={t("dashboard.limited")} />
      <div className="flex flex-wrap items-center gap-4">
        {tasks
          .filter(([to]) => hasAnyPermission(user, permissionAnyForPath(to)))
          .map(([to, key]) => (
            <Link key={to} to={to} className="text-sm font-semibold text-brand-accent hover:underline">
              {t(key)}
            </Link>
          ))}
      </div>
      {hasPermission(user, "certs:read") ? <CertificateAccessPanel /> : null}
      {hasPermission(user, "audit:read") ? <RecentAuditPanel scoped /> : null}
    </section>
  );
}

function CertificateAccessPanel() {
  const { user } = useAuth();
  const { t, formatNumber } = useTranslation();
  const health = useCertificateHealth(user);
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <Link className="text-brand-accent hover:underline" to="/certificates">
            {t("nav.item.certificates")}
          </Link>
        </CardTitle>
      </CardHeader>
      <CardContent>
        {dashboardSourceState([health]) ?? t("dashboard.certificates.active", { count: formatNumber(health.data?.summary.active ?? 0) })}
      </CardContent>
    </Card>
  );
}
function RecentAuditPanel({ scoped = false }: { scoped?: boolean }) {
  const recentAudit = useApiQuery(["recent-audit"], readRecentAudit, { live: { intervalMs: 60_000 } });
  return (
    <Card>
      <CardHeader className="flex-row items-baseline justify-between space-y-0">
        <CardTitle>
          {translateNow("source.recent.activity.6cb44b5633")}{" "}
          <span className="ml-1 text-caption font-normal text-muted-foreground">{translateNow("source.audit.stream.22c7391e55")}</span>
        </CardTitle>
        <Link to="/audit" className="text-caption font-medium text-brand-accent hover:underline">
          {scoped ? translateNow("nav.item.audit") : translateNow("source.explorer.464ef011fa")}
        </Link>
      </CardHeader>
      <CardContent>
        {recentAudit.loading || recentAudit.error ? (
          <DashboardEvidenceState
            loading={recentAudit.loading}
            error={recentAudit.error}
            errorValue={recentAudit.errorValue}
            fetching={recentAudit.fetching}
            retry={recentAudit.refetch}
          />
        ) : (
          <RecentAuditList events={recentAudit.data ?? []} />
        )}
      </CardContent>
    </Card>
  );
}

/** Rows that Home reads of a list. Its counts come from the summary of the answer. */
const topRows = 10;

function DashboardOverview() {
  const { preview, user } = useAuth();
  const { formatNumber, locale, timeZone, t } = useTranslation();
  const secretsList = useCapabilityExecution("F63", "listSecrets");
  const incidentList = useCapabilityExecution("F31", "listIncidentExecutions");
  // S-C5 live tiles: Home's answers poll while the tab is visible (30s for
  // KPI feeds, 60s for the audit stream), pause entirely while hidden, and
  // catch up the moment the operator returns (certctl PERF-H1 pattern).
  const health = useCertificateHealth(user);
  const changedFiles = useHostFileChanges().data?.items.length ?? 0;
  const urgentRisk = useApiQuery(["risk", "contextual-priorities", { limit: topRows }], () => api.contextualRiskPriorities({ limit: topRows }), {
    live: { intervalMs: 30_000 },
  });
  // The report above also reads access records. Someone who may not read those still sees the scores.
  const riskRanking = useApiQuery(["risk", "ranking", { limit: topRows }], () => api.riskRanking({ sort: "score", limit: topRows }), {
    enabled: urgentRisk.error !== null,
    live: { intervalMs: 30_000 },
  });
  const risk = urgentRisk.error !== null ? riskRanking : urgentRisk;
  const nhiInventory = useApiQuery(["nhi-inventory"], readNhiInventory, { live: { intervalMs: 30_000 } });
  const rotationRuns = useApiQuery(["rotation-runs", { limit: 100 }], () => api.rotationRuns({ limit: 100 }), { live: { intervalMs: 30_000 } });
  // D2: what the estate is actually SERVING, as against what was deployed. The
  // two diverge silently, and this is the only tile on this page sourced from
  // observations rather than from trstctl's own records.
  const verifications = useApiQuery(
    ["endpoint-verifications"],
    () => (typeof api.endpointVerifications === "function" ? api.endpointVerifications() : Promise.reject(new Error("unavailable"))),
    { live: { intervalMs: 60_000 } },
  );
  const secretsCount = useApiQuery(["secrets-count"], readSecretsCount, {
    enabled: hasPermission(user, "secrets:read") && !secretsList.checking && secretsList.runnable,
    live: { intervalMs: 30_000 },
  });
  const openIncidents = useApiQuery(["open-incidents"], readOpenIncidents, {
    enabled: hasPermission(user, "incidents:read") && !incidentList.checking && incidentList.runnable,
    live: { intervalMs: 30_000 },
  });

  const codeSigningHealth = useApiQuery(["code-signing-health"], readCodeSigningHealth, { live: { intervalMs: 30_000 } });
  const discoveryHealth = useApiQuery(["discovery-health"], readDiscoveryHealth, { live: { intervalMs: 30_000 } });
  const urgentRows = (urgentRisk.data?.priorities ?? []).filter((row) => row.severity === "critical" || row.severity === "high").slice(0, 5);
  const topRisk = urgentRisk.data
    ? (urgentRisk.data.priorities ?? []).slice(0, 5).map((row) => ({ ...row, score: row.contextual_score }))
    : (riskRanking.data?.credentials ?? []).slice(0, 5);
  const credentialRisk = urgentRisk.data?.urgent_summary?.credential_risk ?? riskRanking.data ?? { critical: 0, high: 0 };
  const listed = [...new Set((urgentRows.length ? urgentRows : topRisk).flatMap((row) => [row.credential_id, row.subject]))].filter(Boolean).sort();
  const ownership = useApiQuery(["ownership-attribution", { match: listed }], () => api.ownershipAttribution({ match: listed }), {
    enabled: listed.length > 0,
    live: { intervalMs: 60_000 },
  });
  const [dismissed, setDismissed] = useState(false);
  // The same read as the lines of Home: a refused installation must not stand under a quiet headline.
  const homeLines = useApiQuery(["home-attention"], () => api.homeAttention(), {
    enabled: !preview && hasPermission(user, "identities:read"),
    live: { intervalMs: 30_000 },
  });
  const notInstalled = homeLines.data?.installations_refused?.length ?? 0;

  const urgentSummary = dashboardSourceReady(urgentRisk) ? urgentRisk.data?.urgent_summary : undefined;
  // Risk scores and expired leaves overlap. They cannot be added together.
  // The server counts only active lifecycle records outside expected ephemeral expiry.
  const inventory = dashboardSourceReady(health) ? health.data?.summary : undefined;
  const expired =
    inventory &&
    [inventory.active, inventory.expected_ephemeral, inventory.expired].every((n) => Number.isSafeInteger(n) && n >= 0) &&
    inventory.expired + inventory.expected_ephemeral <= inventory.active
      ? inventory.expired
      : null;
  const expiryWarning =
    expired && expired > 0 ? t(expired === 1 ? "dashboard.attention.expiredOne" : "dashboard.attention.expiredMany", { count: formatNumber(expired) }) : null;
  // A certificate that renews by itself on time is nobody's work and is not counted.
  const endingSoon = inventory ? Math.max(0, inventory.expiring_7d - (inventory.expiring_7d_renewing ?? 0)) : 0;
  const canRequest = hasAnyPermission(user, permissionAnyForPath("/request"));
  const canSetUp = hasAnyPermission(user, permissionAnyForPath("/wizard"));
  const recordSummary =
    nhiInventory.data?.record_summary?.counting_mode === "durable_source_records_not_unique_credentials" ? nhiInventory.data.record_summary : null;
  const setup = useApiQuery(tenantSetupQueryKey(user?.tenant_id), () => api.tenantSetupChecklist(), {
    enabled: !preview && Boolean(user?.tenant_id) && hasPermission(user, "access:read"),
    live: { intervalMs: 30_000 },
  });
  const checklist = !preview && hasPermission(user, "access:read") && !setup.errorValue ? setup.data : null;
  // The welcome is for an installation that has not issued its first certificate: after that, what is left is a list of open points.
  const showOnboarding = canSetUp && !dismissed && checklist?.guide_complete === false && checklist.first_workload_certificate === false;
  const remainingSetup = checklist
    ? [
        checklist.key_backup_confirmed === false && t("wizard.organization.pendingBackup"),
        // A CA that exists ends this point, even when the setup guide was told to choose one later.
        checklist.ca_configured === false && t("wizard.organization.pendingCA"),
        checklist.first_workload_certificate === false && t("wizard.organization.pendingCertificate"),
        checklist.second_administrator === false && t("wizard.organization.pendingAdmin"),
        checklist.identity_provider_configured === false && t("wizard.organization.pendingProvider"),
        checklist.agent_seen === false && t("wizard.organization.pendingHeartbeat"),
      ].filter((item): item is string => typeof item === "string")
    : [];
  const servedRotationRuns = rotationRuns.data?.items ?? [];
  const estate = dashboardSourceReady(health) ? health.data : null;

  const urgentValue = urgentSummary?.status === "complete" ? urgentSummary.urgent : "—";
  const urgentSub =
    urgentSummary?.status === "complete"
      ? t("dashboard.urgentRisk.allProjections")
      : urgentRisk.loading
        ? t("dashboard.urgentRisk.loading")
        : t("dashboard.urgentRisk.unavailable");

  const kpis = {
    certificates: estate?.summary.active ?? "—",
    identities: dashboardSourceReady(nhiInventory) ? (recordSummary?.managed_identity_records ?? "—") : "—",
    secrets: secretsList.runnable && dashboardSourceReady(secretsCount) && secretsCount.data ? countTile(secretsCount.data) : "—",
    agentRecords: dashboardSourceReady(nhiInventory) ? (recordSummary?.agent_records ?? "—") : "—",
    // A certificate that is close to its end but renews by itself on time is not a problem: it is counted apart.
    expiring7d: estate ? Math.max(0, estate.summary.expiring_7d - (estate.summary.expiring_7d_renewing ?? 0)) : "—",
    urgentRisk: urgentValue,
    openIncidents: incidentList.runnable && dashboardSourceReady(openIncidents) && openIncidents.data ? countTile(openIncidents.data) : "—",
    pqcReady: estate ? pqcReadyCount(estate) : "—",
  };

  const sourceMessage = (source: DashboardSource) =>
    source.loading ? t("dashboard.workspaceHealth.loading") : !dashboardSourceReady(source) ? t("dashboard.workspaceHealth.unavailable") : undefined;

  const contextualRotateFirst = urgentRows.map((row) => ({
    subject: row.subject,
    detail: t("dashboard.attention.itemReason", { kind: dashboardRiskKind(row.kind), reason: dashboardRiskReason(row) }),
    workspace: dashboardWorkspace(row.kind),
    consequence: dashboardConsequence(row),
    deadline: dashboardDeadline(row.expires_at),
    automation: t("dashboard.attention.automationUnknown"),
    owner: dashboardOwner(effectiveOwnerForRisk(row, ownership.data, ownership.loading || ownership.error !== null)),
    nextAction: row.recommended_action || t("dashboard.attention.nextActionReview"),
    score: Math.round(row.contextual_score),
  }));
  const rotateFirst = contextualRotateFirst.length
    ? contextualRotateFirst
    : topRisk.map((r) => ({
        subject: r.subject,
        detail: t("dashboard.attention.reviewReason"),
        workspace: dashboardWorkspace(r.kind),
        consequence: t("dashboard.attention.consequence.review"),
        deadline: dashboardDeadline(r.expires_at),
        automation: t("dashboard.attention.automationUnknown"),
        owner: dashboardOwner(effectiveOwnerForRisk(r, ownership.data, ownership.loading || ownership.error !== null)),
        nextAction: t("dashboard.attention.nextActionReview"),
        score: Math.round(r.score),
      }));
  const criticalAttention = urgentRisk.data?.summary?.critical ?? 0;
  const highAttention = urgentRisk.data?.summary?.high ?? 0;
  const attentionCount =
    urgentSummary?.status === "complete" && Number.isSafeInteger(urgentSummary.urgent) && urgentSummary.urgent >= 0 ? urgentSummary.urgent : null;
  const attentionRows = attentionCount && attentionCount > 0 ? rotateFirst.slice(0, 3) : [];
  let attentionTitle = t("dashboard.attention.unavailable");
  let attentionDetail = t("dashboard.attention.unavailableHelp");
  // The first read of a large inventory on a busy host takes a while. It has not failed.
  if (urgentRisk.loading) {
    attentionTitle = t("dashboard.attention.checking");
    attentionDetail = "";
  } else if (attentionCount !== null && attentionCount > 0) {
    attentionTitle = t(attentionCount === 1 ? "dashboard.attention.needsAttentionOne" : "dashboard.attention.needsAttentionMany", {
      count: formatNumber(attentionCount),
    });
    attentionDetail = t("dashboard.attention.breakdown", { critical: formatNumber(criticalAttention), high: formatNumber(highAttention) });
  } else if (notInstalled > 0) {
    attentionTitle = t("dashboard.attention.notInstalled", { count: notInstalled });
    attentionDetail = t("dashboard.attention.notInstalledHelp");
  } else if (attentionCount === 0 && changedFiles > 0) {
    // A quiet risk score says nothing about files somebody changed on a host.
    attentionTitle = t("hostFiles.title");
    attentionDetail = "";
  } else if (attentionCount === 0 && expiryWarning) {
    attentionTitle = expiryWarning;
    attentionDetail = t("dashboard.attention.expiredHelp");
  } else if (attentionCount === 0 && endingSoon > 0) {
    attentionTitle = t("dashboard.attention.endingSoon", { count: endingSoon });
    attentionDetail = "";
  } else if (attentionCount === 0) {
    attentionTitle = t(expired === null ? "dashboard.attention.quietScores" : "dashboard.attention.healthy");
    attentionDetail = expired === null ? "" : t("dashboard.attention.healthyHelp");
  }
  const machineIdentityCount = recordSummary?.total_records ?? 0;

  // Nothing observed means no tile. A verified percentage over an estate
  // nobody has probed would read as an all-clear that nothing earned.
  const summary = verifications.data?.summary;
  const oldestCheckTime = (verifications.data?.items ?? [])
    .map((row) => Date.parse(row.last_checked_at || ""))
    .filter((time) => Number.isFinite(time))
    .reduce<number | null>((oldest, time) => (oldest === null ? time : Math.min(oldest, time)), null);
  const verificationTile =
    summary && summary.endpoints > 0
      ? {
          percent: summary.verified_percent,
          sub:
            (summary.diverged > 0
              ? `${summary.diverged} diverged`
              : summary.unreachable > 0
                ? `${summary.unreachable} unreachable`
                : summary.not_checked > 0
                  ? `${summary.not_checked} awaiting relay recheck`
                  : `${summary.verified}/${summary.endpoints} matched at last check`) +
            ` · oldest check ${oldestCheckTime === null ? "time unavailable" : formatDateTime(oldestCheckTime, { locale, timeZone })}`,
          tone: summary.diverged > 0 ? ("crit" as const) : summary.unreachable > 0 || summary.not_checked > 0 ? ("warn" as const) : undefined,
        }
      : null;

  return (
    <section aria-labelledby="dashboard-heading" className="space-y-6">
      <PageHeader
        title={t("nav.item.dashboard")}
        titleId="dashboard-heading"
        description={t("dashboard.homeDescription")}
        technicalDetails={t("dashboard.homeTechnicalDetails")}
        actions={
          attentionRows.length > 0 ? (
            <ActionLink to="/risk?sort=score" icon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />} primary>
              {t("dashboard.attention.reviewTopIssue")}
            </ActionLink>
          ) : expiryWarning ? (
            <ActionLink to="/certificates?expiry=expired" icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />} primary>
              {t("dashboard.attention.expiredAction")}
            </ActionLink>
          ) : canRequest ? (
            <ActionLink to="/request" icon={<KeyRound className="h-4 w-4" aria-hidden="true" />} primary>
              {translateNow("source.issue.credential.ab0616c48f")}
            </ActionLink>
          ) : null
        }
      />
      <ProviderRequestsWaiting />
      <ProviderHostActions />
      <OwnerRoleRequests />

      <OpenIncidentLines />
      <ChangedHostFiles />
      <AttentionLines lines={["ended", "renewals"]} />
      <OfflineHostLines />
      <AttentionLines lines={["revoked"]} />
      <ChannelProblemLines />
      <AttentionLines lines={["owners"]} />
      <AttentionLines lines={["rules"]} />
      <WarningsReminder />

      {showOnboarding && (
        <EmptyState
          icon={<Rocket className="h-5 w-5" aria-hidden="true" />}
          title={translateNow("source.welcome.to.trstctl.let.s.set.it.up.7d04de0c8b")}
          primaryAction={{ label: translateNow("source.set.up.trstctl.b56c208e41"), to: "/wizard", icon: <Rocket className="h-4 w-4" aria-hidden="true" /> }}
          secondaryAction={{ label: translateNow("source.explore.the.console.1f6607ee75"), onClick: () => setDismissed(true) }}
        >
          {t("dashboard.empty.description", { count: onboardingStepCount })}
        </EmptyState>
      )}

      {!preview && remainingSetup.length === 1 && (
        <p className="ui-panel p-comfortable text-sm">
          <span className="font-semibold">{t("wizard.organization.remainingOne")}</span> {remainingSetup[0]}
          {canSetUp ? (
            <>
              {" "}
              <Link className="font-semibold text-brand-accent underline" to="/wizard">
                {t("wizard.organization.remainingOneAction")}
              </Link>
            </>
          ) : null}
        </p>
      )}

      {!preview && remainingSetup.length > 1 && (
        <section aria-labelledby="dashboard-setup-remaining" className="ui-panel grid gap-2 p-comfortable">
          <h2 id="dashboard-setup-remaining" className="text-title font-semibold">
            {t("wizard.organization.remaining")}
          </h2>
          {!canSetUp && <p className="text-sm">{t("dashboard.attention.setupReadOnly")}</p>}
          <ul className="list-disc space-y-1 ps-5 text-sm">
            {remainingSetup.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </section>
      )}

      <section aria-labelledby="dashboard-attention-heading" className="border-b border-border pb-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 id="dashboard-attention-heading" className="text-heading font-semibold">
              {attentionTitle}
            </h2>
            {attentionDetail && <p className="mt-1 text-body text-muted-foreground">{attentionDetail}</p>}
            {endingSoon > 0 && attentionCount !== null && (
              <Link className="mt-1 block text-sm font-semibold text-brand-accent underline" to="/certificates?expiry=7d">
                {t("dashboard.attention.endingSoonAction")}
              </Link>
            )}
            {expiryWarning && attentionCount !== 0 && (
              <Link className="mt-1 block text-sm font-semibold text-brand-accent underline" to="/certificates?expiry=expired">
                {expiryWarning}
              </Link>
            )}
            {expired === null && (
              <p className="mt-1 text-sm text-status-warning">
                {health.loading && typeof api.certificateHealth === "function" ? (
                  t("dashboard.workspaceHealth.loading")
                ) : (
                  <Link to="/certificates" className="underline">
                    {t("dashboard.attention.expiryUnknown")}
                  </Link>
                )}
              </p>
            )}
          </div>
          <details className="relative">
            <summary className="cursor-pointer rounded-control border border-border px-3 py-2 text-sm font-medium hover:bg-muted/60">
              {t("dashboard.moreActions")}
            </summary>
            <div className="absolute inset-e-0 top-11 z-10 grid min-w-56 gap-1 rounded-panel border border-border bg-card p-2 shadow-elevation2">
              <Link to="/discovery" className="rounded-control px-3 py-2 text-sm hover:bg-muted">
                {translateNow("source.discover.d4a33d5b78")}
              </Link>
              <Link to="/identities" className="rounded-control px-3 py-2 text-sm hover:bg-muted">
                {translateNow("source.rotate.c3613b1704")}
              </Link>
            </div>
          </details>
        </div>

        <RevokedStillServedPanel health={health.data} />
        {attentionRows.length > 0 ? (
          <ul className="mt-4 divide-y divide-border" aria-label={t("dashboard.attention.listLabel")}>
            {attentionRows.map((row) => (
              <li key={row.subject} className="grid min-w-0 gap-3 py-4 lg:grid-cols-[minmax(12rem,1fr)_minmax(18rem,1.4fr)_auto] lg:items-center">
                <span className="min-w-0">
                  <strong className="block truncate text-body">{row.subject}</strong>
                  <span className="mt-1 block text-caption font-medium text-brand-accent">{row.workspace}</span>
                  <span className="mt-1 block text-caption text-muted-foreground">{row.deadline}</span>
                </span>
                <dl className="grid gap-1 text-sm">
                  <div>
                    <dt className="sr-only">{t("dashboard.attention.consequenceLabel")}</dt>
                    <dd className="font-medium">{row.consequence}</dd>
                  </div>
                  <div>
                    <dt className="sr-only">{t("dashboard.attention.automationLabel")}</dt>
                    <dd className="text-muted-foreground">{row.automation}</dd>
                  </div>
                  <div>
                    <dt className="sr-only">{t("dashboard.attention.ownerLabel")}</dt>
                    <dd className="text-muted-foreground">{row.owner}</dd>
                  </div>
                  <div>
                    <dt className="sr-only">{t("dashboard.attention.nextActionLabel")}</dt>
                    <dd className="text-muted-foreground">{row.nextAction}</dd>
                  </div>
                </dl>
                <Link to="/risk?sort=score" className="shrink-0 text-sm font-medium text-brand-accent hover:underline">
                  {t("dashboard.attention.review")}
                </Link>
              </li>
            ))}
          </ul>
        ) : null}

        {recordSummary ? (
          <div className="mt-4 text-caption text-muted-foreground">
            <p>
              {t("dashboard.estateSummary.total", { records: formatNumber(recordSummary.total_records) })}{" "}
              {[
                { to: "/identities", key: "dashboard.estateSummary.identities", count: recordSummary.managed_identity_records },
                { to: "/certificates?status=active", key: "dashboard.estateSummary.certificates", count: recordSummary.certificate_records },
                { to: "/discovery", key: "dashboard.estateSummary.findings", count: recordSummary.discovery_finding_records },
                { to: "/admin/access", key: "dashboard.estateSummary.tokens", count: recordSummary.api_token_records },
                { to: "/agents", key: "dashboard.estateSummary.agents", count: recordSummary.agent_records },
              ].map((part, index) => (
                <span key={part.to}>
                  {index > 0 ? " · " : ""}
                  <Link to={part.to} className="font-medium text-brand-accent hover:underline">
                    {t(part.key as MessageKey, { count: formatNumber(part.count) })}
                  </Link>
                </span>
              ))}
            </p>
            <p className="mt-1">{t("dashboard.estateSummary.countingRule")}</p>
          </div>
        ) : (
          <p className="mt-4 text-caption font-medium text-status-warning">
            {nhiInventory.loading ? t("dashboard.workspaceHealth.loading") : t("dashboard.estateSummary.unavailable")}
          </p>
        )}
      </section>

      <OutcomeWorkflows />

      <section aria-labelledby="dashboard-workspace-health-heading" className="space-y-3">
        <div>
          <h2 id="dashboard-workspace-health-heading" className="text-title font-semibold">
            {t("dashboard.workspaceHealth.title")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("dashboard.workspaceHealth.help")}</p>
        </div>
        <ul aria-label={t("dashboard.workspaceHealth.label")} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
          <WorkspaceHealthLink
            to="/discovery"
            icon={<Activity className="h-4 w-4" aria-hidden="true" />}
            workspace={t("nav.space.discovery")}
            state={
              discoveryHealth.loading
                ? t("dashboard.workspaceHealth.loading")
                : discoveryHealth.data === null
                  ? t("dashboard.workspaceHealth.unavailable")
                  : t("dashboard.workspaceHealth.discovery", {
                      sources: discoveryHealth.data.sources,
                      findings: discoveryHealth.data.openFindings,
                    })
            }
            urgent={!discoveryHealth.loading && (discoveryHealth.data === null || discoveryHealth.data.failedRuns > 0 || discoveryHealth.data.more)}
          />
          <WorkspaceHealthLink
            to="/certificates"
            icon={<ScrollText className="h-4 w-4" aria-hidden="true" />}
            workspace={t("nav.module.certificates")}
            state={
              expired && expiryWarning
                ? t("dashboard.attention.expiredMetric", { count: formatNumber(expired) })
                : expired === null
                  ? t(health.loading ? "dashboard.workspaceHealth.loading" : "dashboard.workspaceHealth.unavailable")
                  : (sourceMessage(health) ?? t("dashboard.workspaceHealth.certificates", { count: String(kpis.expiring7d) }))
            }
            urgent={expired !== 0 || health.error !== null || (typeof kpis.expiring7d === "number" && kpis.expiring7d > 0)}
          />
          <WorkspaceHealthLink
            to="/identities/all"
            icon={<Bot className="h-4 w-4" aria-hidden="true" />}
            workspace={t("nav.space.workload")}
            state={
              nhiInventory.loading
                ? t("dashboard.workspaceHealth.loading")
                : nhiInventory.error || !recordSummary
                  ? t("dashboard.workspaceHealth.unavailable")
                  : machineIdentityCount === 1
                    ? t("dashboard.workspaceHealth.machinesOne")
                    : t("dashboard.workspaceHealth.machines", { count: String(machineIdentityCount) })
            }
            urgent={nhiInventory.error !== null || (!nhiInventory.loading && !recordSummary)}
          />
          <WorkspaceHealthLink
            to="/secrets"
            icon={<Boxes className="h-4 w-4" aria-hidden="true" />}
            workspace={t("nav.module.secrets")}
            state={
              secretsList.checking || (secretsList.runnable && secretsCount.loading)
                ? t("dashboard.workspaceHealth.loading")
                : !secretsList.runnable || secretsCount.data === null
                  ? t("dashboard.workspaceHealth.unavailable")
                  : t("dashboard.workspaceHealth.secrets", { count: countPhrase(secretsCount.data) })
            }
            urgent={!secretsList.checking && (!secretsList.runnable || secretsCount.data === null)}
          />
          <WorkspaceHealthLink
            to="/codesign"
            icon={<FileSignature className="h-4 w-4" aria-hidden="true" />}
            workspace={t("nav.space.posture")}
            state={
              codeSigningHealth.loading
                ? t("dashboard.workspaceHealth.loading")
                : codeSigningHealth.data === null
                  ? t("dashboard.workspaceHealth.unavailable")
                  : t("dashboard.workspaceHealth.signing", { failures: String(codeSigningHealth.data.failures), total: String(codeSigningHealth.data.total) })
            }
            urgent={!codeSigningHealth.loading && (codeSigningHealth.data === null || codeSigningHealth.data.failures > 0)}
          />
          <WorkspaceHealthLink
            to="/trust-operations"
            icon={<Siren className="h-4 w-4" aria-hidden="true" />}
            workspace={t("nav.space.platform")}
            state={
              incidentList.checking || (incidentList.runnable && openIncidents.loading)
                ? t("dashboard.workspaceHealth.loading")
                : !incidentList.runnable || openIncidents.data === null
                  ? t("dashboard.workspaceHealth.unavailable")
                  : t("dashboard.workspaceHealth.incidents", { count: countPhrase(openIncidents.data) })
            }
            urgent={!incidentList.checking && (!incidentList.runnable || openIncidents.data === null || openIncidents.data.count > 0)}
          />
        </ul>
      </section>

      {/* 47-day renewal readiness on the global home: the statement lives here,
          the simulator stays on Certificates. */}
      <DashboardSourceBoundary title={t("source.47.day.renewal.readiness.971543ca36")} sources={[health]}>
        <ReadinessPanel
          renewal={estate?.renewal}
          actions={
            <Link to="/certificates?tab=renewal" className="text-caption font-medium text-brand-accent hover:underline">
              {t("dashboard.readiness.viewAll")}
            </Link>
          }
        />
      </DashboardSourceBoundary>

      <details className="group border-t border-border pt-4">
        <summary className="cursor-pointer text-sm font-semibold text-foreground hover:text-brand-accent">
          {t("dashboard.exploreMetrics")}
          <span className="ms-2 text-caption font-normal text-muted-foreground">{t("dashboard.exploreMetricsHelp")}</span>
        </summary>
        <div className="mt-5 grid gap-6">
          {/* KPI row: retained as exact operational depth, after the answer. */}
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Kpi
              icon={<ScrollText className="h-4 w-4" />}
              label={t("dashboard.kpi.activeCertificates")}
              value={kpis.certificates}
              sub={sourceMessage(health)}
              to="/certificates?status=active"
            />
            <Kpi icon={<KeyRound className="h-4 w-4" />} label="Identities (NHI)" value={kpis.identities} sub={sourceMessage(nhiInventory)} to="/identities" />
            <Kpi
              icon={<Boxes className="h-4 w-4" />}
              label="Secrets"
              value={kpis.secrets}
              sub={
                secretsList.checking
                  ? t("dashboard.workspaceHealth.loading")
                  : secretsList.runnable
                    ? sourceMessage(secretsCount)
                    : t("dashboard.workspaceHealth.unavailable")
              }
              to="/secrets"
            />
            <Kpi
              icon={<Activity className="h-4 w-4" />}
              label={t("dashboard.kpi.agentRecords")}
              value={kpis.agentRecords}
              sub={sourceMessage(nhiInventory)}
              to="/agents"
            />
            <Kpi
              icon={<AlertTriangle className="h-4 w-4" />}
              label="Expiring ≤7d"
              value={kpis.expiring7d}
              sub={sourceMessage(health) ?? t("dashboard.expiring.renewsByItself", { count: estate?.summary.expiring_7d_renewing ?? 0 })}
              tone={typeof kpis.expiring7d === "number" ? "warn" : undefined}
              to="/certificates?expiry=7d"
            />
            <Kpi
              icon={<ShieldAlert className="h-4 w-4" />}
              label={t("dashboard.urgentRisk.label")}
              value={kpis.urgentRisk}
              sub={urgentSub}
              tone={typeof kpis.urgentRisk === "number" && kpis.urgentRisk > 0 ? "crit" : undefined}
              to="/risk?sort=score"
            />
            {verificationTile ? (
              <Kpi
                icon={<ShieldCheck className="h-4 w-4" />}
                label="Endpoint matches at last check"
                value={verificationTile.percent}
                valueSuffix="%"
                sub={verificationTile.sub}
                tone={verificationTile.tone}
                to="/connectors"
              />
            ) : null}
            <Kpi
              icon={<Siren className="h-4 w-4" />}
              label="Open incidents"
              value={kpis.openIncidents}
              sub={kpis.openIncidents === "—" ? "unavailable" : kpis.openIncidents === 0 ? "none" : `${kpis.openIncidents} active`}
              tone={kpis.openIncidents === "—" ? undefined : kpis.openIncidents === 0 ? "ok" : "warn"}
              to="/incidents"
            />
            <Kpi
              icon={<ShieldCheck className="h-4 w-4" />}
              label="Future-ready"
              value={kpis.pqcReady}
              sub={sourceMessage(health)}
              to="/posture"
              tone={typeof kpis.pqcReady === "number" ? "ok" : undefined}
            />
          </div>

          <DashboardSourceBoundary title={t("nhi.inventory.title")} sources={[nhiInventory, risk]}>
            <NhiInventory inventory={nhiInventory.data ?? undefined} highRisk={credentialRisk.critical + credentialRisk.high} />
          </DashboardSourceBoundary>
          <DashboardSourceBoundary title={t("source.alert.center.9bbd88c00f")} sources={[risk, health]}>
            <NotificationCenter
              risks={
                urgentRisk.data ? (urgentRisk.data.priorities ?? []).map((row) => ({ ...row, score: row.base_score })) : (riskRanking.data?.credentials ?? [])
              }
              certs={estate?.expiring ?? []}
              totals={
                estate
                  ? {
                      critical: credentialRisk.critical + estate.summary.expired + estate.summary.expiring_7d - (estate.summary.expiring_7d_renewing ?? 0),
                      high: credentialRisk.high,
                      warning:
                        estate.summary.expiring_30d -
                        estate.summary.expiring_7d -
                        ((estate.summary.expiring_30d_renewing ?? 0) - (estate.summary.expiring_7d_renewing ?? 0)),
                    }
                  : undefined
              }
            />
          </DashboardSourceBoundary>
          <DashboardTrendCharts
            health={estate}
            rotationRuns={servedRotationRuns}
            certificateState={dashboardSourceState([health])}
            rotationState={dashboardSourceState([rotationRuns])}
          />

          {/* Algorithm and expiry projections use the same served response shapes in both modes. */}
          <div className="grid gap-4 lg:grid-cols-3">
            <Card>
              <CardHeader>
                <CardTitle>
                  {translateNow("source.algorithm.mix.a5ab80b898")}{" "}
                  <span className="ml-1 text-caption font-normal text-muted-foreground">{translateNow("source.by.key.type.7228596a06")}</span>
                </CardTitle>
              </CardHeader>
              <CardContent>
                {!estate ? (
                  dashboardSourceState([health])
                ) : (
                  <Donut
                    segments={algoSegments(algorithmMix(estate))}
                    ariaLabel="Algorithm mix by key type"
                    centerLabel={formatNumber(estate.summary.active)}
                    centerSub="certificates"
                    withLegend
                  />
                )}
              </CardContent>
            </Card>
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>
                  {translateNow("source.expiry.bands.cbfe64f7cb")}{" "}
                  <span className="ml-1 text-caption font-normal text-muted-foreground">{translateNow("source.time.to.expiry.b1bf11183a")}</span>
                </CardTitle>
              </CardHeader>
              <CardContent>{estate ? <Bands bands={expiryBands(estate)} /> : dashboardSourceState([health])}</CardContent>
            </Card>
          </div>

          {/* Exact risk ordering and immutable activity remain reachable. */}
          <div className="grid gap-4 lg:grid-cols-3">
            <Card>
              <CardHeader className="flex-row items-baseline justify-between space-y-0">
                <CardTitle>
                  {translateNow("source.rotate.first.f4ea83b5ca")}{" "}
                  <span className="ml-1 text-caption font-normal text-muted-foreground">{translateNow("source.highest.risk.c56ed7dd58")}</span>
                </CardTitle>
                <Link to="/risk?sort=score" className="text-caption font-medium text-brand-accent hover:underline">
                  {translateNow("source.view.all.9a780508de")}
                </Link>
              </CardHeader>
              <CardContent>
                {dashboardSourceState([risk]) ?? (
                  <ul className="-mt-1 divide-y divide-border">
                    {rotateFirst.map((r) => (
                      <li key={r.subject} className="flex items-center justify-between gap-3 py-2">
                        <span className="min-w-0">
                          <span className="block truncate text-body font-medium">{r.subject}</span>
                          <span className="block truncate text-caption text-muted-foreground">{r.detail}</span>
                        </span>
                        <RiskPip score={r.score} />
                      </li>
                    ))}
                  </ul>
                )}
              </CardContent>
            </Card>

            {hasPermission(user, "audit:read") ? <RecentAuditPanel /> : null}
          </div>
        </div>
      </details>
    </section>
  );
}

/** Keep unavailable evidence separate from a verified empty result. */
type DashboardSource = {
  data: unknown;
  loading: boolean;
  error: string | null;
  errorValue: unknown;
  fetching: boolean;
  refetch: () => void;
};

function dashboardSourceReady(source: DashboardSource): boolean {
  return !source.loading && !source.error && source.data !== null && source.data !== undefined;
}

function dashboardSourceState(sources: DashboardSource[]): ReactNode {
  if (sources.every(dashboardSourceReady)) return null;
  const failed = sources.find((source) => source.error);
  return (
    <DashboardEvidenceState
      loading={sources.some((source) => source.loading)}
      error={failed?.error ?? null}
      errorValue={failed?.errorValue}
      fetching={sources.some((source) => source.fetching)}
      retry={() => sources.filter((source) => !dashboardSourceReady(source)).forEach((source) => source.refetch())}
    />
  );
}

function DashboardSourceBoundary({ title, sources, children }: { title: string; sources: DashboardSource[]; children: ReactNode }) {
  const state = dashboardSourceState(sources);
  return state ? (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent>{state}</CardContent>
    </Card>
  ) : (
    <>{children}</>
  );
}

function DashboardEvidenceState({
  loading,
  error,
  errorValue,
  fetching,
  retry,
}: {
  loading: boolean;
  error: string | null;
  errorValue: unknown;
  fetching: boolean;
  retry: () => void;
}) {
  const { t } = useTranslation();
  if (!error && loading) return <LoadingState>{t("app.loading")}</LoadingState>;
  const details = (
    <>
      <p>{error}</p>
      {isAccessDenied(errorValue) && <p className="mt-1">{t("dashboard.evidence.accessHelp")}</p>}
      <Button type="button" size="sm" variant="outline" className="mt-2" loading={fetching} onClick={retry}>
        {t("dashboard.evidence.retry")}
      </Button>
    </>
  );
  return isAccessDenied(errorValue) ? (
    <PermissionDeniedState>{details}</PermissionDeniedState>
  ) : (
    <ErrorState title={t("dashboard.workspaceHealth.unavailable")}>{details}</ErrorState>
  );
}

function DashboardTrendCharts({
  health,
  rotationRuns,
  certificateState,
  rotationState,
}: {
  health: CertificateHealthDashboard | null;
  rotationRuns: RotationRun[];
  certificateState: ReactNode;
  rotationState: ReactNode;
}) {
  const { locale, timeZone } = useTranslation();
  const formatPolicy = { locale, timeZone };
  const issuanceData = dayCounts(health?.recorded_by_day, "brand", formatPolicy);
  const renewalData = renewalTrendData(rotationRuns, formatPolicy);
  const expirationData = dayCounts(health?.expiring_by_day, "warning", formatPolicy);

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <TrendCard title={translateNow("source.issuance.rate.91f4b7ff0d")} description="certificates recorded by day, last 30 days">
        {certificateState ?? <TimeBarChart ariaLabel="Certificate issuance rate by day" data={issuanceData} tone="brand" />}
      </TrendCard>
      <TrendCard title={translateNow("source.renewal.jobs.ef0c816533")} description="success vs failure by day, latest 100 jobs">
        {rotationState ?? <StackedTimeBarChart ariaLabel="Renewal job success and failure trend" data={renewalData} />}
      </TrendCard>
      <TrendCard title={translateNow("source.expiration.timeline.d4a2b2aa1e")} description="next 90 days">
        {certificateState ?? <TimeBarChart ariaLabel="Certificate expirations over the next 90 days" data={expirationData} tone="warning" />}
      </TrendCard>
    </div>
  );
}

function TrendCard({ children, description, title }: { children: ReactNode; description: string; title: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {title} <span className="ml-1 text-caption font-normal text-muted-foreground">{description}</span>
        </CardTitle>
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

function ActionLink({ to, icon, children, primary }: { to: string; icon: ReactNode; children: ReactNode; primary?: boolean }) {
  return (
    <Link
      to={to}
      className={
        primary
          ? "inline-flex min-h-9 items-center gap-2 rounded-control bg-primary px-3 py-2 text-body font-medium text-primary-foreground shadow-elevation1 transition hover:brightness-110 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-background"
          : "inline-flex min-h-9 items-center gap-2 rounded-control border border-border bg-card px-3 py-2 text-body font-medium transition-colors hover:border-brand-accent/40 hover:bg-muted/60 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-background"
      }
    >
      <span className={primary ? "" : "text-brand-accent"}>{icon}</span>
      {children}
    </Link>
  );
}

function WorkspaceHealthLink({ to, icon, workspace, state, urgent }: { to: string; icon: ReactNode; workspace: string; state: string; urgent: boolean }) {
  return (
    <li>
      <Link to={to} className="ui-panel flex min-h-24 items-start gap-3 p-4 hover:border-brand-accent/50">
        <span className={urgent ? "mt-0.5 text-status-warning" : "mt-0.5 text-status-success"}>{icon}</span>
        <span className="min-w-0">
          <strong className="block text-sm font-semibold">{workspace}</strong>
          <span className="mt-1 block text-caption text-muted-foreground">{state}</span>
        </span>
      </Link>
    </li>
  );
}

/* ----------------------------------------------------------------- KPI ---- */

function Kpi({
  icon,
  label,
  value,
  valueSuffix,
  delta,
  sub,
  spark,
  tone,
  to,
}: {
  icon: ReactNode;
  label: string;
  value: number | string;
  // valueSuffix renders immediately after the formatted number — "%" for a
  // ratio tile. Kept separate from the value so the number still goes through
  // formatNumber and stays localized.
  valueSuffix?: string;
  delta?: string;
  sub?: string;
  spark?: number[];
  tone?: "ok" | "warn" | "crit";
  to?: string;
}) {
  const { formatNumber } = useTranslation();
  const toneClass =
    tone === "crit" ? "text-destructive" : tone === "warn" ? "text-status-warning" : tone === "ok" ? "text-status-success" : "text-muted-foreground";
  const inner = (
    <Card className="h-full transition-[box-shadow,border-color,transform] group-hover:-translate-y-0.5 group-hover:border-brand-accent/40 group-hover:shadow-elevation2">
      <CardContent className="p-comfortable">
        <div className="flex items-center gap-2 text-caption font-medium text-muted-foreground">
          <span className="text-brand-accent">{icon}</span>
          {label}
        </div>
        <div className="mt-2 flex min-w-0 items-end justify-between gap-2">
          <span className="text-display font-semibold tracking-tight tabular-nums">
            {typeof value === "number" ? formatNumber(value) : value}
            {valueSuffix ? <span className="text-title font-medium text-muted-foreground">{valueSuffix}</span> : null}
          </span>
          {spark && <Sparkline points={spark} width={84} height={28} className="shrink" />}
        </div>
        {(delta || sub) && <div className={`mt-1 text-caption font-medium ${toneClass}`}>{delta ?? sub}</div>}
      </CardContent>
    </Card>
  );
  return to ? (
    <Link
      to={to}
      className="group block rounded-panel focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-background"
    >
      {inner}
    </Link>
  ) : (
    <div className="group">{inner}</div>
  );
}

/** RecentAuditList renders the SERVED audit stream (S-N0): event type, short
 * hash, and event time — no fabricated ok/retry chips, because audit events
 * are facts, not delivery attempts. */
function RecentAuditList({ events }: { events: AuditEvent[] }) {
  const { locale, timeZone, t } = useTranslation();
  const policy = { locale, timeZone };
  if (events.length === 0) {
    return <p className="py-2 text-caption text-muted-foreground">{t("dashboard.recentActivity.empty")}</p>;
  }
  return (
    <ul className="-mt-1 divide-y divide-border">
      {events.map((event) => (
        <li key={`${event.sequence}-${event.hash ?? ""}`} className="flex items-center justify-between gap-3 py-2">
          <span className="min-w-0">
            <span className="block truncate font-mono text-caption font-medium">{event.type}</span>
            {event.hash && <span className="block truncate text-caption text-muted-foreground">{event.hash.slice(0, 12)}…</span>}
          </span>
          <span className="shrink-0 font-mono text-caption text-muted-foreground">
            {formatDateTime(event.time, policy, { dateStyle: undefined, timeStyle: "short" })}
          </span>
        </li>
      ))}
    </ul>
  );
}

function RiskPip({ score }: { score: number }) {
  const tone =
    score >= 90 ? "bg-destructive/10 text-destructive" : score >= 75 ? "bg-status-warning/10 text-status-warning" : "bg-risk-medium/10 text-risk-medium";
  return <span className={`shrink-0 rounded-control px-2 py-0.5 text-caption font-semibold tabular-nums ${tone}`}>{score}</span>;
}

/* -------------------------------------------------------------- charts ---- */

const dayMs = 24 * 60 * 60 * 1000;

function renewalTrendData(rotationRuns: RotationRun[], policy: FormatPolicy): StackedTimeBarDatum[] {
  const counts = new Map<string, { failed: number; succeeded: number }>();
  for (const run of rotationRuns) {
    if (run.status !== "failed" && run.status !== "succeeded") continue;
    const key = dayKey(run.updated_at ?? run.completed_at ?? run.created_at);
    if (!key) continue;
    const current = counts.get(key) ?? { failed: 0, succeeded: 0 };
    current[run.status] += 1;
    counts.set(key, current);
  }
  return Array.from(counts.entries())
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, count]) => ({
      label: shortDateLabel(key, policy),
      segments: [
        { label: translateNow("source.succeeded.5dceaeceb6"), value: count.succeeded, tone: "success" as const },
        { label: translateNow("source.failed.5d28a90f44"), value: count.failed, tone: "critical" as const },
      ],
    }));
}

function dayCounts(days: CertificateHealthDashboard["recorded_by_day"] | undefined, tone: TimeBarDatum["tone"], policy: FormatPolicy): TimeBarDatum[] {
  return (days ?? []).map((row) => ({ label: shortDateLabel(row.day, policy), value: row.count, tone }));
}

function dayKey(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toISOString().slice(0, 10);
}

function shortDateLabel(day: string, policy: FormatPolicy): string {
  return formatShortDate(`${day}T12:00:00Z`, policy);
}

/* Algorithm-mix donut tones: five tone families that stay distinct in BOTH
 * themes (several semantic tokens alias to the same mint/blue in dark mode,
 * so the cycle picks from non-overlapping families). */
const algoTones: ChartTone[] = ["operate", "observe", "gold", "high", "disclose"];

function algoSegments(mix: Array<{ algo: string; n: number }>): DonutSegment[] {
  return mix.map((segment, index) => ({ label: segment.algo, value: segment.n, tone: algoTones[index % algoTones.length] }));
}

function Bands({ bands }: { bands: Array<{ label: string; n: number; tone: "crit" | "warn" | "ok" }> }) {
  const { formatNumber } = useTranslation();
  const max = Math.max(...bands.map((b) => b.n), 1);
  const toneClass = (t: string) => (t === "crit" ? "bg-destructive" : t === "warn" ? "bg-status-warning" : "bg-brand-accent");
  return (
    <ul className="space-y-3">
      {bands.map((b) => (
        <li key={b.label}>
          <div className="mb-1 flex items-center justify-between text-caption">
            <span className="text-muted-foreground">{b.label}</span>
            <span className="font-medium tabular-nums">
              {formatNumber(b.n)} {translateNow("source.certs.254090ae56")}
            </span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-muted">
            <div className={`h-full rounded-full ${toneClass(b.tone)}`} style={{ width: `${Math.max(3, (b.n / max) * 100)}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}
