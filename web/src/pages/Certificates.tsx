import { receivedText } from "@/lib/receivedText";
import { onlyTrstctlCertificates } from "@/lib/kubernetesProvenance";
import { readPages } from "@/lib/readPages";
import { useLinkedSearch } from "@/lib/linkedSearch";
import { FormEvent, useCallback, useEffect, useId, useMemo, useState } from "react";
import { useCertificateHealth } from "@/lib/useCertificateHealth";
import { useLifecycleAccess } from "@/lib/useLifecycleAccess";
import { Link as RouterLink, useSearchParams, type LinkProps } from "react-router-dom";
import { moveCertificatesPath } from "@/lib/issuerMovesApi";
import { permissionAnyForPath } from "@/lib/navigation";
import { Activity, AlertTriangle, FilePlus2, PlugZap, Send, ShieldCheck } from "lucide-react";
import {
  ApiError,
  UnauthorizedError,
  api,
  type BulkRevokeRequest,
  type Certificate,
  type CertificateHealthDashboard,
  type ConnectorDelivery,
  type CRLDistribution,
  type RevocationHealth,
  type CTSubmission,
  type Identity,
  type Notification,
  type NotificationChannel,
  type NotificationRoutingPolicy,
  type Owner,
  type RogueCertificatePosture,
  type RotationRun,
} from "@/lib/api";
import { CredentialChip } from "@/components/CredentialChip";
import { PageTabs, tabPanelProps } from "@/components/PageTabs";
import { StepShell, type CarouselStep } from "@/components/wizard/StepShell";
import { DataGrid, type DataGridColumn, type DataGridSort } from "@/components/DataGrid";
import { DataGridToolbar } from "@/components/DataGridToolbar";
import { DetailDrawer } from "@/components/DetailDrawer";
import { Dialog } from "@/components/Dialog";
import { CertificateRenewalReview } from "./certificates/CertificateRenewalReview";
import { Button, buttonVariants } from "@/components/ui/button";
import { RevocationApprovalWait } from "@/components/RevocationApprovalWait";
import { RevocationCommand, revocationApproval, type RevocationApproval } from "@/lib/revocationApproval";
import { Select } from "@/components/ui/select";
import { ChangedHostFiles } from "@/components/ChangedHostFiles";
import { PlannedRenewal } from "@/components/certs/PlannedRenewal";
import { CertificateDeployments } from "@/pages/certificates/CertificateDeployments";
import { CertificateHolders } from "@/pages/certificates/CertificateHolders";
import { TicketsPanel } from "@/components/TicketsPanel";
import { CertificatePlaces } from "@/pages/certificates/CertificatePlaces";
import { InstallationCheckPanel } from "@/components/certs/InstallationCheckPanel";
import { OwnerExpiryCheck } from "@/components/ownership/OwnerExpiryCheck";
import { OwnershipAssignmentDialog } from "@/components/ownership/OwnershipAssignmentDialog";
import { AcceptProposedOwner } from "@/components/ownership/AcceptProposedOwner";
import { acceptanceKey } from "@/components/ownership/OwnerResponsibility";
import { CertificateSelectionExport } from "./certificates/CertificateSelectionExport";
import { ClientRenewalNote } from "./certificates/ClientRenewalNote";
import { renewalWaitText } from "@/components/certs/renewalWaits";
import { PublicCertificateDownload } from "./certificates/PublicCertificateDownload";
import { AskCANow } from "./certificates/AskCANow";
import { BulkActionBar } from "@/components/bulk";
import { useToast } from "@/components/ToastProvider";
import { CertificateImport } from "@/pages/certificates/CertificateImport";
import { TakeBackCertificates } from "@/pages/certificates/TakeBackCertificates";
import { ImportOwnerPicker } from "./certificates/ImportOwnerPicker";
import { hasAnyPermission, hasPermission } from "@/lib/access";
import { CertificateActivityEvidence } from "@/pages/certificates/CertificateActivityEvidence";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState, LoadingState, PermissionDeniedState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { PageHeader } from "@/components/PageHeader";
import { RevocationGapNotice } from "@/components/RevocationGapNotice";
import { CameBackNotice, manageCameBack } from "@/pages/certificates/CameBack";
import { describeStatus, expiryBadgeFor, validityBandForDates } from "@/lib/statusVocab";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import {
  certificateDeadline,
  certificateDisplayName,
  subjectName,
  certificateReplacementPath,
  certificateIdentity,
  certificateCanRenew,
  certificateAtSnapshot,
  certificateLifecycleActive,
  certificateIdentityPath,
  certificateSerial,
} from "@/lib/certificatePresentation";
import type { MessageKey } from "@/i18n/messages";
import { ReadinessPanel, ValidityReadinessPanel, DeploymentReceipts, RenewalHistory, AssuranceRecordPanel } from "@/components/certs";
import { backendReviewPath } from "@/lib/backendReview";
import { LifecycleCockpit } from "@/components/certs/LifecycleCockpit";
import { FailedInstallations } from "@/components/certs/FailedInstallations";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import type { GridViewPrimitive } from "@/lib/gridViews";
import { revocationReasons } from "@/lib/revocation";
import { RevocationCenter, RevocationTime } from "@/pages/certificates/RevocationCenter";
import { CertificateRevocationObservations } from "@/pages/certificates/CertificateRevocationObservations";
import { CertificateTransparency } from "@/pages/certificates/CertificateTransparency";
import { KeyVaultDisablePanel, keyVaultSource } from "@/pages/certificates/KeyVaultDisablePanel";
import { CertificateBytesRecovery } from "@/pages/certificates/CertificateBytesRecovery";
import {
  certificateEnvironment,
  certificateProfile,
  certificateTeamID,
  certificateTeamLabel,
  effectiveOwnershipLabel,
  replacedCertificate,
  retiredButValid,
  certificateProtocol,
  ownerIsReachable,
  teamFacetOptions,
} from "@/pages/certificates/certificateInventory";
import { AppQueryProvider, useApiQuery, useHasAppQueryProvider, useQueryClient } from "@/lib/query";
import { useAuth } from "@/auth/AuthProvider";
import { useCertificateInventory } from "@/pages/certificates/useCertificateInventory";
import { HealthStat } from "@/pages/certificates/HealthStat";
import { DAY_MS } from "@/lib/expiry";
import { RogueCertificatePanel } from "@/pages/certificates/RogueCertificatePanel";
import { formatDateTime as formatDateTimePolicy, formatNumber as formatNumberPolicy } from "@/i18n/format";

type ExpiryFilter = "all" | "expired" | "7d" | "30d" | "60d" | "90d";

const expiryFilters: Array<{ value: ExpiryFilter; labelKey: MessageKey; days?: number }> = [
  { value: "all", labelKey: "source.all.a52ace420f" },
  { value: "expired", labelKey: "certificates.inventory.alreadyExpired", days: 0 },
  { value: "7d", labelKey: "source.7d.bf8cc07ad6", days: 7 },
  { value: "30d", labelKey: "certificates.inventory.withinDays", days: 30 },
  { value: "60d", labelKey: "certificates.inventory.withinDays", days: 60 },
  { value: "90d", labelKey: "certificates.inventory.withinDays", days: 90 },
];

function expiryWindow(filter: ExpiryFilter) {
  const days = expiryFilters.find((f) => f.value === filter)?.days;
  if (days === undefined) return {};
  const now = Date.now();
  const expiringBefore = new Date(now + days * DAY_MS).toISOString();
  return days === 0 ? { expiringBefore } : { expiringBefore, expiringFrom: new Date(now).toISOString() };
}

function expiryFromSearchParam(value: string | null): ExpiryFilter {
  return expiryFilters.some((filter) => filter.value === value) ? (value as ExpiryFilter) : "all";
}

/** The page's object list (the inventory table) renders first; every
 * specialist panel lives behind a sibling tab (audit P0: mega-page pattern). */
type CertificatesTab = "inventory" | "health" | "crlct" | "renewal";
const certificateTabIds: readonly CertificatesTab[] = ["inventory", "health", "crlct", "renewal"];

function tabFromSearchParam(value: string | null): CertificatesTab {
  return certificateTabIds.includes(value as CertificatesTab) ? (value as CertificatesTab) : "inventory";
}

function ingestSteps(t: (key: MessageKey) => string): CarouselStep[] {
  return [
    { id: "pem", label: t("certificates.ingest.pem.label"), description: t("certificates.ingest.pem.description") },
    { id: "placement", label: t("certificates.ingest.placement.label"), description: t("certificates.ingest.placement.description") },
    { id: "review", label: t("certificates.ingest.review.label"), description: t("certificates.ingest.review.description") },
  ];
}

type Notice = { kind: "permission" | "error"; message: string };
type FacetFilter = "all" | string;

function stringFromGridMetadata(metadata: Record<string, GridViewPrimitive>, key: string, fallback = "all"): string {
  const value = metadata[key];
  return typeof value === "string" && value ? value : fallback;
}

function expiryFromGridMetadata(metadata: Record<string, GridViewPrimitive>): ExpiryFilter {
  return expiryFromSearchParam(stringFromGridMetadata(metadata, "expiry"));
}

function limitFromGridMetadata(metadata: Record<string, GridViewPrimitive>, fallback: number): number {
  const value = metadata.limit;
  return typeof value === "number" && [5, 20, 50].includes(value) ? value : fallback;
}

function setOptionalParam(params: URLSearchParams, key: string, value: string) {
  if (value === "all" || value === "") {
    params.delete(key);
  } else {
    params.set(key, value);
  }
}

function noticeForError(err: unknown, action: string): Notice {
  if (err instanceof UnauthorizedError) {
    return { kind: "permission", message: `Your session cannot ${action}.` };
  }
  if (err instanceof ApiError) {
    try {
      const problem = JSON.parse(err.body) as { detail?: string; title?: string };
      return { kind: "error", message: problem.detail || problem.title || err.message };
    } catch {
      return { kind: "error", message: err.body || err.message };
    }
  }
  return { kind: "error", message: err instanceof Error ? err.message : String(err) };
}

function splitCertificateLines(value: string): string[] {
  return value
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter(Boolean);
}

// parseCTLogLines reads one CT log per line: its URL, then optionally the
// log's base64 public key, which lets trstctl verify its SCTs and prove
// inclusion.
function parseCTLogLines(value: string): { logs: string[]; keys?: Record<string, string> } {
  const logs: string[] = [];
  const keys: Record<string, string> = {};
  for (const line of value.split(/\r?\n|,/)) {
    const [url, key] = line.trim().split(/\s+/);
    if (!url) continue;
    logs.push(url);
    if (key) keys[url] = key;
  }
  return { logs, keys: Object.keys(keys).length > 0 ? keys : undefined };
}

function splitPEMBlocks(value: string): string[] {
  const trimmed = value.trim();
  if (!trimmed) return [];
  const matches = trimmed.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (matches?.length) return matches.map((item) => item.trim());
  return splitCertificateLines(trimmed);
}

/** Run a secondary data fetch so it can never crash the primary inventory:
 * a missing method (undefined in a test mock) or a rejected promise both
 * resolve to undefined instead of throwing. The certificate grid is the
 * bulkhead that must survive an auxiliary panel's outage (AN-7). */
function settleOptional<T>(make: () => Promise<T>): Promise<T | undefined> {
  try {
    return Promise.resolve(make()).catch(() => undefined);
  } catch {
    return Promise.resolve(undefined);
  }
}

function CertificateHealthPanel({ health }: { health: CertificateHealthDashboard }) {
  const { t, formatDate } = useTranslation();
  const state = health.summary.health;
  const stateClass =
    state === "critical"
      ? "border-destructive/40 bg-destructive/10 text-destructive"
      : state === "warning"
        ? "border-status-warning/50 bg-status-warning/10 text-status-warning"
        : "border-status-success/40 bg-status-success/10 text-status-success";
  const stateIcon = state === "critical" ? <AlertTriangle className="h-4 w-4" aria-hidden="true" /> : <ShieldCheck className="h-4 w-4" aria-hidden="true" />;
  const stateLabel =
    state === "critical"
      ? t("certificates.health.stateCritical")
      : state === "warning"
        ? t("certificates.health.stateWarning")
        : t("certificates.health.stateOk");
  const sourcesMore = useShowMore(health.source_breakdown, 4);
  const topSources = sourcesMore.visible;
  const soonMore = useShowMore(health.expiring, 5);
  const soon = soonMore.visible;
  return (
    <section aria-labelledby="cert-health-heading" className="border-y border-border py-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="cert-health-heading" className="text-base font-semibold">
            {t("certificates.health.heading")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("certificates.health.description")}</p>
        </div>
        <span className={`inline-flex min-h-8 items-center gap-2 rounded-md border px-2.5 text-sm font-medium ${stateClass}`}>
          {stateIcon}
          {stateLabel}
        </span>
      </div>
      <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <HealthStat label={t("certificates.health.totalInventory")} value={health.summary.active} to="/certificates?status=active" />
        <HealthStat
          label={t("certificates.health.expiring7d")}
          value={health.summary.expiring_7d}
          to="/certificates?expiry=7d"
          note={t("certificateCockpit.metric.renewing", { count: health.summary.expiring_7d_renewing ?? 0 })}
        />
        <HealthStat
          label={t("certificates.health.expiring30d")}
          value={health.summary.expiring_30d}
          to="/certificates?expiry=30d"
          note={t("certificateCockpit.metric.renewing", { count: health.summary.expiring_30d_renewing ?? 0 })}
        />
        {/* H5: the strip stopped at 30 days and the buckets stopped at 90, so a
            hierarchy expiring in two years rendered identically to one expiring
            in twenty. This band is where CA expiry actually lives. */}
        <HealthStat label={t("certificates.health.expiringLongHorizon")} value={Math.max(0, (health.summary.expiring_3y ?? 0) - health.summary.expiring_90d)} />
        <HealthStat label={t("certificates.health.externalSources")} value={health.summary.external_source_count} />
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(20rem,1fr)]">
        <div>
          <div className="mb-2 flex items-center gap-2 text-sm font-medium">
            <Activity className="h-4 w-4" aria-hidden="true" />
            {t("certificates.health.sourcePosture")}
          </div>
          <div className="grid gap-2">
            {topSources.map((source, index) => (
              <div
                key={source.source}
                {...sourcesMore.itemProps(index)}
                className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-3 rounded-md border border-border px-3 py-2 text-sm"
              >
                <span className="truncate font-medium">{source.source}</span>
                <span className="text-muted-foreground">{source.count}</span>
                <span className={source.external ? "text-status-warning" : "text-muted-foreground"}>
                  {source.external ? t("certificates.health.external") : t("certificates.health.issued")}
                </span>
              </div>
            ))}
          </div>
          <ShowMore state={sourcesMore} />
        </div>
        <div>
          <div className="mb-2 text-sm font-medium">{t("certificates.health.soonestExpirations")}</div>
          {soon.length === 0 ? (
            <p className="rounded-md border border-border px-3 py-2 text-sm text-muted-foreground">{t("certificates.health.no90dExpirations")}</p>
          ) : (
            <div className="grid gap-2">
              {soon.map((item, index) => (
                <div key={item.id} {...soonMore.itemProps(index)} className="grid gap-1 rounded-md border border-border px-3 py-2 text-sm">
                  <div className="flex items-center justify-between gap-3">
                    <span className="min-w-0 truncate font-medium">{item.subject}</span>
                    <span className={item.externally_issued ? "text-status-warning" : "text-muted-foreground"}>{item.days_remaining}d</span>
                  </div>
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
                    <span>{item.source}</span>
                    <span>{formatDate(item.not_after)}</span>
                    {item.deployment_location && <span>{item.deployment_location}</span>}
                  </div>
                </div>
              ))}
            </div>
          )}
          <ShowMore state={soonMore} />
        </div>
      </div>
    </section>
  );
}

function CRLDistributionPanel({ distributions }: { distributions: CRLDistribution[] }) {
  const { t } = useTranslation();
  const totalShards = distributions.reduce((sum, item) => sum + (item.shards?.length ?? 0), 0);
  const totalRevoked = distributions.reduce((sum, item) => sum + item.revoked_count, 0);
  return (
    <section aria-labelledby="crl-distribution-heading" className="border-y border-border py-4">
      <h2 id="crl-distribution-heading" className="text-base font-semibold">
        {t("certificates.crl.heading")}
      </h2>
      {distributions.length > 0 && <p className="mt-1 text-sm">{t("certificates.crl.countScope")}</p>}
      <p className="mt-1 text-sm text-muted-foreground">
        {distributions.length > 0
          ? t("certificates.crl.summary", {
              caCount: formatNumberPolicy(distributions.length),
              shardCount: formatNumberPolicy(totalShards),
              revokedCount: formatNumberPolicy(totalRevoked),
            })
          : t("certificates.crl.empty")}
      </p>
      {distributions.length > 0 && (
        <ul className="mt-4 grid gap-2">
          {distributions.map((item) => (
            <li key={item.ca_id} className="rounded-md border border-border p-3 text-sm">
              <span className="font-medium">{item.ca_id}</span>
              <div className="mt-1 flex flex-wrap gap-3 text-xs">
                <a className="font-mono text-primary underline" href={item.full_url}>
                  #{item.full_number}
                </a>
                <span>
                  {formatNumberPolicy(item.shards?.length ?? 0)} · {t("certificates.crl.shardPlan", { shardCount: formatNumberPolicy(item.shard_count) })}
                </span>
                {item.delta_url && (
                  <a className="font-mono text-primary underline" href={item.delta_url}>
                    {t("certificates.crl.deltaBase", { base: item.delta_base_number ?? "" })}
                  </a>
                )}
              </div>
              <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-3">
                <div>
                  <dt className="font-medium">{t("certificates.crl.listCount")}</dt>
                  <dd>{formatNumberPolicy(item.revoked_count)}</dd>
                </div>
                <div>
                  <dt className="font-medium">{t("certificates.crl.signedTime")}</dt>
                  <dd>
                    <RevocationTime value={item.this_update} />
                  </dd>
                </div>
                <div>
                  <dt className="font-medium">{t("certificates.crl.nextDue")}</dt>
                  <dd>
                    <RevocationTime value={item.next_update} />
                  </dd>
                </div>
              </dl>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function RevocationHealthPanel({ health }: { health: RevocationHealth }) {
  const { t, formatDate } = useTranslation();
  const statusLabel = (status: RevocationHealth["items"][number]["status"]): string =>
    t(
      status === "fresh"
        ? "certificates.health.stateOk"
        : status === "expiring"
          ? "nav.task.expiringSoon.label"
          : status === "stale"
            ? "secrets.rotationHealth.stale"
            : status === "unparseable"
              ? "integrate.gitops.invalid"
              : "protocols.ari.failed",
    );
  const statusTone = (status: RevocationHealth["items"][number]["status"]) =>
    status === "fresh" ? "success" : status === "expiring" || status === "unreachable" ? "warning" : "critical";
  return (
    <section aria-labelledby="revocation-health-heading" className="border-y border-border py-4">
      <h2 id="revocation-health-heading" className="text-base font-semibold">
        {t("source.revocation.r2cap00001")}
      </h2>
      {health.observed && (
        <ul className="mt-4 grid gap-2">
          {health.items.map((item) => (
            <li key={item.target_key} className="rounded-md border border-border p-3 text-sm">
              <div className="flex items-start justify-between gap-3">
                <span className="min-w-0 truncate font-mono text-xs">{item.endpoint}</span>
                <StatusBadge value={item.status} tone={statusTone(item.status)} label={statusLabel(item.status)} />
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                {item.protocol.toUpperCase()} · {item.issuer_subject} · {item.signature_verified ? t("source.verified.j2dr000007") : item.detail_code} ·{" "}
                {item.next_update ? formatDate(item.next_update) : formatDate(item.observed_at)} · {item.observed_by_agent_name} ·{" "}
                <span className="font-mono">{item.evidence_digest.slice(0, 12)}…</span>
              </p>
            </li>
          ))}
        </ul>
      )}
      <p className="mt-3 text-xs text-muted-foreground">{health.guidance}</p>
    </section>
  );
}

function CTSubmissionPanel({
  loading,
  error,
  result,
  certificatePEM,
  precertificatePEM,
  chainPEM,
  logs,
  allowPrivate,
  onCertificatePEM,
  onPrecertificatePEM,
  onChainPEM,
  onLogs,
  onAllowPrivate,
  onSubmit,
  className,
}: {
  loading: boolean;
  error: Notice | null;
  result: CTSubmission | null;
  certificatePEM: string;
  precertificatePEM: string;
  chainPEM: string;
  logs: string;
  allowPrivate: boolean;
  onCertificatePEM: (value: string) => void;
  onPrecertificatePEM: (value: string) => void;
  onChainPEM: (value: string) => void;
  onLogs: (value: string) => void;
  onAllowPrivate: (value: boolean) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  className?: string;
}) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="ct-submission-heading" className={className ?? "border-y border-border py-4"}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="ct-submission-heading" className="text-base font-semibold">
            {t("certificates.ct.heading")}
          </h2>
        </div>
        {result && (
          <span className="inline-flex min-h-8 items-center gap-2 rounded-md border border-status-success/40 bg-status-success/10 px-2.5 text-sm font-medium text-status-success">
            {t("certificates.ct.queuedBadge", { capability: result.capability, queued: formatNumberPolicy(result.queued) })}
          </span>
        )}
      </div>
      <form onSubmit={onSubmit} className="mt-4 grid gap-3">
        <div className="grid gap-3 lg:grid-cols-2">
          <label className="grid gap-1 text-sm font-medium" htmlFor="ct-certificate-pem">
            {t("certificates.ct.certificatePEM")}
            <textarea
              id="ct-certificate-pem"
              value={certificatePEM}
              onChange={(event) => onCertificatePEM(event.target.value)}
              rows={6}
              className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
              placeholder={translateNow("source.begin.certificate.ddddb6cbd3")}
            />
          </label>
          <label className="grid gap-1 text-sm font-medium" htmlFor="ct-precertificate-pem">
            {t("certificates.ct.precertificatePEM")}
            <textarea
              id="ct-precertificate-pem"
              value={precertificatePEM}
              onChange={(event) => onPrecertificatePEM(event.target.value)}
              rows={6}
              className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
              placeholder={translateNow("source.begin.certificate.ddddb6cbd3")}
            />
          </label>
        </div>
        <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(16rem,0.7fr)]">
          <label className="grid gap-1 text-sm font-medium" htmlFor="ct-chain-pem">
            {t("certificates.ct.chainPEM")}
            <textarea
              id="ct-chain-pem"
              value={chainPEM}
              onChange={(event) => onChainPEM(event.target.value)}
              rows={4}
              className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
              placeholder={t("certificates.ct.chainPlaceholder")}
            />
          </label>
          <div className="grid gap-1">
            <label className="grid gap-1 text-sm font-medium" htmlFor="ct-log-urls">
              {t("certificates.ct.logs")}
              <textarea
                id="ct-log-urls"
                value={logs}
                onChange={(event) => onLogs(event.target.value)}
                rows={4}
                className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
                placeholder={t("certificates.ct.logsPlaceholder")}
                aria-describedby="ct-log-urls-hint"
              />
            </label>
            <span id="ct-log-urls-hint" className="text-xs text-muted-foreground">
              {t("certificates.ct.logsHint")}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-sm font-medium" htmlFor="ct-allow-private">
            <input
              id="ct-allow-private"
              type="checkbox"
              checked={allowPrivate}
              onChange={(event) => onAllowPrivate(event.target.checked)}
              className="h-4 w-4 rounded-sm border-border"
            />
            {t("certificates.ct.allowPrivate")}
          </label>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex min-h-10 items-center justify-center gap-2 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground disabled:opacity-60"
          >
            <Send className="h-4 w-4" aria-hidden="true" />
            {loading ? t("certificates.ct.queueing") : t("certificates.ct.queue")}
          </button>
        </div>
      </form>
      {error?.kind === "permission" && <PermissionDeniedState>{error.message}</PermissionDeniedState>}
      {error?.kind === "error" && <ErrorState title={t("certificates.ct.errorTitle")}>{error.message}</ErrorState>}
      {result && (
        <p role="status" className="mt-3 text-sm text-status-success">
          {t(result.logs.length === 1 ? "certificates.ct.acceptedOne" : "certificates.ct.acceptedMany", { count: formatNumberPolicy(result.logs.length) })}
        </p>
      )}
      {result?.residuals?.map((note) => (
        <p key={note.code} className="mt-1 text-xs text-muted-foreground">
          {note.detail}
        </p>
      ))}
    </section>
  );
}

// The closed derivation vocabulary (internal/custody), each with its own
// sentence so a derived origin reads as the issuing path that proves it.
const keyOriginDerivationLabels: Record<string, MessageKey> = {
  protocol_enrollment: "certificateCockpit.derivation.protocolEnrollment",
  pqc_migration_reissue: "certificateCockpit.derivation.pqcMigrationReissue",
  identity_issuance: "certificateCockpit.derivation.identityIssuance",
  identity_renewal: "certificateCockpit.derivation.identityRenewal",
  kubernetes_auto_issuance: "certificateCockpit.derivation.kubernetesAutoIssuance",
  ephemeral_credential: "certificateCockpit.derivation.ephemeralCredential",
  attested_svid: "certificateCockpit.derivation.attestedSVID",
  agent_broker: "certificateCockpit.derivation.agentBroker",
  external_ca_order: "certificateCockpit.derivation.externalCAOrder",
};

// Apply the same route permissions as the navigation to links in the
// inventory, including the detail drawer and optional lifecycle column.
function CertificateLink({ to, ...props }: Omit<LinkProps, "to"> & { to: string }) {
  const { user } = useAuth();
  if (!hasAnyPermission(user, permissionAnyForPath(to.split("#")[0]!))) return null;
  return <RouterLink {...props} to={to} />;
}

export function Certificates() {
  // The app supplies a shared cache. Isolated component workbenches use the
  // same provider, never a second implementation of the live read behavior.
  const hasQueryProvider = useHasAppQueryProvider();
  const { user } = useAuth();
  const scope = JSON.stringify([user?.tenant_id, user?.subject, user?.permissions]);
  const workspace = <CertificateWorkspace key={scope} />;
  return hasQueryProvider ? workspace : <AppQueryProvider>{workspace}</AppQueryProvider>;
}

function CertificateWorkspace() {
  const { t, formatDate, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const { selectionReason } = useLifecycleAccess();
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = tabFromSearchParam(searchParams.get("tab"));
  const [query, setQuery] = useState("");
  useLinkedSearch(searchParams, setQuery);
  // URL state is the source of truth. Metric links, saved views, and browser
  // history can change these parameters while this workspace stays mounted.
  const expiry = expiryFromSearchParam(searchParams.get("expiry"));
  const issuerFilter = searchParams.get("issuer") ?? "all";
  const profileFilter = searchParams.get("profile") ?? "all";
  const protocolFilter = searchParams.get("protocol") ?? "all";
  const teamFilter = searchParams.get("team") ?? "all";
  const environmentFilter = searchParams.get("environment") ?? "all";
  const statusParam = searchParams.get("status");
  const listedStatus = statusParam === "active" || statusParam === "superseded" || statusParam === "revoked" ? statusParam : undefined;
  const [limit, setLimit] = useState(20);
  const [sort, setSort] = useState<DataGridSort | undefined>({ columnId: "expires", direction: "asc" });
  function applyOrder(next?: DataGridSort) {
    const valid = next && (next.columnId === "subject" || next.columnId === "expires") && (next.direction === "asc" || next.direction === "desc");
    setSort(valid ? next : undefined);
  }
  const order = sort && (sort.columnId === "subject" || sort.columnId === "expires") ? (`${sort.columnId}_${sort.direction}` as const) : undefined;
  const expiryBounds = useMemo(() => expiryWindow(expiry), [expiry]);
  // The revocation picker must not silently inherit an inventory search or date
  // range. A detail link always starts with its explicitly addressed record.
  const [recordQuery, setRecordQuery] = useState("");
  // Only active certificates are offered by default. A superseded or revoked record is a
  // deliberate choice, and the server's search reaches every one of them by page.
  const [includeInactive, setIncludeInactive] = useState(false);
  const pickingRecord = tab === "crlct" && !searchParams.get("certificate_id") && !searchParams.get("identity_id");
  const activeQuery = tab === "crlct" ? (pickingRecord ? recordQuery : "") : query;
  const inventory = useCertificateInventory(
    [user?.tenant_id ?? null, user?.subject ?? null, (user?.permissions ?? []).join("|")],
    activeQuery,
    limit,
    tab === "crlct" ? { order: "subject_asc", status: includeInactive ? undefined : "active" } : { ...expiryBounds, order, status: listedStatus },
  );
  const { loading, loadingMore, hasNextPage, loadNextPage, total: matchTotal } = inventory;
  const error = inventory.error ? noticeForError(inventory.error, "read certificate inventory") : null;
  const [detailID, setDetailID] = useState<string | null>(null);
  // The address of a record (/certificates/<id>) opens its details.
  const linkedCertificate = searchParams.get("certificate");
  useEffect(() => {
    if (linkedCertificate) setDetailID(linkedCertificate);
  }, [linkedCertificate]);
  const inspectFingerprint = searchParams.get("fingerprint");
  const inspectionOpen = Boolean(inspectFingerprint || detailID);
  const queryClient = useQueryClient();
  const inspectionKey = ["certificate-inspection", user?.tenant_id, user?.subject, (user?.permissions ?? []).join("|"), inspectFingerprint, detailID];
  const inspection = useApiQuery(
    inspectionKey,
    () => (inspectFingerprint ? api.getCertificateByFingerprint(inspectFingerprint) : api.getCertificate(detailID!)),
    { enabled: inspectionOpen, retry: false, gcTime: 0 },
  );
  const detailError = inspection.errorValue ? noticeForError(inspection.errorValue, "read certificate detail") : null;
  const [showIngest, setShowIngest] = useState(false);
  const [ingestStep, setIngestStep] = useState(0);
  const [pem, setPem] = useState("");
  const [ownerID, setOwnerID] = useState("");
  const [ownerSearch, setOwnerSearch] = useState("");
  const [source, setSource] = useState("manual-ui");
  const [deploymentLocation, setDeploymentLocation] = useState("");
  const [ingestLoading, setIngestLoading] = useState(false);
  const [ingestError, setIngestError] = useState<Notice | null>(null);
  const [ingestSuccess, setIngestSuccess] = useState<(Pick<Certificate, "id" | "subject" | "fingerprint" | "owner_id"> & { changed: boolean }) | null>(null);
  const [rotationRuns, setRotationRuns] = useState<RotationRun[]>([]);
  const [deliveries, setDeliveries] = useState<ConnectorDelivery[]>([]);
  const [rotationRunsObserved, setRotationRunsObserved] = useState(false);
  const [deliveriesObserved, setDeliveriesObserved] = useState(false);
  const [deliveriesCut, setDeliveriesCut] = useState(false);
  const [rotationRunsCut, setRotationRunsCut] = useState(false);
  const [owners, setOwners] = useState<Owner[]>([]);
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [ownersObserved, setOwnersObserved] = useState(false);
  const [identitiesObserved, setIdentitiesObserved] = useState(false);
  const [notifications, setNotifications] = useState<Notification[] | null>(null);
  const [notificationChannels, setNotificationChannels] = useState<NotificationChannel[] | null>(null);
  const [notificationRoutingPolicies, setNotificationRoutingPolicies] = useState<NotificationRoutingPolicy[] | null>(null);
  const [renewalSelection, setRenewalSelection] = useState<string[]>([]);
  const [reviewedDetail, setReviewedDetail] = useState<Certificate | null>(null);
  const renewingIds = useMemo(() => new Set(renewalSelection), [renewalSelection]);
  const healthQuery = useCertificateHealth(user);
  const health = healthQuery.data;
  const asOf = health?.generated_at;
  const certificates = useMemo(() => inventory.certificates.map((row) => certificateAtSnapshot(row, asOf)), [inventory.certificates, asOf]);
  const attentionQuery = useApiQuery(
    ["certificates-needing-action", user?.tenant_id ?? null, user?.subject ?? null, (user?.permissions ?? []).join("|")],
    () => api.certificatePage({ needsAction: true, limit: 100 }),
    { live: { intervalMs: 30_000 }, enabled: tab === "inventory", retry: false },
  );
  function refreshCounts() {
    healthQuery.refetch();
    attentionQuery.refetch();
  }
  const attention = useMemo(
    () => (attentionQuery.error ? null : (attentionQuery.data?.items?.map((row) => certificateAtSnapshot(row, asOf)) ?? null)),
    [attentionQuery.data, attentionQuery.error, asOf],
  );
  const detail = useMemo(() => inspection.data && certificateAtSnapshot(inspection.data, asOf), [inspection.data, asOf]);
  const detailBackendPath = detail && backendReviewPath(user, detail);
  const revocationScope = [user?.tenant_id ?? null, user?.subject ?? null, (user?.permissions ?? []).join("|")];
  const crlQuery = useApiQuery<CRLDistribution[]>(
    ["certificate-revocation-crls", ...revocationScope],
    async () => (await api.crlDistributions())?.items ?? [],
    { live: { intervalMs: 30_000 }, enabled: tab === "crlct" && typeof api.crlDistributions === "function" },
  );
  const revocationQuery = useApiQuery<RevocationHealth | null>(
    ["certificate-revocation-health", ...revocationScope],
    async () => (await api.revocationHealth()) ?? null,
    { live: { intervalMs: 30_000 }, enabled: tab === "crlct" && typeof api.revocationHealth === "function" },
  );
  // A failed refresh must not keep advertising its old publication/health snapshot.
  const crlDistributions = crlQuery.error ? [] : (crlQuery.data ?? []);
  const revocationHealth = revocationQuery.error ? null : revocationQuery.data;
  function refreshRevocationEvidence() {
    crlQuery.refetch();
    revocationQuery.refetch();
  }
  const [roguePosture, setRoguePosture] = useState<RogueCertificatePosture | null>(null);
  const [ctCertificatePEM, setCTCertificatePEM] = useState("");
  const [ctPrecertificatePEM, setCTPrecertificatePEM] = useState("");
  const [ctChainPEM, setCTChainPEM] = useState("");
  const [ctLogs, setCTLogs] = useState("");
  const [ctAllowPrivate, setCTAllowPrivate] = useState(false);
  const [ctLoading, setCTLoading] = useState(false);
  const [ctError, setCTError] = useState<Notice | null>(null);
  const [ctResult, setCTResult] = useState<CTSubmission | null>(null);
  const [ctDialogOpen, setCTDialogOpen] = useState(false);
  const [assignmentIDs, setAssignmentIDs] = useState<string[]>([]);
  const [manageError, setManageError] = useState<string | null>(null);
  const canReadOwners = hasPermission(user, "owners:read");
  const canWriteCertificates = hasPermission(user, "certs:write");
  const directoryTenant = user?.tenant_id;
  const importContacts = useMemo(
    () => (canReadOwners && ownersObserved && directoryTenant ? owners.filter((owner) => owner.tenant_id === directoryTenant) : null),
    [canReadOwners, ownersObserved, owners, directoryTenant],
  );
  const exactID = ownerID.trim();
  const importOwner = importContacts?.find((owner) => owner.id === exactID);
  // Keep direct IDs usable without directory access. A search draft never
  // reaches the API, including after editing an earlier selection.
  const invalidOwnerID =
    !!exactID && !importOwner && (/\s/.test(exactID) || (importContacts !== null && !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(exactID)));
  const unresolvedOwner = !!ownerSearch.trim() || invalidOwnerID;
  const canReadIdentities = hasPermission(user, "identities:read");
  const canReadRuns = hasPermission(user, "lifecycle:read");
  const canReadDeliveries = hasPermission(user, "connectors:read");
  const canReadAlerts = hasPermission(user, "notifications:read");
  const canAssignOwner = canReadOwners && hasPermission(user, "owners:write");
  const grantScope = (user?.permissions ?? []).join("|");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  useEffect(() => {
    setSelectedIds(new Set());
    setAssignmentIDs([]);
    setRenewalSelection([]);
    setReviewedDetail(null);
  }, [grantScope, query, expiry, limit, order, issuerFilter, profileFilter, protocolFilter, teamFilter, environmentFilter, user?.tenant_id, user?.subject]);
  const [bulkRevokeOpen, setBulkRevokeOpen] = useState(false);
  const [bulkReason, setBulkReason] = useState<BulkRevokeRequest["reason"]>("keyCompromise");
  const [bulkCommand] = useState(() => new RevocationCommand());
  const [bulkApproval, setBulkApproval] = useState<RevocationApproval | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const { toast } = useToast();

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      settleOptional(() => api.rogueCertificates()),
      canReadRuns ? settleOptional(() => readPages((options) => api.rotationRuns(options))) : undefined,
      canReadDeliveries ? settleOptional(() => readPages((options) => api.connectorDeliveries(options))) : undefined,
      canReadIdentities ? settleOptional(() => api.identities()) : undefined,
      canReadAlerts ? settleOptional(() => api.notifications({ limit: 100 })) : undefined,
      canReadAlerts ? settleOptional(() => api.notificationChannels()) : undefined,
      canReadAlerts ? settleOptional(() => api.notificationRoutingPolicies()) : undefined,
    ]).then(([rogueResult, rotationResult, deliveryResult, identityResult, notificationResult, channelResult, policyResult]) => {
      if (cancelled) return;
      if (rogueResult) setRoguePosture(rogueResult);
      if (rotationResult) {
        setRotationRuns(rotationResult.items ?? []);
        setRotationRunsCut(Boolean(rotationResult.next_cursor));
        setRotationRunsObserved(true);
      }
      if (deliveryResult) {
        setDeliveries(deliveryResult.items ?? []);
        setDeliveriesCut(Boolean(deliveryResult.next_cursor));
        setDeliveriesObserved(true);
      }
      if (identityResult) {
        setIdentities(identityResult);
        setIdentitiesObserved(true);
      }
      if (notificationResult) setNotifications(notificationResult.items ?? []);
      if (channelResult) setNotificationChannels(channelResult.items ?? []);
      if (policyResult) setNotificationRoutingPolicies(policyResult.items ?? []);
    });
    return () => {
      cancelled = true;
    };
  }, [canReadIdentities, canReadRuns, canReadDeliveries, canReadAlerts]);

  // Owner names load on their own, so the Team column does not wait for the
  // slowest of the other lists.
  useEffect(() => {
    if (!canReadOwners) return;
    let cancelled = false;
    void settleOptional(() => api.owners()).then((ownerResult) => {
      if (cancelled || !ownerResult) return;
      setOwners(ownerResult);
      setOwnersObserved(true);
    });
    return () => {
      cancelled = true;
    };
  }, [canReadOwners]);

  // Reload identities after an installation check or binding changes one.
  const refreshIdentities = useCallback(() => {
    if (!canReadIdentities) return;
    void settleOptional(() => api.identities()).then((result) => {
      if (result) setIdentities(result);
    });
  }, [canReadIdentities]);

  function selectTab(next: string) {
    const value = tabFromSearchParam(next);
    setSearchParams(
      (current) => {
        const nextParams = new URLSearchParams(current);
        if (value === "inventory") {
          nextParams.delete("tab");
        } else {
          nextParams.set("tab", value);
        }
        return nextParams;
      },
      { replace: true },
    );
  }

  function selectExpiry(nextExpiry: ExpiryFilter) {
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (nextExpiry === "all") {
          next.delete("expiry");
        } else {
          next.set("expiry", nextExpiry);
        }
        return next;
      },
      { replace: true },
    );
  }

  function selectFacet(key: "environment" | "issuer" | "profile" | "protocol" | "team", value: FacetFilter) {
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (value === "all") {
          next.delete(key);
        } else {
          next.set(key, value);
        }
        return next;
      },
      { replace: true },
    );
  }

  function restoreCertificateGridView(metadata: Record<string, GridViewPrimitive>, savedSort?: DataGridSort) {
    applyOrder(savedSort);
    const nextExpiry = expiryFromGridMetadata(metadata);
    const nextIssuer = stringFromGridMetadata(metadata, "issuer");
    const nextProfile = stringFromGridMetadata(metadata, "profile");
    const nextProtocol = stringFromGridMetadata(metadata, "protocol");
    const nextTeam = stringFromGridMetadata(metadata, "team");
    const nextEnvironment = stringFromGridMetadata(metadata, "environment");

    setQuery(stringFromGridMetadata(metadata, "query", ""));
    setLimit(limitFromGridMetadata(metadata, limit));
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        setOptionalParam(next, "expiry", nextExpiry);
        setOptionalParam(next, "issuer", nextIssuer);
        setOptionalParam(next, "profile", nextProfile);
        setOptionalParam(next, "protocol", nextProtocol);
        setOptionalParam(next, "team", nextTeam);
        setOptionalParam(next, "environment", nextEnvironment);
        return next;
      },
      { replace: true },
    );
  }

  function closeDetail() {
    setDetailID(null);
    if (linkedCertificate) {
      setSearchParams(
        (current) => {
          const next = new URLSearchParams(current);
          next.delete("certificate");
          return next;
        },
        { replace: true },
      );
    }
    if (inspectFingerprint) {
      setSearchParams(
        (current) => {
          const next = new URLSearchParams(current);
          next.delete("fingerprint");
          return next;
        },
        { replace: true },
      );
    }
  }

  // A131: the device-bound claim's evidence, saved for offline re-verification
  // with trstctl-cli certificates verify-key-attestation.
  async function downloadKeyAttestation(id: string) {
    try {
      const evidence = await api.certificateKeyAttestation(id);
      const url = URL.createObjectURL(new Blob([receivedText(evidence)], { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `key-attestation-${id}.json`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch {
      toast({ kind: "error", title: t("certificateCockpit.detail.keyAttestationFailed") });
    }
  }

  async function submitIngest(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (ingestStep !== 2 || ingestLoading || unresolvedOwner) return;
    setIngestError(null);
    if (!pem.trim()) {
      setIngestError({ kind: "error", message: translateNow("source.pem.is.required.0a8b6ce9cc") });
      return;
    }
    setIngestLoading(true);
    try {
      const cert = await api.ingestCertificate({
        pem,
        owner_id: exactID || undefined,
        source: source.trim() || undefined,
        deployment_location: deploymentLocation.trim() || undefined,
      });
      void inventory.refresh();
      setPem("");
      setOwnerID("");
      setOwnerSearch("");
      setDeploymentLocation("");
      setSource("manual-ui");
      setIngestSuccess({
        id: cert.id,
        subject: cert.subject,
        fingerprint: cert.fingerprint,
        owner_id: cert.owner_id,
        changed: Boolean(exactID && exactID !== cert.owner_id),
      });
      setIngestStep(0);
      setShowIngest(false);
      refreshCounts();
    } catch (err) {
      setIngestError(noticeForError(err, "ingest a certificate"));
    } finally {
      setIngestLoading(false);
    }
  }

  async function submitCT(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setCTError(null);
    setCTResult(null);
    const { logs, keys } = parseCTLogLines(ctLogs);
    if (!ctCertificatePEM.trim()) {
      setCTError({ kind: "error", message: t("certificates.ct.errorCertificateRequired") });
      return;
    }
    if (logs.length === 0) {
      setCTError({ kind: "error", message: t("certificates.ct.errorLogRequired") });
      return;
    }
    setCTLoading(true);
    try {
      setCTResult(
        await api.submitCertificateTransparency({
          certificate_pem: ctCertificatePEM,
          precertificate_pem: ctPrecertificatePEM.trim() || undefined,
          chain_pem: splitPEMBlocks(ctChainPEM),
          logs,
          log_public_keys: keys,
          allow_private_endpoint: ctAllowPrivate || undefined,
        }),
      );
    } catch (err) {
      setCTError(noticeForError(err, t("certificates.ct.action")));
    } finally {
      setCTLoading(false);
    }
  }

  /** submitBulkRevoke sends ONE bulk revocation request for every selected
   * certificate (no client-side fan-out) and reports the server's per-item
   * totals, then refreshes the first inventory page. */
  async function submitBulkRevoke() {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    setBulkBusy(true);
    setBulkError(null);
    try {
      const result = await api.bulkRevokeCertificates(
        { certificate_ids: ids, reason: bulkReason },
        bulkCommand.keyFor([...ids].sort().join(",") + "|" + bulkReason),
      );
      bulkCommand.renew();
      setBulkApproval(null);
      refreshCounts();
      setBulkRevokeOpen(false);
      setSelectedIds(new Set());
      toast({
        kind: result.total_failed > 0 || result.items.some((item) => item.notice) ? "warning" : "success",
        title: `Revoked ${result.total_revoked} of ${result.total_matched}`,
        description: [`Skipped ${result.total_skipped}, failed ${result.total_failed}.`, ...result.items.flatMap((item) => item.notice ?? [])].join(" "),
      });
      await inventory.refresh();
    } catch (err) {
      const approval = revocationApproval(err);
      setBulkApproval(approval);
      setBulkError(approval ? null : noticeForError(err, "bulk revoke certificates").message);
    } finally {
      setBulkBusy(false);
    }
  }

  function recordReviewedRevocation(updated: Identity) {
    setIdentities((current) => current.map((identity) => (identity.id === updated.id ? updated : identity)));
    toast({
      kind: "success",
      title: t("certificates.revocation.accepted"),
      description: t("certificates.revocation.checkLinkedCertificates"),
    });
    refreshCounts();
    void inventory.refresh();
    refreshRevocationEvidence();
  }

  function recordExactCertificateRevocation(updated: Certificate) {
    toast({
      kind: "success",
      title: t("certificates.revocation.certificateAccepted"),
      description: t("certificates.crl.countScope"),
    });
    refreshCounts();
    void inventory.refresh(updated);
    refreshRevocationEvidence();
  }

  const ownerByID = useMemo(() => new Map(owners.map((owner) => [owner.id, owner])), [owners]);
  const savedOwner = ingestSuccess?.owner_id ? importContacts?.find((owner) => owner.id === ingestSuccess.owner_id) : undefined;
  const alertCheck = importOwner ? (
    <OwnerExpiryCheck owner={importOwner} showLink />
  ) : (
    <p className="text-sm text-muted-foreground">
      {t(!ownerID.trim() ? "certificates.ingest.noContact" : canReadOwners ? "certificates.ingest.unknownContact" : "certificates.ingest.restrictedContact")}
    </p>
  );

  const issuerOptions = useMemo(
    () =>
      uniqueOptions(
        certificates.map((certificate) => certificate.issuer),
        issuerFilter,
      ),
    [certificates, issuerFilter],
  );
  const profileOptions = useMemo(
    () =>
      uniqueOptions(
        certificates.map((certificate) => certificateProfile(certificate)),
        profileFilter,
      ),
    [certificates, profileFilter],
  );
  const protocolOptions = useMemo(
    () =>
      uniqueOptions(
        certificates.map((certificate) => certificateProtocol(certificate)),
        protocolFilter,
      ),
    [certificates, protocolFilter],
  );
  const environmentOptions = useMemo(
    () =>
      uniqueOptions(
        certificates.map((certificate) => certificateEnvironment(certificate)),
        environmentFilter,
      ),
    [certificates, environmentFilter],
  );
  const teamOptions = useMemo(() => teamFacetOptions(certificates, ownerByID, owners, teamFilter), [certificates, ownerByID, owners, teamFilter]);
  const columns = useMemo(
    () =>
      certificateColumns(
        ownerByID,
        formatDate,
        lifecycleColumn({
          identities,
          renewingIds,
          selectionReason,
          onRenew: (c) => setRenewalSelection([c.id]),
          replaceLabel: t("certificates.lifecycle.replaceViaRequest"),
        }),
      ),
    [ownerByID, identities, renewingIds, selectionReason, t, formatDate],
  );

  const filtered = useMemo(() => {
    const all = certificates;
    return all.filter((c) => {
      if (issuerFilter !== "all" && c.issuer !== issuerFilter) return false;
      if (profileFilter !== "all" && certificateProfile(c) !== profileFilter) return false;
      if (protocolFilter !== "all" && certificateProtocol(c) !== protocolFilter) return false;
      if (teamFilter !== "all" && certificateTeamID(c, ownerByID) !== teamFilter) return false;
      if (environmentFilter !== "all" && certificateEnvironment(c) !== environmentFilter) return false;
      return true;
    });
  }, [certificates, environmentFilter, issuerFilter, ownerByID, profileFilter, protocolFilter, teamFilter]);

  return (
    <section aria-labelledby="certs-heading" className="min-w-0 max-w-full">
      <PageHeader
        titleId="certs-heading"
        title={t("nav.item.certificates")}
        description="See which certificates are healthy, which expire soon, and what needs action."
        technicalDetails="Exact evidence includes the subject and SANs, serial number, issuer chain, validity window, source, owner, deployment receipt, renewal job, revocation state, CRL and CT state, and immutable events. Private keys are never displayed."
        actions={
          <>
            {canWriteCertificates && hasPermission(user, "certs:read") && (
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  setSearchParams((current) => {
                    const next = new URLSearchParams(current);
                    next.set("import", "new");
                    return next;
                  })
                }
              >
                {t("certImport.open")}
              </Button>
            )}
            {canWriteCertificates && (
              <Button
                type="button"
                disabled={ingestLoading}
                onClick={() => {
                  setIngestSuccess(null);
                  setShowIngest((v) => !v);
                }}
              >
                {showIngest ? translateNow("source.close.ingest.9381182077") : translateNow("source.add.certificate.6fa2cfd67c")}
              </Button>
            )}
          </>
        }
      />
      <RevocationGapNotice />
      <CertificateImport user={user} />
      <TakeBackCertificates canWrite={canWriteCertificates} canRevoke={hasPermission(user, "certs:revoke")} />

      {ingestSuccess && (
        <section className="mb-6 grid gap-2 rounded-panel border border-border p-4 text-sm">
          <div role="status" className="grid gap-1 wrap-anywhere">
            <strong>{t("certificates.ingest.saved", { subject: ingestSuccess.subject })}</strong>
            {ingestSuccess.fingerprint && (
              <p>
                {translateNow("source.fingerprint.ba7af0b704")} · <code className="text-xs">{ingestSuccess.fingerprint}</code>
              </p>
            )}
            {ingestSuccess.owner_id ? (
              <>
                <p>
                  {translateNow("source.owner.id.1611f5e055")} · {savedOwner?.name} <code>{ingestSuccess.owner_id}</code>
                </p>
                {ingestSuccess.changed && <p>{t("certificates.ingest.differentOwner")}</p>}
              </>
            ) : (
              <p>{t("certificates.ingest.noOwnerSaved")}</p>
            )}
          </div>
          {savedOwner && <OwnerExpiryCheck owner={savedOwner} showLink />}
          {canReadOwners && (
            <CertificateLink className="w-fit text-primary underline" to={`/owners?certificate=${encodeURIComponent(ingestSuccess.id)}`}>
              {t("certificates.ingest.reviewOwner")}
            </CertificateLink>
          )}
        </section>
      )}

      {showIngest && (
        <form onSubmit={submitIngest} aria-labelledby="ingest-heading" className="mb-6 grid gap-4">
          <h2 id="ingest-heading" className="sr-only">
            {translateNow("source.add.certificate.6fa2cfd67c")}
          </h2>
          <StepShell
            steps={ingestSteps(t)}
            currentIndex={ingestStep}
            nextDisabled={ingestStep === 0 ? !pem.trim() : ingestStep >= 2 || unresolvedOwner}
            nextLabel={ingestStep === 0 ? t("certificates.ingest.nextPlacement") : t("certificates.ingest.nextReview")}
            onNext={ingestStep < 2 ? () => setIngestStep((current) => Math.min(current + 1, 2)) : undefined}
            onPrevious={ingestLoading ? undefined : () => setIngestStep((current) => Math.max(current - 1, 0))}
          >
            {ingestStep === 0 && (
              <label className="grid gap-1 text-sm font-medium" htmlFor="cert-pem">
                {translateNow("source.certificate.pem.85627425ca")}
                <textarea
                  id="cert-pem"
                  value={pem}
                  onChange={(e) => setPem(e.target.value)}
                  rows={8}
                  className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
                  placeholder={translateNow("source.begin.certificate.ddddb6cbd3")}
                />
              </label>
            )}
            {ingestStep === 1 && (
              <div className="grid gap-3 md:grid-cols-2">
                <div className="min-w-0 md:col-span-2">
                  <ImportOwnerPicker
                    contacts={importContacts}
                    query={ownerSearch}
                    ownerID={ownerID}
                    selected={importOwner}
                    invalidID={invalidOwnerID}
                    onSearch={(value) => {
                      setOwnerID("");
                      setOwnerSearch(value);
                    }}
                    onSelect={(id) => {
                      setOwnerSearch("");
                      setOwnerID(id);
                    }}
                  />
                </div>
                <label className="grid gap-1 text-sm font-medium" htmlFor="cert-source">
                  {translateNow("source.source.0e570ca6fa")}
                  <input
                    id="cert-source"
                    value={source}
                    onChange={(e) => setSource(e.target.value)}
                    className="rounded-md border border-border bg-background px-3 py-2 text-sm"
                  />
                </label>
                <label className="grid gap-1 text-sm font-medium" htmlFor="cert-location">
                  {translateNow("source.deployment.location.5a9f62f9fc")}
                  <input
                    id="cert-location"
                    value={deploymentLocation}
                    onChange={(e) => setDeploymentLocation(e.target.value)}
                    className="rounded-md border border-border bg-background px-3 py-2 text-sm"
                    placeholder={translateNow("source.cluster.service.path.f9947d11c2")}
                  />
                </label>
                {!ownerSearch.trim() && <div className="md:col-span-2">{alertCheck}</div>}
              </div>
            )}
            {ingestStep === 2 && (
              <div className="grid max-w-xl gap-4">
                <dl className="grid gap-2 rounded-panel border border-border bg-muted/40 p-3 text-sm">
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-caption text-muted-foreground">{translateNow("source.certificate.pem.85627425ca")}</dt>
                    <dd className="font-mono text-xs">{translateNow("source.value1.lines.a4d63c8ae4", { value1: pem.trim().split("\n").length })}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-caption text-muted-foreground">{translateNow("source.owner.id.1611f5e055")}</dt>
                    <dd className="min-w-0 text-end">
                      {importOwner ? (
                        <>
                          <span>{importOwner.name}</span>
                          <code className="block wrap-anywhere text-xs">{importOwner.id}</code>
                        </>
                      ) : (
                        ownerID.trim() || t("certificates.ingest.ownerUnassigned")
                      )}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-caption text-muted-foreground">{translateNow("source.source.0e570ca6fa")}</dt>
                    <dd>{source.trim() || "—"}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-caption text-muted-foreground">{translateNow("source.deployment.location.5a9f62f9fc")}</dt>
                    <dd>{deploymentLocation.trim() || "—"}</dd>
                  </div>
                </dl>
                {alertCheck}
                {ingestError?.kind === "permission" && <PermissionDeniedState>{ingestError.message}</PermissionDeniedState>}
                {ingestError?.kind === "error" && (
                  <ErrorState title={translateNow("source.could.not.ingest.certificate.f876a7f9c6")}>{ingestError.message}</ErrorState>
                )}
                <div>
                  <Button type="submit" loading={ingestLoading} disabled={unresolvedOwner}>
                    {translateNow("source.ingest.certificate.6c25a63cd4")}
                  </Button>
                </div>
              </div>
            )}
          </StepShell>
        </form>
      )}

      {error?.kind === "permission" && <PermissionDeniedState>{error.message}</PermissionDeniedState>}
      {error?.kind === "error" && <ErrorState title={translateNow("source.could.not.load.certificates.21ae8e6e19")}>{error.message}</ErrorState>}

      {!loading && certificates.length === 0 && !activeQuery.trim() && !error && (
        <EmptyState
          icon={<FilePlus2 className="h-5 w-5" aria-hidden="true" />}
          title={translateNow("source.no.certificates.yet.f1e2ab559a")}
          primaryAction={{ label: translateNow("source.issue.first.certificate.4d8af98e7d"), to: "/request", icon: <FilePlus2 className="h-4 w-4" /> }}
          secondaryAction={{ label: translateNow("source.connect.an.issuer.c155ecb073"), to: "/ca-hierarchy", icon: <PlugZap className="h-4 w-4" /> }}
        >
          {translateNow("source.start.with.a.profile.bound.request.or.conn.19cdbff548")}
        </EmptyState>
      )}

      {
        <>
          <PageTabs
            idPrefix="certs"
            ariaLabel="Certificate workspaces"
            active={tab}
            onChange={selectTab}
            tabs={[
              { id: "inventory", label: t("certificates.tabs.inventory") },
              { id: "health", label: t("certificates.tabs.health") },
              { id: "crlct", label: t("certificates.tabs.crlct") },
              { id: "renewal", label: t("certificates.tabs.renewal") },
            ]}
          />
          {tab === "health" && (
            <div {...tabPanelProps("certs", "health")} className="grid gap-4">
              {healthQuery.error ? <ErrorState title={t("certificateCockpit.snapshot.unavailable")} /> : health && <CertificateHealthPanel health={health} />}
              {roguePosture && <RogueCertificatePanel posture={roguePosture} />}
            </div>
          )}
          {tab === "crlct" && (
            <div {...tabPanelProps("certs", "crlct")} className="grid gap-4">
              <RevocationCenter
                certificates={certificates}
                recordSearch={
                  pickingRecord
                    ? {
                        query: recordQuery,
                        onChange: setRecordQuery,
                        loading,
                        failed: Boolean(error),
                        loadingMore,
                        loadMore: hasNextPage ? loadNextPage : undefined,
                        loaded: certificates.length,
                        total: matchTotal,
                        includeInactive,
                        onIncludeInactiveChange: setIncludeInactive,
                      }
                    : undefined
                }
                targetCertificateID={searchParams.get("certificate_id") ?? undefined}
                targetIdentityID={searchParams.get("identity_id") ?? undefined}
                identities={identities}
                health={revocationHealth}
                distributions={crlDistributions}
                onCertificateRevoked={recordExactCertificateRevocation}
                onRevoked={recordReviewedRevocation}
              />
              <div>
                <Button
                  type="button"
                  variant="outline"
                  aria-describedby="revocation-refresh-help"
                  onClick={refreshRevocationEvidence}
                  loading={crlQuery.fetching || revocationQuery.fetching}
                >
                  {t("source.refresh.0e91610117")}
                </Button>
                <p id="revocation-refresh-help" className="mt-1 text-xs text-muted-foreground">
                  {t("certificates.revocation.refreshHelp")}
                </p>
              </div>
              {revocationQuery.error ? (
                <ErrorState title={t("certificates.revocation.propagationUnknown")}>{revocationQuery.error}</ErrorState>
              ) : revocationHealth ? (
                <RevocationHealthPanel health={revocationHealth} />
              ) : null}
              {crlQuery.error ? (
                <ErrorState title={t("certificates.revocation.crlUnknown")}>{crlQuery.error}</ErrorState>
              ) : crlQuery.loading ? (
                <LoadingState>{t("app.loading")}</LoadingState>
              ) : (
                <CRLDistributionPanel distributions={crlDistributions} />
              )}
              <section aria-labelledby="ct-launch-heading" className="border-y border-border py-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 id="ct-launch-heading" className="text-base font-semibold">
                      {t("certificates.ct.heading")}
                    </h2>
                    {ctResult ? (
                      <p role="status" className="mt-1 text-sm text-status-success">
                        {t(ctResult.logs.length === 1 ? "certificates.ct.acceptedOne" : "certificates.ct.acceptedMany", {
                          count: formatNumberPolicy(ctResult.logs.length),
                        })}
                      </p>
                    ) : (
                      <p className="mt-1 text-sm text-muted-foreground">{t("certificates.ct.launchDescription")}</p>
                    )}
                  </div>
                  {canWriteCertificates && (
                    <Button type="button" variant="secondary" onClick={() => setCTDialogOpen(true)}>
                      <Send className="h-4 w-4" aria-hidden="true" />
                      {t("certificates.ct.launch")}
                    </Button>
                  )}
                </div>
              </section>
            </div>
          )}
          {tab === "renewal" && (
            <div {...tabPanelProps("certs", "renewal")} className="grid gap-4">
              <ReadinessPanel renewal={health?.renewal} />
              <ValidityReadinessPanel />
              <DeploymentReceipts deliveries={deliveries} serverCut={deliveriesCut} />
            </div>
          )}
          {tab === "inventory" && (
            <div {...tabPanelProps("certs", "inventory")} className="grid min-w-0 max-w-full gap-4">
              <FailedInstallations />
              {!health && healthQuery.error && <ErrorState title={t("certificateCockpit.snapshot.unavailable")} />}
              {health && (
                <LifecycleCockpit
                  certificates={certificates}
                  attention={attention}
                  health={health}
                  healthRefreshing={healthQuery.fetching}
                  healthUnavailable={healthQuery.error !== null}
                  onExpiryBoundary={refreshCounts}
                  owners={ownersObserved ? owners : null}
                  identities={identitiesObserved ? identities : null}
                  rotationRuns={rotationRunsObserved ? rotationRuns : null}
                  deliveries={deliveriesObserved ? deliveries : null}
                  outcomesCut={rotationRunsCut || deliveriesCut}
                  notifications={notifications}
                  channels={notificationChannels}
                  routingPolicies={notificationRoutingPolicies}
                />
              )}
              <CameBackNotice certificates={attention ?? []} onManage={canAssignOwner ? setAssignmentIDs : undefined} error={manageError} />
              <BulkActionBar count={selectedIds.size} onClear={() => setSelectedIds(new Set())} className="sticky top-0 z-10 mb-3 shadow-elevation1">
                {user && hasPermission(user, "certs:read") && (
                  <CertificateSelectionExport key={JSON.stringify([...selectedIds])} ids={[...selectedIds]} account={user} />
                )}
                {user && hasPermission(user, "identities:write") && hasPermission(user, "certs:issue") && (
                  <div>
                    <Button
                      size="sm"
                      type="button"
                      variant="outline"
                      disabled={!!selectionReason || selectedIds.size === 0 || selectedIds.size > 100}
                      aria-describedby={selectionReason ? "bulk-renewal-restriction" : undefined}
                      onClick={() => setRenewalSelection([...selectedIds])}
                    >
                      {t("certificates.selectedRenewalReview")}
                    </Button>
                    {selectionReason && (
                      <p id="bulk-renewal-restriction" className="text-xs text-status-warning">
                        {selectionReason}
                      </p>
                    )}
                  </div>
                )}
                {canAssignOwner && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={selectedIds.size > 100}
                    onClick={() => setAssignmentIDs([...selectedIds].map((id) => "certificate/" + id))}
                  >
                    {t("owners.design.assign")}
                  </Button>
                )}
                {canAssignOwner && selectedIds.size > 100 && <span>{t("certificates.bulkOwnerLimit")}</span>}
                {canAssignOwner && (
                  <AcceptProposedOwner
                    proposals={certificates.flatMap((cert) =>
                      selectedIds.has(cert.id) && !cert.owner_id && cert.proposed_owner_id ? [{ id: cert.id, owner: cert.proposed_owner_id }] : [],
                    )}
                    onAccepted={() => {
                      setSelectedIds(new Set());
                      void inventory.refresh();
                    }}
                  />
                )}
                {hasPermission(user, "identities:write") && (
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive-outline"
                    onClick={() => {
                      setBulkError(null);
                      setBulkRevokeOpen(true);
                    }}
                  >
                    {translateNow("source.revoke.selected.38b0352f6d")}
                    {selectedIds.size})…
                  </Button>
                )}
              </BulkActionBar>
              <DataGrid
                ariaLabel="Inventoried certificates"
                rows={filtered}
                columns={columns}
                getRowId={(c) => c.id}
                selection={{
                  selectedIds,
                  onSelectedIdsChange: setSelectedIds,
                  getRowLabel: certificateDisplayName,
                }}
                state={loading ? "loading" : !error && filtered.length === 0 && (certificates.length > 0 || query.trim()) ? "empty" : "ready"}
                stateTitle="No certificates match your search."
                stateMessage={loading ? t("source.loading.certificates.3ed54a94d8") : undefined}
                showColumnChooser
                sort={sort}
                onSort={applyOrder}
                viewStorageKey="certificates-inventory"
                viewMetadata={{
                  query,
                  expiry,
                  issuer: issuerFilter,
                  profile: profileFilter,
                  protocol: protocolFilter,
                  team: teamFilter,
                  environment: environmentFilter,
                  limit,
                }}
                onViewRestore={restoreCertificateGridView}
                virtualization={{ rowHeight: 52, viewportHeight: 520, overscan: 6, threshold: 80 }}
                toolbar={({ columnChooser, savedViews }) => (
                  <DataGridToolbar
                    searchLabel={t("certificates.inventory.search")}
                    searchPlaceholder="Subject, issuer, serial, fingerprint..."
                    searchValue={query}
                    onSearchChange={setQuery}
                    filterSummary={certificateFilterSummary(issuerFilter, profileFilter, protocolFilter, teamFilter, environmentFilter, expiry)}
                    resultSummary={
                      loading
                        ? t("source.loading.certificates.3ed54a94d8")
                        : matchTotal !== undefined && matchTotal > certificates.length
                          ? t("certificates.inventory.loadedOfTotal", {
                              count: formatNumberPolicy(filtered.length),
                              total: formatNumberPolicy(matchTotal),
                            })
                          : filtered.length === 1
                            ? t("certificates.inventory.loadedOne")
                            : t("certificates.inventory.loadedMany", { count: formatNumberPolicy(filtered.length) })
                    }
                    filters={
                      <>
                        <label className="grid gap-1 text-sm font-medium" htmlFor="cert-issuer-filter">
                          {translateNow("source.issuer.filter.32db997051")}
                          <select
                            id="cert-issuer-filter"
                            value={issuerFilter}
                            onChange={(e) => selectFacet("issuer", e.target.value)}
                            className="min-h-9 rounded-md border border-border bg-background px-2 text-sm"
                          >
                            <option value="all">{translateNow("source.all.issuers.ab00116bbe")}</option>
                            {issuerOptions.map((issuer) => (
                              <option key={issuer} value={issuer}>
                                {issuer}
                              </option>
                            ))}
                          </select>
                        </label>
                        {issuerFilter !== "all" && (
                          <RouterLink className="self-end text-sm text-link underline" to={moveCertificatesPath({ issuer: issuerFilter })}>
                            {t("move.fromIssuer")}
                          </RouterLink>
                        )}
                        {profileOptions.length > 0 && (
                          <label className="grid gap-1 text-sm font-medium" htmlFor="cert-profile-filter">
                            {translateNow("source.profile.filter.d447429270")}
                            <select
                              id="cert-profile-filter"
                              value={profileFilter}
                              onChange={(e) => selectFacet("profile", e.target.value)}
                              className="min-h-9 rounded-md border border-border bg-background px-2 text-sm"
                            >
                              <option value="all">{translateNow("source.all.profiles.18f6aff3fe")}</option>
                              {profileOptions.map((profile) => (
                                <option key={profile} value={profile}>
                                  {profile}
                                </option>
                              ))}
                            </select>
                          </label>
                        )}
                        <label className="grid gap-1 text-sm font-medium" htmlFor="cert-protocol-filter">
                          {t("certificates.inventory.protocolFilter")}
                          <Select id="cert-protocol-filter" value={protocolFilter} onChange={(e) => selectFacet("protocol", e.target.value)}>
                            <option value="all">{t("certificates.inventory.allProtocols")}</option>
                            {protocolOptions.map((protocol) => (
                              <option key={protocol} value={protocol}>
                                {protocol}
                              </option>
                            ))}
                          </Select>
                        </label>
                        <label className="grid gap-1 text-sm font-medium" htmlFor="cert-team-filter">
                          {translateNow("source.team.filter.f485fa9dcf")}
                          <select
                            id="cert-team-filter"
                            value={teamFilter}
                            onChange={(e) => selectFacet("team", e.target.value)}
                            className="min-h-9 rounded-md border border-border bg-background px-2 text-sm"
                          >
                            <option value="all">{translateNow("source.all.teams.bf65fc89ca")}</option>
                            {teamOptions.map((team) => (
                              <option key={team.value} value={team.value}>
                                {team.label}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label className="grid gap-1 text-sm font-medium" htmlFor="cert-environment-filter">
                          {translateNow("source.environment.filter.3495eee74d")}
                          <select
                            id="cert-environment-filter"
                            value={environmentFilter}
                            onChange={(e) => selectFacet("environment", e.target.value)}
                            className="min-h-9 rounded-md border border-border bg-background px-2 text-sm"
                          >
                            <option value="all">{translateNow("source.all.environments.f19ac5a6af")}</option>
                            {environmentOptions.map((environment) => (
                              <option key={environment} value={environment}>
                                {environment}
                              </option>
                            ))}
                          </select>
                        </label>
                        <fieldset>
                          <legend className="mb-1 text-sm font-medium">{translateNow("source.server.expiry.filter.129321a4ff")}</legend>
                          <div className="flex flex-wrap gap-2">
                            {expiryFilters.map((f) => (
                              <button
                                key={f.value}
                                type="button"
                                onClick={() => selectExpiry(f.value)}
                                aria-pressed={expiry === f.value}
                                className={`min-h-9 rounded-md border px-2.5 text-sm ${
                                  expiry === f.value ? "border-primary bg-primary text-primary-foreground" : "border-border bg-background"
                                }`}
                              >
                                {t(f.labelKey, { days: String(f.days ?? "") })}
                              </button>
                            ))}
                          </div>
                        </fieldset>
                        <label className="grid gap-1 text-sm font-medium" htmlFor="cert-limit">
                          {translateNow("source.page.size.bd69e66e00")}
                          <select
                            id="cert-limit"
                            value={limit}
                            onChange={(e) => setLimit(Number(e.target.value))}
                            className="min-h-9 rounded-md border border-border bg-background px-2 text-sm"
                          >
                            <option value={5}>5</option>
                            <option value={20}>20</option>
                            <option value={50}>50</option>
                          </select>
                        </label>
                      </>
                    }
                    savedViews={savedViews}
                    columnChooser={columnChooser}
                  />
                )}
                onRowOpen={(c) => setDetailID(c.id)}
                rowActionLabel={certificateRowActionLabel}
              />

              {!loading && !error && (
                <div className="mt-4 flex items-center gap-3">
                  {hasNextPage ? (
                    <button
                      type="button"
                      onClick={() => void loadNextPage()}
                      disabled={inventory.fetching}
                      className="inline-flex min-h-10 items-center rounded-md border border-border px-3 py-2 text-sm disabled:opacity-60"
                    >
                      {loadingMore ? translateNow("source.loading.next.page.8c0453192f") : translateNow("source.load.next.page.d31b4bf690")}
                    </button>
                  ) : (
                    <p className="text-sm text-muted-foreground">{translateNow("source.no.more.certificate.pages.e8cec79bea")}</p>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      }

      {user && !selectionReason && renewalSelection.length > 0 && (
        <CertificateRenewalReview
          key={JSON.stringify([user.tenant_id, user.subject, user.permissions, renewalSelection])}
          ids={renewalSelection}
          certificates={reviewedDetail ? [reviewedDetail, ...certificates] : certificates}
          identities={identities}
          account={user}
          onClose={() => {
            setRenewalSelection([]);
            setReviewedDetail(null);
          }}
          onAccepted={(updated) => setIdentities((current) => current.map((item) => (item.id === updated.id ? updated : item)))}
        />
      )}
      {canAssignOwner && assignmentIDs.length > 0 && (
        <OwnershipAssignmentDialog
          inventoryIDs={assignmentIDs}
          currentOwners={Array.from(
            new Set(
              assignmentIDs
                .map((id) => certificates.find((cert) => cert.id === id.replace(/^certificate\//, ""))?.owner_id)
                .map((ownerID) => (ownerID ? (owners.find((owner) => owner.id === ownerID)?.name ?? ownerID) : ""))
                .filter(Boolean),
            ),
          )}
          owners={owners}
          onClose={() => setAssignmentIDs([])}
          onAssigned={(ownerID) => {
            // A certificate that came back from the CA is managed from now on: it gets an identity.
            const came = [...certificates, ...(attention ?? [])].filter(
              (cert, i, all) => cert.came_back_unowned && assignmentIDs.includes("certificate/" + cert.id) && all.findIndex((c) => c.id === cert.id) === i,
            );
            void manageCameBack(came, ownerID).then((failed) => {
              setManageError(failed ? t("certificates.cameBack.identityFailed", { count: failed }) : null);
              refreshIdentities();
              refreshCounts();
            });
            setAssignmentIDs([]);
            setSelectedIds(new Set());
            void inventory.refresh();
            void queryClient.invalidateQueries({ queryKey: ["certificate-inspection", user?.tenant_id, user?.subject] });
          }}
        />
      )}
      <Dialog
        open={bulkRevokeOpen}
        onClose={() => {
          if (!bulkBusy) setBulkRevokeOpen(false);
        }}
        titleId="bulk-revoke-certs-title"
        descriptionId="bulk-revoke-certs-desc"
        role="alertdialog"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative w-full max-w-xl rounded-panel border border-destructive/40 bg-card p-4 text-sm shadow-elevation2"
      >
        <h2 id="bulk-revoke-certs-title" className="text-title font-semibold text-destructive">
          {translateNow("source.revoke.87e6d00bbf")} {selectedIds.size} {translateNow("source.selected.certificate.4d9927e917")}
          {selectedIds.size === 1 ? "" : "s"}?
        </h2>
        <p id="bulk-revoke-certs-desc" className="mt-1 text-destructive">
          {translateNow("source.this.submits.one.bulk.revocation.request.f.f1809ceaf2")} {selectedIds.size} selected certificates. Revocation cannot be undone;
          CRL and OCSP distribution completes asynchronously.
        </p>
        <label className="mt-3 grid gap-1 text-sm font-medium text-destructive" htmlFor="bulk-revoke-reason">
          {translateNow("source.revocation.reason.b11670420f")}
          <select
            id="bulk-revoke-reason"
            value={bulkReason}
            onChange={(event) => setBulkReason(event.target.value as BulkRevokeRequest["reason"])}
            className="min-h-9 rounded-control border border-destructive/40 bg-background px-3 py-2 text-sm font-normal text-foreground"
          >
            {revocationReasons.map((reason) => (
              <option key={reason} value={reason}>
                {reason}
              </option>
            ))}
          </select>
        </label>
        {bulkError && <p className="mt-3 text-sm font-medium text-risk-critical">{bulkError}</p>}
        <RevocationApprovalWait
          approval={bulkApproval}
          onAskAgain={() => {
            bulkCommand.renew();
            setBulkApproval(null);
          }}
        />
        <div className="mt-3 flex gap-2">
          <Button type="button" size="sm" variant="destructive" loading={bulkBusy} disabled={selectedIds.size === 0} onClick={() => void submitBulkRevoke()}>
            {bulkApproval && !bulkApproval.closed ? t("revocationApproval.finish") : translateNow("source.confirm.bulk.revoke.d613327838")}
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={bulkBusy} onClick={() => setBulkRevokeOpen(false)}>
            {translateNow("source.cancel.19766ed6cc")}
          </Button>
        </div>
      </Dialog>

      <Dialog
        open={ctDialogOpen}
        onClose={() => {
          if (!ctLoading) setCTDialogOpen(false);
        }}
        titleId="ct-submission-heading"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative max-h-[85vh] w-full max-w-3xl overflow-y-auto rounded-panel border border-border bg-card p-4 shadow-elevation3"
      >
        <CTSubmissionPanel
          className=""
          loading={ctLoading}
          error={ctError}
          result={ctResult}
          certificatePEM={ctCertificatePEM}
          precertificatePEM={ctPrecertificatePEM}
          chainPEM={ctChainPEM}
          logs={ctLogs}
          allowPrivate={ctAllowPrivate}
          onCertificatePEM={setCTCertificatePEM}
          onPrecertificatePEM={setCTPrecertificatePEM}
          onChainPEM={setCTChainPEM}
          onLogs={setCTLogs}
          onAllowPrivate={setCTAllowPrivate}
          onSubmit={submitCT}
        />
        <div className="mt-3 flex justify-end">
          <Button type="button" size="sm" variant="ghost" disabled={ctLoading} onClick={() => setCTDialogOpen(false)}>
            {translateNow("source.close.7d9eb7acb1")}
          </Button>
        </div>
      </Dialog>

      <DetailDrawer
        open={inspectionOpen}
        title={translateNow("source.certificate.details.fccff74faf")}
        description={detail ? t("certificates.inventory.inspected", { id: detail.id }) : undefined}
        onClose={closeDetail}
      >
        {inspection.loading && <LoadingState>{translateNow("source.loading.certificate.details.a52129b338")}</LoadingState>}
        {detailError?.kind === "permission" && <PermissionDeniedState>{detailError.message}</PermissionDeniedState>}
        {detailError?.kind === "error" && (
          <ErrorState title={translateNow("source.could.not.load.certificate.details.7999752b96")}>{detailError.message}</ErrorState>
        )}
        {detail && (
          <>
            {/* S-C11: close the response loop — a certificate detail is where
                an operator decides something is wrong, so the graph (blast
                radius) and the incident form are one click away instead of a
                copied id and two navigations. */}
            <nav aria-label={translateNow("certificates.detail.relatedViews")} className="mb-3 flex flex-wrap gap-3 text-sm">
              <a className="text-brand-accent underline" href={`/certificates/${encodeURIComponent(detail.id)}`}>
                {translateNow("certificates.detail.ownLink")}
              </a>
              <CertificateLink className="text-brand-accent underline" to={`/graph?node=${encodeURIComponent(`cert:${detail.id}`)}`}>
                {translateNow("certificates.detail.viewInGraph")}
              </CertificateLink>
              {certificateIdentity(detail, identities) && (
                <CertificateLink
                  className="text-brand-accent underline"
                  to={`/incidents?identity=${encodeURIComponent(certificateIdentity(detail, identities)!.id)}`}
                >
                  {translateNow("certificates.detail.respond")}
                </CertificateLink>
              )}
              {detail.status !== "revoked" && (
                <CertificateLink
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                  to={`/certificates?tab=crlct&certificate_id=${encodeURIComponent(detail.id)}`}
                  onClick={() => setDetailID(null)}
                >
                  {t("certificates.lifecycle.reviewRevocation")}
                </CertificateLink>
              )}
            </nav>
            <PublicCertificateDownload key={detail.id} certificate={detail} />
            {detail.issuing_external_ca_id && detail.status !== "revoked" ? <AskCANow key={`ari:${detail.id}`} certificateID={detail.id} /> : null}
            <dl className="grid min-w-0 grid-cols-1 gap-3 text-sm wrap-anywhere md:grid-cols-2 [&>div]:min-w-0 [&_dd]:min-w-0">
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.subject.6897128384")}</dt>
                <dd className="break-all">
                  {detail.subject.trim() ? subjectName(detail.subject.trim()) : certificateDisplayName(detail)}
                  {detail.subject.trim() && detail.subject.trim() !== subjectName(detail.subject.trim()) ? (
                    <span className="block text-xs text-muted-foreground">{detail.subject.trim()}</span>
                  ) : null}
                </dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.issuer.39e02c46a0")}</dt>
                <dd>{detail.issuer || "-"}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.sans.7a15c9b7f6")}</dt>
                <dd>{detail.sans?.length ? detail.sans.join(", ") : "-"}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.key.algorithm.36da451ea3")}</dt>
                <dd>{detail.key_algorithm || "-"}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.serial.8ea0949377")}</dt>
                <dd className="mt-0.5">{detail.serial ? <CredentialChip value={certificateSerial(detail.serial)} label="serial number" fullValue /> : "-"}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.fingerprint.ba7af0b704")}</dt>
                <dd className="mt-0.5">{detail.fingerprint ? <CredentialChip value={detail.fingerprint} label="fingerprint" fullValue /> : "-"}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.validity.9c3050e867")}</dt>
                <dd>
                  <time dateTime={detail.not_before} title={detail.not_before}>
                    {formatDateTime(detail.not_before)}
                  </time>{" "}
                  {translateNow("source.to.663ea1bfff")}{" "}
                  <time dateTime={detail.not_after} title={detail.not_after}>
                    {formatDateTime(detail.not_after)}
                  </time>
                </dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.status.920e413c7d")}</dt>
                <dd>
                  {detail.revocation_refusal
                    ? t("certificates.revocation.refusedDetail", { answer: detail.revocation_refusal.answer })
                    : detail.revocation_pending
                      ? translateNow("certificates.revocation.authorityPendingLabel")
                      : detail.status
                        ? describeStatus("certificate", detail.status).label
                        : t("source.unknown.b764cdc0ea")}
                </dd>
              </div>
              {detail.renewal_waits && (
                <div className="md:col-span-2">
                  <dt className="font-medium text-muted-foreground">{t("certificateCockpit.automation.waiting")}</dt>
                  <dd>
                    {renewalWaitText(t, formatDateTime, detail.renewal_waits)}{" "}
                    {(!detail.renewal_waits.reason || detail.renewal_waits.reason === "agent_absent") && t("renewalWaits.next")}
                  </dd>
                </div>
              )}
              {detail.status === "revoked" && (
                <>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.revoked.at.144e77bcf0")}</dt>
                    <dd>{formatDate(detail.revoked_at)}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.revocation.reason.b11670420f")}</dt>
                    <dd>{detail.revocation_reason || "-"}</dd>
                  </div>
                </>
              )}
              <div className="md:col-span-2">
                <dt className="font-medium text-muted-foreground">{translateNow("source.custody.key.b5cust0001")}</dt>
                <dd className={detail.key_origin === "control_plane" ? "text-status-warning" : undefined}>{detail.custody_summary}</dd>
                {!detail.key_origin ? (
                  // Unrecorded is a third answer, not a default. A certificate a
                  // scan found has an origin nobody watched, and rendering that
                  // as reassurance is exactly what an auditor should not be
                  // handed.
                  <dd className="mt-1 text-xs text-muted-foreground">{translateNow("source.custody.unrecorded.b5cust0002")}</dd>
                ) : null}
                {detail.key_origin === "device" ? (
                  // A131: a claim the device's TPM signed at issuance, which
                  // anyone can re-check offline against roots they choose.
                  <dd className="mt-1 text-xs text-muted-foreground">
                    {t("certificateCockpit.detail.keyAttested")}{" "}
                    <button type="button" className="text-primary underline" onClick={() => void downloadKeyAttestation(detail.id)}>
                      {t("certificateCockpit.detail.keyAttestationDownload")}
                    </button>
                  </dd>
                ) : null}
                {detail.key_origin_derivation ? (
                  // Owner decision 2026-10-24: an origin derived from the
                  // certificate's retained issuance event says so, and names
                  // the event an auditor can read to check it.
                  <dd className="mt-1 break-all text-xs text-muted-foreground">
                    {translateNow("certificateCockpit.detail.keyOriginDerived", {
                      rule: translateNow(keyOriginDerivationLabels[detail.key_origin_derivation] ?? "certificateCockpit.derivation.other"),
                      event: detail.key_origin_proof_event_id ?? "",
                    })}
                  </dd>
                ) : null}
              </div>
              {detail.key_observations && detail.key_observations.length > 0 ? (
                // A121: where a matching key file was seen, from host agents' key
                // inventory. An observation beside the custody answer, never a
                // custody claim.
                <div className="md:col-span-2">
                  <dt className="font-medium text-muted-foreground">{t("certificateCockpit.detail.keyObservations")}</dt>
                  {detail.key_observations.map((observation) => (
                    <dd key={`${observation.agent}:${observation.path}`} className="break-all text-sm">
                      {t("certificateCockpit.detail.keyObservation", {
                        agent: observation.agent,
                        path: observation.path,
                        mode: observation.file_mode || "-",
                        protection: t(observation.encrypted ? "certificateCockpit.detail.keyEncrypted" : "certificateCockpit.detail.keyNotEncrypted"),
                        format: observation.key_format || "-",
                        seen: formatDate(observation.last_observed),
                      })}
                    </dd>
                  ))}
                  <dd className="mt-1 text-xs text-muted-foreground">{t("certificateCockpit.detail.keyObservationsNote")}</dd>
                </div>
              ) : null}
              <CertificateRevocationObservations observations={detail.revocation_observations} />
              <CertificateTransparency entries={detail.transparency} />
              <CertificateBytesRecovery key={detail.id} detail={detail} onRecovered={(updated) => queryClient.setQueryData(inspectionKey, updated)} />
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.source.0e570ca6fa")}</dt>
                <dd>{detail.ca_signed_for_outside_key ? t("certificates.caSignedForOutsideKey") : detail.source || "-"}</dd>
                {detail.ca_signed_for_outside_key && <dd className="text-xs text-muted-foreground">{t("certificates.caSignedForOutsideKey.detail")}</dd>}
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.deployment.location.5a9f62f9fc")}</dt>
                {detail.deployment_location || !detail.deployments?.length ? <dd>{detail.deployment_location || "-"}</dd> : null}
                <CertificateDeployments deployments={detail.deployments} />
                {detail.replaced_at_address && detail.replaced_at && (
                  <dd className="text-status-warning">
                    {t("certificates.replacedAt", { address: detail.replaced_at_address, date: detail.replaced_at.slice(0, 10) })}
                  </dd>
                )}
                {retiredButValid(detail) && (
                  <dd className="text-status-warning">{t("certificates.retiredStillValid", { date: (detail.not_after ?? "").slice(0, 10) })}</dd>
                )}
              </div>
              <PlannedRenewal certificateId={detail.id} />
              <ChangedHostFiles filter={{ certificate_id: detail.id }} />
              <CertificateHolders holders={detail.holders} copies={detail.key_copies} />
              <CertificatePlaces places={detail.places} notShown={detail.places_not_shown} />
              <div>
                <dt className="font-medium text-muted-foreground">
                  {t(replacedCertificate(detail) ? "certificateCockpit.detail.whileInUse" : "certificateCockpit.detail.effectiveOwnership")}
                </dt>
                <dd>
                  {(() => {
                    if (!detail.owner_id && detail.proposed_owner_id)
                      return (
                        <span className="grid gap-1">
                          <span>{t("owners.proposal.name", { owner: ownerByID.get(detail.proposed_owner_id)?.name ?? detail.proposed_owner_id })}</span>
                          {canAssignOwner && (
                            <AcceptProposedOwner
                              proposals={[{ id: detail.id, owner: detail.proposed_owner_id }]}
                              onAccepted={() => {
                                void inventory.refresh();
                                void queryClient.invalidateQueries({ queryKey: ["certificate-inspection", user?.tenant_id, user?.subject] });
                              }}
                            />
                          )}
                        </span>
                      );
                    if (!detail.owner_id)
                      return t(detail.expected_ephemeral_expiry ? meantToEndText(detail, "noStandingOwner") : "certificateCockpit.owner.missing");
                    if (!canReadOwners)
                      return (
                        <>
                          {detail.owner_id} · {t("certificateCockpit.owner.unchecked")}
                        </>
                      );
                    const owner = ownerByID.get(detail.owner_id);
                    return (
                      <span className="grid gap-0.5">
                        <CertificateLink className="text-primary underline" to={`/owners?owner=${encodeURIComponent(detail.owner_id)}`}>
                          {owner?.name || detail.owner_id}
                        </CertificateLink>
                        {!replacedCertificate(detail) && detail.owner_acceptance && (
                          <span className={detail.owner_acceptance === "accepted" ? "text-xs text-status-success" : "text-xs text-risk-critical"}>
                            {t(acceptanceKey(detail.owner_acceptance))}
                          </span>
                        )}
                        {canAssignOwner && !replacedCertificate(detail) && (
                          <Button type="button" size="sm" variant="outline" className="w-fit" onClick={() => setAssignmentIDs(["certificate/" + detail.id])}>
                            {t("owners.role.reassign")}
                          </Button>
                        )}
                        {replacedCertificate(detail) ? null : owner ? (
                          <span className="text-xs text-muted-foreground">
                            {effectiveOwnershipLabel(owner)} ·{" "}
                            {ownerIsReachable(owner) ? t("certificateCockpit.detail.reachable") : t("certificateCockpit.detail.noAlertContact")}
                          </span>
                        ) : (
                          <span className="text-xs text-muted-foreground">{t("certificateCockpit.owner.unresolved")}</span>
                        )}
                      </span>
                    );
                  })()}
                </dd>
              </div>
              {replacedCertificate(detail) &&
                (() => {
                  const ownerID = certificateIdentity(detail, identities)?.owner_id;
                  if (!ownerID) return null;
                  return (
                    <div>
                      <dt className="font-medium text-muted-foreground">{t("certificateCockpit.detail.siteOwnerNow")}</dt>
                      <dd>
                        {canReadOwners ? (
                          <CertificateLink className="text-primary underline" to={`/owners?owner=${encodeURIComponent(ownerID)}`}>
                            {ownerByID.get(ownerID)?.name || t("identities.owner.unavailable")}
                          </CertificateLink>
                        ) : (
                          t("certificateCockpit.owner.unchecked")
                        )}
                      </dd>
                    </div>
                  );
                })()}
              <div className="md:col-span-2">
                <dt className="flex items-center justify-between gap-2 font-medium text-muted-foreground">
                  {translateNow("source.renewal.history.771f739290")}
                  {(() => {
                    const identity = certificateIdentity(detail, identities);
                    if (identity && certificateCanRenew(detail, identity)) {
                      const busy = renewingIds.has(detail.id);
                      return (
                        <RenewButton
                          certificate={detail}
                          busy={busy}
                          restriction={selectionReason}
                          label={translateNow("source.renew.now.905758c33c")}
                          onClick={() => {
                            setReviewedDetail(detail);
                            setRenewalSelection([detail.id]);
                            closeDetail();
                          }}
                        />
                      );
                    }
                    if (detail.identity_ids?.length) {
                      return (
                        <CertificateLink to={certificateIdentityPath(detail)} className="text-caption font-medium text-brand-accent hover:underline">
                          {t("certificates.lifecycle.reviewIdentity")}
                        </CertificateLink>
                      );
                    }
                    if (detail.kubernetes_provenance?.length) {
                      return (
                        <CertificateLink
                          to={`/workloads?kubernetes_request=${encodeURIComponent(detail.kubernetes_provenance[0]!.request_uid)}`}
                          className="text-caption font-medium text-brand-accent hover:underline"
                        >
                          {t(
                            onlyTrstctlCertificates(detail.kubernetes_provenance)
                              ? "certificates.lifecycle.reviewKubernetesNative"
                              : "certificates.lifecycle.reviewKubernetes",
                          )}
                        </CertificateLink>
                      );
                    }
                    if (certificateLifecycleActive(detail) && detail.expected_ephemeral_expiry) {
                      return <MeantToEndLink certificate={detail} />;
                    }
                    if (certificateLifecycleActive(detail) && detail.client_renewal) return null;
                    if (certificateLifecycleActive(detail)) {
                      return (
                        <CertificateLink to={certificateReplacementPath(detail)} className="text-caption font-medium text-brand-accent hover:underline">
                          {t(detail.source?.startsWith("attested:") ? "certificates.lifecycle.replaceAttested" : "certificates.lifecycle.notManaged")}
                        </CertificateLink>
                      );
                    }
                    return null;
                  })()}
                </dt>
                <dd>
                  {detailBackendPath && (
                    <CertificateLink to={detailBackendPath} className="text-sm font-semibold text-brand-accent hover:underline">
                      {t("identities.backends.heading")}
                    </CertificateLink>
                  )}
                  <ClientRenewalNote certificate={detail} />
                  <RenewalHistory
                    quiet={Boolean(detail.client_renewal || detail.replaces_id || detail.replaced_by_id)}
                    runs={rotationRuns.filter((r) => r.predecessor_fingerprint === detail.fingerprint || r.successor_fingerprint === detail.fingerprint)}
                    externalController={Boolean(detail.kubernetes_provenance?.length)}
                    nativeController={onlyTrstctlCertificates(detail.kubernetes_provenance)}
                  />
                  {detail.kubernetes_provenance?.map((item) => (
                    <div key={`${item.cluster_id}:${item.request_uid}`} className="mt-2 rounded-md border border-border p-3 text-sm">
                      <p className="font-semibold">
                        {t(item.source === "native" ? "certificates.kubernetes.observedNative" : "certificates.kubernetes.observed")}
                      </p>
                      <p>{t("certificates.kubernetes.certificate", { namespace: item.namespace, name: item.certificate_name })}</p>
                      <p className="font-mono text-xs text-muted-foreground">{t("certificates.kubernetes.certificateUID", { uid: item.certificate_uid })}</p>
                      {item.source !== "native" && (
                        <p className="font-mono text-xs text-muted-foreground">
                          {t("certificates.kubernetes.request", { name: item.request_name, uid: item.request_uid })}
                        </p>
                      )}
                      <p className="font-mono text-xs text-muted-foreground">{t("certificates.kubernetes.cluster", { cluster: item.cluster_id })}</p>
                      <p className="font-mono text-xs text-muted-foreground">
                        {t("certificates.kubernetes.report", { agent: item.controller_id, report: item.report_id })}
                      </p>
                      <p className="text-xs text-muted-foreground">{t("certificates.kubernetes.observedAt", { time: formatDateTime(item.observed_at) })}</p>
                      <p className="mt-1 text-xs text-muted-foreground">{t("certificates.kubernetes.limit")}</p>
                    </div>
                  ))}
                </dd>
              </div>
              {(() => {
                const identity = certificateIdentity(detail, identities);
                if (!identity || identity.kind !== "x509_certificate" || !canReadDeliveries || !canReadIdentities) return null;
                if (identity.status !== "issued" && identity.status !== "deployed") return null;
                // Who installs by hand asks whether it worked. What trstctl put there itself
                // is shown with its own evidence above.
                if (detail.deployments?.length) return null;
                const bound = identity.attributes?.deployment_target_id;
                return (
                  <div className="md:col-span-2">
                    <InstallationCheckPanel
                      identityId={identity.id}
                      identityStatus={identity.status}
                      boundTargetId={typeof bound === "string" ? bound : undefined}
                      canWrite={hasPermission(user, "connectors:write") && hasPermission(user, "identities:write")}
                      canIssue={hasPermission(user, "certs:issue")}
                      onChanged={refreshIdentities}
                    />
                  </div>
                );
              })()}
              <div className="md:col-span-2">
                <dt className="sr-only">{t("certificateCockpit.detail.activity")}</dt>
                <dd>
                  <CertificateActivityEvidence key={detail.id} certificate={detail} />
                </dd>
              </div>
              {detail.source === keyVaultSource ? (
                <div className="md:col-span-2">
                  <dt className="sr-only">{t("keyVaultDisable.heading")}</dt>
                  <dd>
                    <KeyVaultDisablePanel key={detail.id} certificateId={detail.id} location={detail.deployment_location} />
                  </dd>
                </div>
              ) : null}
              <div className="md:col-span-2">
                <dt className="font-medium text-muted-foreground">{t("certificates.assurance.heading")}</dt>
                <dd>
                  <AssuranceRecordPanel key={detail.id} certificateId={detail.id} />
                </dd>
              </div>
            </dl>
            <TicketsPanel certificateId={detail.id} />
          </>
        )}
      </DetailDrawer>
    </section>
  );
}

/** Extract a common name for display only. Never use it to select a lifecycle identity. */
export function certificateCN(subject: string): string {
  const match = /(?:^|[,/]\s*)CN=([^,/]+)/i.exec(subject);
  return (match?.[1] ?? "").trim().toLowerCase();
}

function RenewButton({
  certificate,
  busy,
  restriction,
  label,
  onClick,
}: {
  certificate: Certificate;
  busy: boolean;
  restriction?: string;
  label: string;
  onClick: () => void;
}) {
  const reasonID = useId();
  const reason = restriction || (busy && translateNow("identities.lifecycle.busy"));
  return (
    <span className="inline-grid max-w-xs gap-1 whitespace-normal">
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={Boolean(reason)}
        aria-describedby={reason ? reasonID : undefined}
        aria-label={translateNow("source.renew.value1.c52ad584ec", { value1: certificateCN(certificate.subject) || certificate.subject })}
        onClick={onClick}
      >
        {busy ? translateNow("source.renewing.81caaaa0e6") : label}
      </Button>
      {reason && (
        <span id={reasonID} className="text-xs text-status-warning">
          {reason}
        </span>
      )}
    </span>
  );
}

type LifecycleColumnContext = {
  selectionReason?: string;
  identities: Identity[];
  renewingIds: Set<string>;
  onRenew: (certificate: Certificate, identity: Identity) => void;
  replaceLabel: string;
};

/** lifecycleColumn closes the DA-05 dead-end: managed rows get Renew wired to
 * the identity lifecycle transition; unmanaged active rows degrade honestly to
 * the self-service replace path instead of silence. */
function lifecycleColumn(context: LifecycleColumnContext): DataGridColumn<Certificate> {
  return {
    id: "lifecycle",
    header: "Lifecycle",
    hiddenByDefault: true,
    className: "whitespace-nowrap align-middle",
    cell: (c) => {
      const identity = certificateIdentity(c, context.identities);
      if (identity && certificateCanRenew(c, identity)) {
        const busy = context.renewingIds.has(c.id);
        return (
          <RenewButton
            certificate={c}
            busy={busy}
            restriction={context.selectionReason}
            label={translateNow("source.renew.90c1689b0b")}
            onClick={() => context.onRenew(c, identity)}
          />
        );
      }
      if (c.identity_ids?.length) {
        return (
          <CertificateLink to={certificateIdentityPath(c)} className="text-caption font-medium text-brand-accent hover:underline">
            {translateNow("certificates.lifecycle.reviewIdentity")}
          </CertificateLink>
        );
      }
      if (c.kubernetes_provenance?.length) {
        return (
          <CertificateLink
            to={`/workloads?kubernetes_request=${encodeURIComponent(c.kubernetes_provenance[0]!.request_uid)}`}
            className="text-caption font-medium text-brand-accent hover:underline"
          >
            {translateNow(
              onlyTrstctlCertificates(c.kubernetes_provenance) ? "certificates.lifecycle.reviewKubernetesNative" : "certificates.lifecycle.reviewKubernetes",
            )}
          </CertificateLink>
        );
      }
      if (certificateLifecycleActive(c) && c.expected_ephemeral_expiry) {
        return <MeantToEndLink certificate={c} />;
      }
      if (certificateLifecycleActive(c) && c.client_renewal) {
        return <span className="text-muted-foreground">{translateNow("certificates.clientRenewal.renews", { client: c.client_renewal })}</span>;
      }
      if (certificateLifecycleActive(c)) {
        return (
          <CertificateLink to={certificateReplacementPath(c)} className="text-caption font-medium text-brand-accent hover:underline">
            {c.source?.startsWith("attested:") ? translateNow("certificates.lifecycle.replaceAttested") : context.replaceLabel}
          </CertificateLink>
        );
      }
      return <span className="text-muted-foreground">—</span>;
    },
  };
}

const uuidText = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isUUID(value: string): boolean {
  return uuidText.test(value);
}

function certificateColumns(
  ownerByID: Map<string, Owner>,
  formatDate: (value?: string) => string,
  lifecycle?: DataGridColumn<Certificate>,
): Array<DataGridColumn<Certificate>> {
  const base: Array<DataGridColumn<Certificate>> = [
    {
      id: "subject",
      header: "Subject",
      sortable: true,
      className: "min-w-64 align-middle",
      cell: (c) => (
        <>
          <span title={certificateDisplayName(c)} className="block max-w-80 truncate font-medium">
            {c.subject.trim() ? subjectName(c.subject.trim()) : certificateDisplayName(c)}
          </span>
          {c.ca_signed_for_outside_key && (
            <span className="block max-w-80 truncate text-caption text-muted-foreground">{translateNow("certificates.caSignedForOutsideKey")}</span>
          )}
        </>
      ),
    },
    {
      id: "issuer",
      header: "Issuer",
      hiddenByDefault: true,
      className: "min-w-52 align-middle",
      cell: (c) =>
        c.issuer ? (
          <span title={c.issuer} className="block max-w-64 truncate">
            {c.issuer}
          </span>
        ) : (
          "-"
        ),
    },
    {
      id: "profile",
      header: "Profile",
      hiddenByDefault: true,
      className: "whitespace-nowrap align-middle",
      cell: (c) => certificateProfile(c) || <span className="text-muted-foreground">-</span>,
    },
    {
      id: "protocol",
      header: "Enrolled by",
      className: "whitespace-nowrap align-middle",
      cell: (c) => certificateProtocol(c) || <span className="text-muted-foreground">-</span>,
    },
    {
      id: "team",
      header: "Team",
      className: "min-w-36 align-middle",
      cell: (c) => {
        const owner = c.owner_id ? ownerByID.get(c.owner_id) : undefined;
        const named = certificateTeamLabel(c, ownerByID) || owner?.name || "";
        // An owner ID is not a name: show it only as the fallback of a missing record.
        const label = named && named !== c.owner_id && !isUUID(named) ? named : "";
        if (!label && !c.owner_id && c.proposed_owner_id)
          return (
            <span className="text-muted-foreground">
              {translateNow("owners.proposal.name", { owner: ownerByID.get(c.proposed_owner_id)?.name ?? c.proposed_owner_id })}
            </span>
          );
        if (!label)
          return (
            <span className="text-muted-foreground">
              {translateNow(
                c.owner_id
                  ? "identities.owner.unavailable"
                  : c.expected_ephemeral_expiry
                    ? meantToEndText(c, "noStandingOwner")
                    : "certificateCockpit.owner.missing",
              )}
            </span>
          );
        return (
          <span className="grid gap-0.5">
            <span>{label}</span>
            {owner ? (
              <span className="text-xs text-muted-foreground">
                {replacedCertificate(c) ? translateNow("certificateCockpit.detail.whileInUse") : effectiveOwnershipLabel(owner)}
              </span>
            ) : null}
          </span>
        );
      },
    },
    {
      id: "algorithm",
      header: "Algorithm",
      hiddenByDefault: true,
      className: "whitespace-nowrap align-middle",
      cell: (c) => c.key_algorithm || "-",
    },
    {
      id: "expires",
      header: "Expires",
      sortable: true,
      className: "whitespace-nowrap align-middle",
      cell: (c) =>
        livesUnderSevenDays(c) ? (
          <span className="grid gap-0.5">
            <time dateTime={c.not_after} title={c.not_after}>
              {formatDateTimePolicy(c.not_after)}
            </time>
            {c.status === "active" ? <span className="text-xs text-muted-foreground">{certificateDeadline(c.not_after, Date.now(), translateNow)}</span> : null}
          </span>
        ) : (
          <time dateTime={c.not_after} title={c.not_after}>
            {formatDate(c.not_after)}
          </time>
        ),
    },
    {
      id: "expiry-band",
      header: "Needs attention",
      className: "whitespace-nowrap align-middle",
      cell: (c) =>
        c.renewal_waits ? (
          <span className="block max-w-[18rem] whitespace-normal text-xs text-risk-critical">
            {renewalWaitText(translateNow, formatDateTimePolicy, c.renewal_waits)}
          </span>
        ) : c.revocation_refusal ? (
          <StatusBadge value="failed" label={translateNow("certificates.revocation.refusedLabel")} tone="warning" />
        ) : c.revocation_pending ? (
          <StatusBadge value="pending" label={translateNow("certificates.revocation.authorityPendingLabel")} tone="warning" />
        ) : c.status === "active" && c.expected_ephemeral_expiry ? (
          <span className="text-muted-foreground">{translateNow(meantToEndText(c, "expectedExpiry"))}</span>
        ) : c.status === "active" && clientKeepsUp(c) ? (
          <span className="text-muted-foreground">{translateNow("certificates.clientRenewal.renews", { client: c.client_renewal ?? "" })}</span>
        ) : c.came_back_unowned ? (
          <span className="block max-w-[18rem] whitespace-normal text-xs text-status-warning">{translateNow("certificates.cameBack.row")}</span>
        ) : c.status === "active" ? (
          // The server decides what needs a person; the days alone would mark every certificate that lives a short while.
          <StatusBadge vocabulary="expiry" {...expiryBadgeFor(c.needs_action, c.not_before, c.not_after)} />
        ) : (
          <StatusBadge vocabulary="certificate" value={c.status} />
        ),
    },
    {
      id: "status",
      header: "Status",
      hiddenByDefault: true,
      className: "whitespace-nowrap align-middle",
      cell: (c) => (
        <div className="grid gap-1">
          {c.revocation_refusal ? (
            <StatusBadge value="failed" label={translateNow("certificates.revocation.refusedLabel")} tone="warning" />
          ) : c.revocation_pending ? (
            <StatusBadge value="pending" label={translateNow("certificates.revocation.authorityPendingLabel")} tone="warning" />
          ) : (
            <StatusBadge vocabulary="certificate" value={c.status} />
          )}
          {c.status === "revoked" && c.revocation_reason && <span className="text-xs text-muted-foreground">{c.revocation_reason}</span>}
        </div>
      ),
    },
  ];
  return lifecycle ? [...base, lifecycle] : base;
}

// A certificate that is meant to end came from the just-in-time workflow, or a workload or a
// brokered agent got it by proving itself, and gets the next one the same way.
function fromWorkload(certificate: Certificate): boolean {
  return /^(attested|broker)/.test(certificate.enrollment_protocol || certificate.source || "");
}

function meantToEndText<T extends "noStandingOwner" | "expectedExpiry">(certificate: Certificate, text: T) {
  return fromWorkload(certificate) ? (`certificates.workload.${text}` as const) : (`certificates.jit.${text}` as const);
}

function MeantToEndLink({ certificate }: { certificate: Certificate }) {
  const workload = fromWorkload(certificate);
  return (
    <CertificateLink
      to={workload ? "/workloads" : "/workloads#ephemeral-credential-heading"}
      className="text-caption font-medium text-brand-accent hover:underline"
    >
      {translateNow(workload ? "certificates.workload.next" : "certificates.jit.requestNew")}
    </CertificateLink>
  );
}

// clientKeepsUp is the server's answer for a certificate that its own client renews: the client is
// not late, so the end of the certificate is no work yet.
function clientKeepsUp(certificate: Certificate): boolean {
  return Boolean(certificate.client_renewal) && certificate.needs_action === false;
}

const sevenDaysMs = 7 * 86_400_000;

function livesUnderSevenDays(certificate: Certificate): boolean {
  const start = Date.parse(certificate.not_before ?? "");
  const end = Date.parse(certificate.not_after ?? "");
  return Number.isFinite(start) && Number.isFinite(end) && end - start < sevenDaysMs;
}

function certificateRowActionLabel(certificate: Certificate): string {
  if (certificate.status !== "active") return translateNow("certificates.inventory.review");
  if (certificate.expected_ephemeral_expiry) return translateNow("certificates.inventory.view");
  if (clientKeepsUp(certificate)) return translateNow("certificates.inventory.view");
  const expiry = validityBandForDates(certificate.not_before, certificate.not_after);
  return expiry === "healthy" || expiry === "planned" ? translateNow("certificates.inventory.view") : translateNow("certificates.inventory.review");
}

function certificateFilterSummary(
  issuer: FacetFilter,
  profile: FacetFilter,
  protocol: FacetFilter,
  team: FacetFilter,
  environment: FacetFilter,
  expiry: ExpiryFilter,
): string | undefined {
  const active = [issuer, profile, protocol, team, environment, expiry].filter((value) => value !== "all").length;
  if (active === 0) return undefined;
  return active === 1
    ? translateNow("certificates.inventory.filterOne")
    : translateNow("certificates.inventory.filterMany", { count: formatNumberPolicy(active) });
}

function uniqueOptions(values: Array<string | undefined>, selected: FacetFilter): string[] {
  const set = new Set(values.map((value) => value?.trim()).filter((value): value is string => Boolean(value)));
  if (selected !== "all") set.add(selected);
  return Array.from(set).sort((left, right) => left.localeCompare(right));
}
