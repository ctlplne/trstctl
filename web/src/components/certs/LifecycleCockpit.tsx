import { useFailedInstallations } from "@/lib/useFailedInstallations";
import { onlyTrstctlCertificates } from "@/lib/kubernetesProvenance";
import { useAuth } from "@/auth/AuthProvider";
import { hasAnyPermission, hasPermission } from "@/lib/access";
import { permissionAnyForPath } from "@/lib/navigation";
import { inactiveExpiryReminder } from "@/lib/notificationAttention";
import { useLifecycleAccess } from "@/lib/useLifecycleAccess";
import { connectorReceiptStatus } from "@/lib/statusVocab";
import { useApiQuery } from "@/lib/query";
import { api } from "@/lib/api";
import { backendLabels, backendReviewPath, backendReviewLabel, liveBackendReview } from "@/lib/backendReview";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, BellRing, CheckCircle2 } from "lucide-react";
import { StackedTimeBarChart, TimeBarChart, type StackedTimeBarDatum, type TimeBarDatum } from "@/components/charts";
import { arrivalBinIndex, daysUntil, expiresWithinDays } from "@/lib/expiry";
import { Button } from "@/components/ui/button";
import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import type {
  Certificate,
  CertificateHealthDashboard,
  ConnectorDelivery,
  Identity,
  Notification,
  NotificationChannel,
  NotificationRoutingPolicy,
  Owner,
  RotationRun,
} from "@/lib/api";
import { useTranslation } from "@/i18n/I18nProvider";
import { renewalWaitText } from "./renewalWaits";
import type { Locale, MessageKey } from "@/i18n/messages";
import { calendarDays, formatDayRange } from "@/i18n/format";
import {
  certificateDeadline,
  certificateDisplayName,
  certificateReplacementPath,
  certificateIdentity,
  certificateCanRenew,
  certificateLifecycleActive,
  certificateIdentityPath,
} from "@/lib/certificatePresentation";

const initialActionLimit = 10;

type Evidence<T> = T[] | null;

export interface LifecycleCockpitProps {
  /** The rows that the inventory table has loaded. */
  certificates: Certificate[];
  /** Those of the whole inventory that a person has to look at, as the server lists them;
   * null or absent while that is not known. */
  attention?: Evidence<Certificate>;
  health: CertificateHealthDashboard;
  healthRefreshing?: boolean;
  healthUnavailable?: boolean;
  onExpiryBoundary?: () => void;
  owners: Evidence<Owner>;
  identities: Evidence<Identity>;
  rotationRuns: Evidence<RotationRun>;
  deliveries: Evidence<ConnectorDelivery>;
  /** The runs and deliveries were not all read, so the chart counts a part of them. */
  outcomesCut?: boolean;
  notifications: Evidence<Notification>;
  channels: Evidence<NotificationChannel>;
  routingPolicies: Evidence<NotificationRoutingPolicy>;
}

type AutomationState =
  | "failed"
  | "delayed"
  | "running"
  | "rotated"
  | "managed-unverified"
  | "external-controller"
  | "native-controller"
  | "client-renewed"
  | "manual"
  | "unknown";

type ActionRow = {
  certificate: Certificate;
  commonName: string;
  environment: string;
  deadline: string;
  rotation?: RotationRun;
  automationLabel: string;
  ownerLabel: string;
  ownerGap: boolean;
  reason: string;
  actionLabel: string;
  actionTo: string;
  priority: number;
};

function certificateRecord(certificate: Certificate): Record<string, unknown> {
  return certificate as unknown as Record<string, unknown>;
}

function attributes(certificate: Certificate): Record<string, unknown> {
  const value = certificateRecord(certificate).attributes;
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function firstText(certificate: Certificate, keys: string[]): string {
  const record = certificateRecord(certificate);
  const attrs = attributes(certificate);
  for (const key of keys) {
    const value = record[key] ?? attrs[key];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

function commonName(subject: string): string {
  const match = subject.match(/(?:^|,)\s*CN=([^,]+)/i);
  return (match?.[1] ?? subject).trim();
}

function environmentFor(certificate: Certificate, owner: Owner | undefined): string {
  const explicit = firstText(certificate, ["environment", "env"]);
  if (explicit) return explicit;
  const location = certificate.deployment_location?.toLowerCase() ?? "";
  for (const candidate of ["production", "prod", "staging", "stage", "development", "dev"]) {
    if (new RegExp(`(^|[^a-z])${candidate}([^a-z]|$)`).test(location)) return candidate;
  }
  if (owner?.environment?.trim()) return owner.environment.trim();
  return "Not recorded";
}

function ownerIsReachable(owner: Owner | undefined): boolean {
  return Boolean(owner && (owner.email?.trim() || owner.escalation_chain.some((entry) => entry.trim())));
}

function latestByTime<T>(items: T[], time: (item: T) => string | undefined): T | undefined {
  return items.reduce<T | undefined>((latest, item) => {
    if (!latest) return item;
    return new Date(time(item) ?? 0).getTime() > new Date(time(latest) ?? 0).getTime() ? item : latest;
  }, undefined);
}

function matchingRun(certificate: Certificate, identity: Identity | undefined, runs: RotationRun[]): RotationRun | undefined {
  return latestByTime(
    runs.filter(
      (run) =>
        (identity && run.identity_id === identity.id) ||
        run.predecessor_fingerprint === certificate.fingerprint ||
        run.successor_fingerprint === certificate.fingerprint,
    ),
    (run) => run.updated_at || run.created_at,
  );
}

function matchingDelivery(certificate: Certificate, identity: Identity | undefined, deliveries: ConnectorDelivery[]): ConnectorDelivery | undefined {
  return latestByTime(
    deliveries.filter(
      (delivery) =>
        delivery.fingerprint === certificate.fingerprint ||
        (identity && delivery.identity_id === identity.id) ||
        Boolean(certificate.deployment_location && delivery.destination === certificate.deployment_location),
    ),
    (delivery) => delivery.updated_at || delivery.created_at,
  );
}

function deliveryIssue(delivery: ConnectorDelivery | undefined, now: number): "failed" | "unverified" | "delayed" | null {
  if (!delivery) return null;
  if (["failed", "verify_failed", "rollback_failed", "rollback_refused"].includes(connectorReceiptStatus(delivery))) return "failed";
  if (delivery.status === "delivered") return "unverified";
  if (["queued", "rollback_queued", "dry_run_queued"].includes(delivery.status)) {
    const queuedAt = new Date(delivery.created_at).getTime();
    if (Number.isFinite(queuedAt) && now - queuedAt > 15 * 60_000) return "delayed";
  }
  return null;
}

function automationState(
  certificate: Certificate,
  identity: Identity | undefined,
  run: RotationRun | undefined,
  evidenceObserved: boolean,
  now: number,
): AutomationState {
  if (!evidenceObserved) return "unknown";
  if (run?.status === "failed") return "failed";
  if (run?.status === "running") {
    const lastUpdate = new Date(run.updated_at || run.created_at).getTime();
    if (Number.isFinite(lastUpdate) && now - lastUpdate > 30 * 60_000) return "delayed";
    return "running";
  }
  if (
    run?.status === "succeeded" &&
    identity &&
    run.identity_id === identity.id &&
    run.tenant_id === certificate.tenant_id &&
    (!identity.tenant_id || identity.tenant_id === run.tenant_id) &&
    run.successor_fingerprint === certificate.fingerprint
  )
    return "rotated";
  if (identity) return "managed-unverified";
  if (certificate.identity_ids?.length) return "unknown";
  if (certificate.kubernetes_provenance?.length)
    return onlyTrstctlCertificates(certificate.kubernetes_provenance) ? "native-controller" : "external-controller";
  if (certificate.client_renewal) return "client-renewed";
  return "manual";
}

// A revoked certificate and a discovery baseline superseded by the managed
// certificate now verified at its listener (DP2-030) are no longer live work.
function isLiveCertificate(certificate: Certificate): boolean {
  return certificateLifecycleActive(certificate);
}

function workArrivalData(certificates: Certificate[], now: number, labelForRange: (start: number, end: number) => string): TimeBarDatum[] {
  const data = Array.from({ length: 6 }, (_, index) => ({ label: labelForRange(index * 15, index * 15 + 14), value: 0, tone: "warning" as const }));
  for (const certificate of certificates) {
    if (!isLiveCertificate(certificate) || certificate.expected_ephemeral_expiry) continue;
    // Bin by exact remaining time, half-open like the served expiring_Nd counts: a
    // certificate in its 30th day is "≤30d" and in the 15–29 bin, never counted
    // again under 30–44 (DP2-012). The rounded-up day count is for display only.
    const index = arrivalBinIndex(certificate.not_after, now);
    if (index === null) continue;
    data[index]!.value += 1;
  }
  return data;
}

/** Six bars of seven calendar days each. The last bar ends with today, so that
 * today's results stand in it; each label names the days it covers. */
export function outcomeData(
  runs: RotationRun[],
  deliveries: ConnectorDelivery[],
  locale: Locale,
  timeZone: string,
  succeededLabel: string,
  failedLabel: string,
  now: number,
  failedInstallationsAt: string[] = [],
): StackedTimeBarDatum[] {
  const dayNumber = calendarDays(timeZone);
  const today = dayNumber(now);
  const buckets = Array.from({ length: 6 }, (_, index) => {
    const lastDay = today - (5 - index) * 7;
    return {
      label: formatDayRange(lastDay - 6, lastDay, locale),
      success: 0,
      failure: 0,
    };
  });
  const add = (when: string | undefined, succeeded: boolean) => {
    const time = new Date(when ?? 0).getTime();
    // A moment a little ahead of this browser's clock still belongs to today.
    if (!Number.isFinite(time)) return;
    const daysAgo = Math.max(0, today - dayNumber(time));
    const index = buckets.length - 1 - Math.floor(daysAgo / 7);
    if (index < 0) return;
    if (succeeded) buckets[index]!.success += 1;
    else buckets[index]!.failure += 1;
  };
  for (const at of failedInstallationsAt) add(at, false);
  for (const run of runs) {
    if (run.status !== "succeeded" && run.status !== "failed") continue;
    add(run.completed_at || run.updated_at || run.created_at, run.status === "succeeded");
  }
  for (const delivery of deliveries) {
    if (["queued", "rollback_queued", "dry_run_queued", "dry_run_planned"].includes(delivery.status)) continue;
    const succeeded = ["delivered", "verified", "config_validated", "rollback_recorded", "rolled_back", "test_succeeded"].includes(
      connectorReceiptStatus(delivery),
    );
    add(delivery.updated_at || delivery.created_at, succeeded);
  }
  return buckets.map((bucket) => ({
    label: bucket.label,
    segments: [
      { label: succeededLabel, value: bucket.success, tone: "success" as const },
      { label: failedLabel, value: bucket.failure, tone: "critical" as const },
    ],
  }));
}

/** Says who renews what: what trstctl renews, and what a device or client has to renew. */
function renewalSentence(
  t: (id: MessageKey, values?: Record<string, string>) => string,
  formatNumber: (value: number) => string,
  renewal: CertificateHealthDashboard["renewal"] | undefined,
): string {
  const automatic = renewal?.automatic ?? 0;
  const client = renewal?.client_renewed ?? 0;
  const first = automatic > 0 ? t("certificateCockpit.answer.allClear", { count: formatNumber(automatic) }) : t("certificateCockpit.answer.allClearNone");
  return client > 0 ? `${first} ${t("certificateCockpit.answer.clientRenewed", { count: formatNumber(client) })}` : first;
}

/** This cockpit composes tenant-scoped read models. It never
 * guesses that a provider delivery reached a human, or treats a configured
 * job as proof that renewal and deployment actually succeeded. */
export function LifecycleCockpit(props: LifecycleCockpitProps) {
  const { transitionReason } = useLifecycleAccess();
  const { user } = useAuth();
  const canVisit = (path: string) => hasAnyPermission(user, permissionAnyForPath(path));
  const { t, locale, timeZone, formatDateTime, formatNumber } = useTranslation();
  const installations = useFailedInstallations();
  const { certificates, onExpiryBoundary } = props;
  const [now, setNow] = useState(Date.now);
  const [showAllActions, setShowAllActions] = useState(false);
  const priorClock = useRef(now);
  useEffect(() => {
    // One observed clock drives every deadline. An open page must notice a
    // minute-lived certificate expiring without relying on another API render.
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    const previous = priorClock.current;
    priorClock.current = now;
    // This clock is only a reason to refresh server evidence. It does not
    // calculate an estate-wide count from the partial inventory page.
    if (document.visibilityState === "hidden") return;
    const crossedBoundary = certificates.some((certificate) => {
      if (certificate.status === "not_yet_valid") {
        const starts = Date.parse(certificate.not_before ?? "");
        if (starts > previous && starts <= now) return true;
      }
      const expires = Date.parse(certificate.not_after ?? "");
      return certificate.status === "active" && !certificate.expected_ephemeral_expiry && expires > previous && expires <= now;
    });
    if (crossedBoundary) onExpiryBoundary?.();
  }, [now, certificates, onExpiryBoundary]);
  const owners = props.owners ?? [];
  const identities = props.identities ?? [];
  const runs = props.rotationRuns ?? [];
  const deliveries = props.deliveries ?? [];
  const ownerByID = new Map(owners.map((owner) => [owner.id, owner]));
  const evidenceObserved = props.identities !== null && props.rotationRuns !== null;
  const deliveriesObserved = props.identities !== null && props.deliveries !== null;
  const attentionIDs = new Set((props.attention ?? []).map((certificate) => certificate.id));
  const candidates = [...(props.attention ?? []), ...props.certificates.filter((certificate) => !attentionIDs.has(certificate.id))];
  const liveCertificates = candidates.filter(isLiveCertificate);
  const certificateFingerprints = new Set(candidates.map((certificate) => certificate.fingerprint));
  const certificateIdentityIDs = new Set(
    candidates.map((certificate) => certificateIdentity(certificate, identities)?.id).filter((identityID): identityID is string => Boolean(identityID)),
  );
  const certificateDestinations = new Set(
    candidates.map((certificate) => certificate.deployment_location).filter((destination): destination is string => Boolean(destination)),
  );
  const scopedRuns = runs.filter(
    (run) =>
      certificateIdentityIDs.has(run.identity_id) ||
      Boolean(run.predecessor_fingerprint && certificateFingerprints.has(run.predecessor_fingerprint)) ||
      Boolean(run.successor_fingerprint && certificateFingerprints.has(run.successor_fingerprint)),
  );
  const scopedDeliveries = deliveries.filter(
    (delivery) =>
      Boolean(delivery.identity_id && certificateIdentityIDs.has(delivery.identity_id)) ||
      Boolean(delivery.fingerprint && certificateFingerprints.has(delivery.fingerprint)) ||
      Boolean(delivery.destination && certificateDestinations.has(delivery.destination)),
  );

  const allActionRows = candidates
    .map((certificate): ActionRow | null => {
      if (!isLiveCertificate(certificate) || certificate.expected_ephemeral_expiry) return null;
      const days = daysUntil(certificate.not_after, now);
      const identity = certificateIdentity(certificate, identities);
      const run = matchingRun(certificate, identity, scopedRuns);
      const delivery = matchingDelivery(certificate, identity, scopedDeliveries);
      const automation = automationState(certificate, identity, run, evidenceObserved, now);
      const owner = certificate.owner_id ? ownerByID.get(certificate.owner_id) : undefined;
      const hasOwner = Boolean(certificate.owner_id);
      const ownerObserved = props.owners !== null;
      const reachable = ownerIsReachable(owner);
      const renewalFailure = run?.status === "failed";
      const deploymentIssueState = deliveryIssue(delivery, now);
      const deploymentFailure = deploymentIssueState !== null;
      // The future-only chart window ends at expiry. A reachable contact
      // does not retire the leaf or prove that a replacement was deployed.
      const expired = certificate.status === "expired" || (days !== null && days < 0);
      const urgentExpiry = expired || expiresWithinDays(certificate.not_after, now, 30);
      // The server knows which certificates renew by themselves. Of the others on this page,
      // only one with a failure that the list of recent runs shows needs a person.
      if (props.attention) {
        if (!attentionIDs.has(certificate.id) && !certificate.renewal_waits && !renewalFailure && !deploymentFailure) return null;
      } else if (!urgentExpiry && !certificate.renewal_waits && !renewalFailure && !deploymentFailure && hasOwner && (!ownerObserved || reachable)) return null;

      const deadline = certificateDeadline(certificate.not_after, now, t);

      const reasons: string[] = [];
      // The server lists a certificate that its own client renews only when that client did not ask for a new one.
      if (attentionIDs.has(certificate.id) && certificate.client_renewal) reasons.push(t("certificateCockpit.reason.clientNotRenewed"));
      if (expired) reasons.push(t("certificateCockpit.reason.expired"));
      else if (expiresWithinDays(certificate.not_after, now, 7)) reasons.push(t("certificateCockpit.reason.sevenDays"));
      else if (expiresWithinDays(certificate.not_after, now, 30)) reasons.push(t("certificateCockpit.reason.thirtyDays"));
      if (certificate.renewal_waits) reasons.push(renewalWaitText(t, formatDateTime, certificate.renewal_waits));
      if (renewalFailure) reasons.push(t("certificateCockpit.reason.renewalFailed"));
      if (deploymentIssueState === "failed")
        reasons.push(
          t(
            delivery && connectorReceiptStatus(delivery) === "verify_failed"
              ? "certificateCockpit.reason.verificationFailed"
              : "certificateCockpit.reason.deploymentFailed",
          ),
        );
      if (deploymentIssueState === "unverified") reasons.push(t("certificateCockpit.reason.deploymentUnverified"));
      if (deploymentIssueState === "delayed") reasons.push(t("certificateCockpit.reason.deploymentDelayed"));
      if (automation === "delayed") reasons.push(t("certificateCockpit.reason.renewalDelayed"));
      if (automation === "managed-unverified") reasons.push(t("certificateCockpit.reason.renewalUnverified"));
      if (!hasOwner) reasons.push(t("certificateCockpit.reason.ownerMissing"));
      else if (ownerObserved && !reachable) reasons.push(t("certificateCockpit.reason.ownerUnreachable"));

      let actionLabel = t("certificateCockpit.action.review");
      let actionTo = `/certificates?certificate=${encodeURIComponent(certificate.id)}`;
      if (!hasOwner) {
        actionLabel = t(hasPermission(user, "owners:write") ? "owners.design.assign" : "certificates.ingest.reviewOwner");
        actionTo = `/owners?status=orphaned&certificate=${encodeURIComponent(certificate.id)}`;
      } else if (renewalFailure && identity) {
        actionLabel = t(transitionReason ? "certificates.lifecycle.reviewIdentity" : "certificateCockpit.action.retryRenewal");
        actionTo = `/identities?identity=${encodeURIComponent(identity.id)}`;
      } else if (automation === "delayed" && identity) {
        actionLabel = t("certificateCockpit.action.reviewRenewal");
        actionTo = `/identities?identity=${encodeURIComponent(identity.id)}`;
      } else if (deploymentFailure) {
        actionLabel = t("certificateCockpit.action.repairDeployment");
        actionTo = "/connectors?status=failed";
      } else if (certificate.client_renewal && !identity) {
        actionLabel = t("certificateCockpit.action.review");
      } else if (identity) {
        actionLabel = t(
          !transitionReason && certificateCanRenew(certificate, identity) ? "certificateCockpit.action.renew" : "certificates.lifecycle.reviewIdentity",
        );
        actionTo = `/identities?identity=${encodeURIComponent(identity.id)}`;
      } else if (certificate.identity_ids?.length) {
        actionLabel = t("certificates.lifecycle.reviewIdentity");
        actionTo = certificateIdentityPath(certificate);
      } else if (certificate.kubernetes_provenance?.length) {
        actionLabel = t(
          onlyTrstctlCertificates(certificate.kubernetes_provenance)
            ? "certificates.lifecycle.reviewKubernetesNative"
            : "certificates.lifecycle.reviewKubernetes",
        );
        actionTo = `/workloads?kubernetes_request=${encodeURIComponent(certificate.kubernetes_provenance[0]!.request_uid)}`;
      } else {
        actionLabel = t(certificate.source?.startsWith("attested:") ? "certificates.lifecycle.replaceAttested" : "certificateCockpit.action.replace");
        actionTo = certificateReplacementPath(certificate);
      }

      if (!canVisit(actionTo)) {
        actionLabel = t("certificateCockpit.action.review");
        actionTo = `/certificates?fingerprint=${encodeURIComponent(certificate.fingerprint)}`;
      }

      return {
        certificate,
        commonName: certificate.subject.trim() ? commonName(certificate.subject) : certificateDisplayName(certificate),
        environment: environmentFor(certificate, owner),
        deadline,
        rotation: automation === "rotated" && !deploymentFailure ? run : undefined,
        automationLabel: certificate.renewal_waits
          ? t("certificateCockpit.automation.waiting")
          : automation === "client-renewed"
            ? t("certificates.clientRenewal.renews", { client: certificate.client_renewal ?? "" })
            : automation === "rotated"
              ? t("certificateCockpit.automation.managed-unverified")
              : t(`certificateCockpit.automation.${automation}` as MessageKey),
        ownerLabel: !hasOwner
          ? t("certificateCockpit.owner.missing")
          : owner
            ? reachable
              ? owner.name
              : t("certificateCockpit.owner.unreachable", { name: owner.name })
            : ownerObserved
              ? t("certificateCockpit.owner.unresolved")
              : t("certificateCockpit.owner.unchecked"),
        ownerGap: !hasOwner || (ownerObserved && !reachable),
        reason: reasons.join(" · ") || t("certificateCockpit.reason.review"),
        actionLabel,
        actionTo,
        priority: (expired ? 100 : 0) + (renewalFailure ? 80 : 0) + (deploymentFailure ? 60 : 0) + (!hasOwner ? 40 : 0) + Math.max(0, 30 - (days ?? 30)),
      };
    })
    .filter((row): row is ActionRow => row !== null)
    .sort((left, right) => right.priority - left.priority);

  const actionRows = showAllActions ? allActionRows : allActionRows.slice(0, initialActionLimit);
  const ownerGaps = props.health.without_owner ?? allActionRows.filter((row) => row.ownerGap).length;
  // The queue holds at most one page; the count covers the inventory.
  const queued = allActionRows.filter((row) => attentionIDs.has(row.certificate.id)).length;
  const attentionCount = Math.max(props.attention ? (props.health.renewal?.needs_action ?? 0) : 0, queued) + allActionRows.length - queued;
  const renewalFailures = scopedRuns.filter((run) => run.status === "failed").length;
  // The chart keeps historical attempts, but the alert is a current repair
  // queue. A verified retry or successor must clear a prior failed/delivered
  // receipt for the same tenant-scoped identity and exact connector target.
  const liveFingerprints = new Set(liveCertificates.map((certificate) => certificate.fingerprint));
  const liveIdentityIDs = new Set(
    liveCertificates.map((certificate) => certificateIdentity(certificate, identities)?.id).filter((id): id is string => Boolean(id)),
  );
  const liveDestinations = new Set(
    liveCertificates.map((certificate) => certificate.deployment_location).filter((location): location is string => Boolean(location)),
  );
  const latestDeliveryByTarget = new Map<string, ConnectorDelivery>();
  for (const delivery of scopedDeliveries) {
    if (
      !(
        (delivery.identity_id && liveIdentityIDs.has(delivery.identity_id)) ||
        (delivery.fingerprint && liveFingerprints.has(delivery.fingerprint)) ||
        (delivery.destination && liveDestinations.has(delivery.destination))
      )
    )
      continue;
    const key = [delivery.identity_id || delivery.fingerprint, delivery.connector, delivery.target, delivery.destination].join("\u0000");
    const previous = latestDeliveryByTarget.get(key);
    if (!previous || Date.parse(delivery.updated_at || delivery.created_at) > Date.parse(previous.updated_at || previous.created_at)) {
      latestDeliveryByTarget.set(key, delivery);
    }
  }
  // A failed installation has no certificate to scope it by: it counts as the server lists it.
  const uninstalled = new Set(installations.map((site) => site.identity_id));
  const deploymentIssues = [...latestDeliveryByTarget.values()]
    .filter((delivery) => !uninstalled.has(delivery.identity_id ?? ""))
    .map((delivery) => deliveryIssue(delivery, now))
    .filter((issue): issue is NonNullable<ReturnType<typeof deliveryIssue>> => issue !== null)
    .concat(installations.map(() => "failed" as const));
  const deploymentFailures = deploymentIssues.length;
  const onlyExplicitDeploymentFailures = deploymentIssues.length > 0 && deploymentIssues.every((issue) => issue === "failed");
  const arrivalRange = (start: number, end: number) => t("certificateCockpit.arrival.range", { start: String(start), end: String(end) });
  const arrival = props.health.expiring_by_15_days
    ? props.health.expiring_by_15_days.map((value, index) => ({ label: arrivalRange(index * 15, index * 15 + 14), value, tone: "warning" as const }))
    : workArrivalData(props.certificates, now, arrivalRange);
  const outcomes = outcomeData(
    scopedRuns,
    scopedDeliveries.filter((delivery) => !uninstalled.has(delivery.identity_id ?? "")),
    locale,
    timeZone,
    t("audit.design.result.succeeded"),
    t("audit.design.result.failed"),
    now,
    installations.map((site) => site.at),
  );
  const deadUrgent = (props.notifications ?? []).filter(
    (notification) =>
      notification.status === "dead" &&
      !inactiveExpiryReminder(notification) &&
      allActionRows.some((row) => row.certificate.id === notification.certificate_id),
  ).length;
  const readyChannels = (props.channels ?? []).filter((channel) => channel.configured && channel.enabled).length;
  const policyCount = props.routingPolicies?.length ?? 0;
  const routingObserved = props.notifications !== null && props.channels !== null && props.routingPolicies !== null;
  const routingReady = routingObserved && readyChannels > 0 && policyCount > 0;

  return (
    <section aria-labelledby="certificate-cockpit-heading" className="mb-6 min-w-0 max-w-full space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-4">
        <div>
          <h2 id="certificate-cockpit-heading" className="text-title font-semibold">
            {t("certificateCockpit.title")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
            {attentionCount === 1
              ? t("certificateCockpit.answer.single")
              : attentionCount > 1
                ? t("certificateCockpit.answer.attention", { count: formatNumber(attentionCount) })
                : props.attention
                  ? renewalSentence(t, formatNumber, props.health.renewal)
                  : t("certificateCockpit.answer.clear")}
          </p>
          {actionRows.some(({ certificate }) => expiresWithinDays(certificate.not_after, now, 30) && !expiresWithinDays(certificate.not_after, now, 7)) && (
            <p className="mt-1 max-w-3xl text-caption text-muted-foreground">{t("certificateCockpit.answer.renewalWindow")}</p>
          )}
        </div>
        <Link to={actionRows[0]?.actionTo ?? "/certificates"} className="text-sm font-semibold text-brand-accent hover:underline">
          {actionRows[0]?.actionLabel ?? t("certificateCockpit.action.reviewInventory")}
        </Link>
      </div>

      <section aria-label={t("certificateCockpit.metrics.label")}>
        <p className="mb-2 text-caption text-muted-foreground" role="status">
          {props.healthUnavailable
            ? t("certificateCockpit.snapshot.unavailable")
            : props.healthRefreshing
              ? t("certificateCockpit.snapshot.refreshing")
              : t("certificateCockpit.snapshot.observed", { time: formatDateTime(props.health.generated_at) })}
        </p>
        <ul
          className={`grid gap-px overflow-hidden rounded-card border border-border bg-border sm:grid-cols-3 ${canVisit("/ca-hierarchy") ? "xl:grid-cols-7" : "xl:grid-cols-6"}`}
        >
          <MetricLink
            to="/certificates?expiry=expired"
            label={t("source.expired.424a2551d3")}
            value={props.healthUnavailable ? t("source.not.checked.d3tri00006") : props.health.summary.expired}
            metric="expired"
            urgent
          />
          <MetricLink
            to="/certificates?expiry=7d"
            label={t("moduleKpi.certificates.expiring7d")}
            value={props.healthUnavailable ? t("source.not.checked.d3tri00006") : props.health.summary.expiring_7d}
            metric="expiring-7d"
            note={props.healthUnavailable ? undefined : renewingNote(t, props.health.summary.expiring_7d_renewing ?? 0, props.health.summary.expiring_7d)}
            urgent={!props.healthUnavailable && props.health.summary.expiring_7d > (props.health.summary.expiring_7d_renewing ?? 0)}
          />
          <MetricLink
            to="/certificates?expiry=30d"
            label={t("moduleKpi.certificates.expiring30d")}
            value={props.healthUnavailable ? t("source.not.checked.d3tri00006") : props.health.summary.expiring_30d}
            metric="expiring-30d"
            note={props.healthUnavailable ? undefined : renewingNote(t, props.health.summary.expiring_30d_renewing ?? 0, props.health.summary.expiring_30d)}
            urgent={props.health.summary.expiring_30d > (props.health.summary.expiring_30d_renewing ?? 0)}
          />
          <MetricLink
            to="/owners?status=orphaned"
            label={t("certificateCockpit.metric.ownerGaps")}
            value={props.health.without_owner === undefined && props.owners === null ? t("source.not.checked.d3tri00006") : ownerGaps}
            metric="owner-gaps"
            urgent={ownerGaps > 0}
          />
          <MetricLink
            to="/workloads"
            label={t("certificateCockpit.metric.expectedJIT")}
            value={props.healthUnavailable ? t("source.not.checked.d3tri00006") : (props.health.summary.expected_ephemeral ?? 0)}
            metric="expected-jit"
          />
          <MetricLink
            to="/certificates?status=active"
            label={t("moduleKpi.certificates.active")}
            value={props.healthUnavailable ? t("source.not.checked.d3tri00006") : props.health.summary.active}
            metric="active"
          />
          {canVisit("/ca-hierarchy") && (
            <MetricLink to="/ca-hierarchy" label={t("moduleKpi.certificates.authorities")} value={t("moduleKpi.view")} metric="authorities" />
          )}
        </ul>
      </section>

      <div className="grid gap-3 sm:grid-cols-2">
        <EvidenceLine urgent={renewalFailures > 0} icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />}>
          {evidenceObserved
            ? t(renewalFailures === 1 ? "certificateCockpit.renewalFailure.one" : "certificateCockpit.renewalFailure.many", { count: String(renewalFailures) })
            : renewalFailures > 0
              ? t("certificateCockpit.partialRenewal", { count: String(renewalFailures) })
              : t("certificateCockpit.renewalUnchecked")}
        </EvidenceLine>
        <EvidenceLine urgent={deploymentFailures > 0} icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />}>
          {deliveriesObserved
            ? t(
                onlyExplicitDeploymentFailures
                  ? deploymentFailures === 1
                    ? "certificateCockpit.deploymentFailure.one"
                    : "certificateCockpit.deploymentFailure.many"
                  : deploymentFailures === 1
                    ? "certificateCockpit.deploymentAttention.one"
                    : "certificateCockpit.deploymentAttention.many",
                { count: String(deploymentFailures) },
              )
            : deploymentFailures > 0
              ? t("certificateCockpit.partialDeployment", { count: String(deploymentFailures) })
              : t("certificateCockpit.deliveryUnchecked")}
        </EvidenceLine>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <ChartPanel title={t("certificateCockpit.arrival.title")} help={t("certificateCockpit.arrival.help")}>
          <TimeBarChart ariaLabel={t("certificateCockpit.arrival.aria")} data={arrival} tone="warning" />
          <DataTable label={t("certificateCockpit.arrival.tableAria")} headings={[t("certificateCockpit.table.window"), t("nav.item.certificates")]}>
            {arrival.map((row) => (
              <tr key={row.label}>
                <th scope="row">{row.label}</th>
                <td>{row.value}</td>
              </tr>
            ))}
          </DataTable>
        </ChartPanel>
        <ChartPanel title={t("certificateCockpit.outcomes.title")} help={t("certificateCockpit.outcomes.help")}>
          {evidenceObserved && deliveriesObserved ? (
            <>
              {" "}
              <StackedTimeBarChart ariaLabel={t("certificateCockpit.outcomes.aria")} data={outcomes} />
              <DataTable
                label={t("certificateCockpit.outcomes.tableAria")}
                headings={[t("certificateCockpit.table.week"), t("audit.design.result.succeeded"), t("audit.design.result.failed")]}
              >
                {outcomes.map((row) => (
                  <tr key={row.label}>
                    <th scope="row">{row.label}</th>
                    <td>{row.segments[0]?.value ?? 0}</td>
                    <td>{row.segments[1]?.value ?? 0}</td>
                  </tr>
                ))}
              </DataTable>
              {props.outcomesCut && <p className="mt-2 text-caption text-muted-foreground">{t("certificateCockpit.outcomesCut")}</p>}
            </>
          ) : (
            <p className="text-sm text-muted-foreground">{t("certificateCockpit.outcomesUnchecked")}</p>
          )}
        </ChartPanel>
      </div>

      <section aria-labelledby="certificate-action-queue-heading" className="ui-panel min-w-0 max-w-full overflow-hidden">
        <div className="border-b border-border p-4">
          <h3 id="certificate-action-queue-heading" className="text-body font-semibold">
            {t("certificateCockpit.queue.title")}
          </h3>
          <p className="mt-1 text-caption text-muted-foreground">{t("certificateCockpit.queue.help")}</p>
          {allActionRows.length > initialActionLimit && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-2"
              aria-expanded={showAllActions}
              aria-controls="certificate-action-queue"
              onClick={() => setShowAllActions((shown) => !shown)}
            >
              {showAllActions
                ? t("certificateCockpit.queue.collapse", { count: String(initialActionLimit) })
                : t("certificateCockpit.queue.expand", { count: String(allActionRows.length) })}
            </Button>
          )}
        </div>
        <ScrollableTableRegion label={t("grid.scrollableColumns", { label: t("certificateCockpit.queue.title") })} className="rounded-none border-0">
          <table id="certificate-action-queue" aria-label={t("certificateCockpit.queue.title")} className="w-full min-w-272 text-left text-sm">
            <thead className="bg-muted text-caption text-muted-foreground">
              <tr>
                <th className="px-4 py-2 font-medium" scope="col">
                  {t("search.kind.certificate")}
                </th>
                <th className="px-3 py-2 font-medium" scope="col">
                  {t("owners.readiness.environment")}
                </th>
                <th className="px-3 py-2 font-medium" scope="col">
                  {t("trustOperations.deadlineLabel")}
                </th>
                <th className="px-3 py-2 font-medium" scope="col">
                  {t("certificateCockpit.queue.automation")}
                </th>
                <th className="px-3 py-2 font-medium" scope="col">
                  {t("certificateCockpit.queue.owner")}
                </th>
                <th className="px-3 py-2 font-medium" scope="col">
                  {t("certificateCockpit.queue.reason")}
                </th>
                <th className="sticky end-0 border-s border-border bg-muted px-4 py-2 font-medium" scope="col">
                  {t("pageHeader.operate")}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {actionRows.map((row) => (
                <tr key={row.certificate.id}>
                  <th scope="row" className="px-4 py-3 font-medium">
                    <span>{row.commonName}</span>
                    <code className="mt-1 block max-w-60 break-all text-xs font-normal text-muted-foreground">{"certificate/" + row.certificate.id}</code>
                  </th>
                  <td className="px-3 py-3">{row.environment}</td>
                  <td className="px-3 py-3 whitespace-nowrap">{row.deadline}</td>
                  <td className="px-3 py-3">
                    {row.rotation ? <RotationEvidence rotation={row.rotation} certificate={row.certificate} now={now} /> : row.automationLabel}
                  </td>
                  <td className="px-3 py-3">
                    {row.ownerLabel}
                    {row.ownerGap && row.certificate.owner_id && ownerByID.has(row.certificate.owner_id) && (
                      <Link
                        className="mt-1 block text-sm font-medium text-primary underline"
                        to={`/owners?owner=${encodeURIComponent(row.certificate.owner_id)}`}
                      >
                        {t("owners.expiry.repair")}
                      </Link>
                    )}
                  </td>
                  <td className="max-w-sm px-3 py-3 text-muted-foreground">{row.reason}</td>
                  <td className="sticky end-0 border-s border-border bg-card px-4 py-3">
                    <Link to={row.actionTo} className="font-semibold text-brand-accent hover:underline">
                      {row.actionLabel}
                    </Link>
                  </td>
                </tr>
              ))}
              {actionRows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-5 text-muted-foreground">
                    {t("certificateCockpit.queue.empty")}
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </ScrollableTableRegion>
      </section>

      <section aria-labelledby="certificate-alert-safety-heading" className="border-s-2 border-border ps-4">
        <div className="flex items-start gap-3">
          <BellRing className={deadUrgent > 0 || !routingReady ? "mt-0.5 h-4 w-4 text-risk-critical" : "mt-0.5 h-4 w-4 text-brand-accent"} aria-hidden="true" />
          <div>
            <h3 id="certificate-alert-safety-heading" className="text-body font-semibold">
              {t("certificateCockpit.alert.title")}
            </h3>
            <p className="mt-1 text-sm text-muted-foreground">
              {!routingObserved
                ? t("certificateCockpit.alert.unchecked")
                : routingReady
                  ? t("certificateCockpit.alert.ready", { channels: String(readyChannels), policies: String(policyCount) })
                  : t("certificateCockpit.alert.unsafe", { channels: String(readyChannels), policies: String(policyCount) })}
            </p>
            {props.notifications !== null && (
              <p className={deadUrgent > 0 ? "mt-1 text-sm text-risk-critical" : "mt-1 text-sm text-muted-foreground"}>
                {t(deadUrgent === 1 ? "certificateCockpit.alert.deadOne" : "certificateCockpit.alert.deadMany", { count: String(deadUrgent) })}
              </p>
            )}
            <p className="mt-1 text-caption text-muted-foreground">{t("certificateCockpit.alert.humanProof")}</p>
            {canVisit("/notifications") && (
              <Link
                to={deadUrgent > 0 ? "/notifications?view=failures" : "/notifications"}
                className="mt-2 inline-block text-sm font-semibold text-brand-accent hover:underline"
              >
                {t(
                  deadUrgent > 0
                    ? "certificateCockpit.alert.repair"
                    : routingObserved && !routingReady
                      ? "certificateCockpit.alert.setup"
                      : "certificateCockpit.alert.review",
                )}
              </Link>
            )}
          </div>
        </div>
      </section>
    </section>
  );
}

/** Says how much of a count by date renews by itself, so a number never reads as work that nobody has to do. */
function renewingNote(t: (key: MessageKey, values?: Record<string, string | number>) => string, renewing: number, total: number): string | undefined {
  return total > 0 ? t("certificateCockpit.metric.renewing", { count: renewing }) : undefined;
}

function MetricLink({
  label,
  metric,
  note,
  to,
  urgent = false,
  value,
}: {
  label: string;
  metric: string;
  note?: string;
  to: string;
  urgent?: boolean;
  value: number | string;
}) {
  const { user } = useAuth();
  const content = (
    <>
      {" "}
      <span className="block text-caption text-muted-foreground">{label}</span>
      <span
        data-metric={metric}
        className={
          urgent && value !== 0 ? "mt-2 block text-2xl font-semibold tabular-nums text-risk-critical" : "mt-2 block text-2xl font-semibold tabular-nums"
        }
      >
        {value}
      </span>
      {note ? <span className="mt-1 block text-caption text-muted-foreground">{note}</span> : null}
    </>
  );
  return (
    <li className="bg-background">
      {hasAnyPermission(user, permissionAnyForPath(to)) ? (
        <Link to={to} className="block min-h-24 p-3 hover:bg-muted/40">
          {content}
        </Link>
      ) : (
        <div className="min-h-24 p-3">{content}</div>
      )}
    </li>
  );
}

function EvidenceLine({ children, icon, urgent }: { children: string; icon: ReactNode; urgent: boolean }) {
  return (
    <div className="ui-panel flex items-center gap-3 p-3">
      <span className={urgent ? "text-risk-critical" : "text-brand-accent"}>{urgent ? icon : <CheckCircle2 className="h-4 w-4" aria-hidden="true" />}</span>
      <span className="text-sm font-medium">{children}</span>
    </div>
  );
}

function ChartPanel({ children, help, title }: { children: ReactNode; help: string; title: string }) {
  return (
    <section className="ui-panel p-4">
      <h3 className="text-body font-semibold">{title}</h3>
      <p className="mt-1 text-caption text-muted-foreground">{help}</p>
      <div className="mt-3">{children}</div>
    </section>
  );
}

function DataTable({ children, headings, label }: { children: ReactNode; headings: string[]; label: string }) {
  return (
    <table aria-label={label} className="sr-only">
      <thead>
        <tr>
          {headings.map((heading) => (
            <th key={heading} scope="col">
              {heading}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>{children}</tbody>
    </table>
  );
}

// A successful rotation records what was issued. Only observations from
// the currently reviewed targets can say which leaf reached every listener.
// Read only visible rotations (at most ten) with an unambiguous binding.
function RotationEvidence({ certificate, rotation, now }: { certificate: Certificate; rotation: RotationRun; now: number }) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const id = rotation.identity_id;
  const reviewPath = backendReviewPath(user, certificate);
  const result = useApiQuery(
    [
      "certificate-queue-review",
      user?.tenant_id,
      user?.subject,
      user?.permissions,
      id,
      rotation.id,
      rotation.updated_at,
      certificate.id,
      certificate.fingerprint,
    ],
    async () => {
      const view = await api.identityApplication(id);
      const check = view.backend_verification;
      if (
        view.identity.id !== id ||
        view.identity.kind !== "x509_certificate" ||
        (view.identity.tenant_id && view.identity.tenant_id !== certificate.tenant_id) ||
        view.certificate?.id !== certificate.id ||
        view.certificate.status !== "active" ||
        view.certificate.fingerprint !== certificate.fingerprint ||
        !check ||
        check.fingerprint !== (check.direction === "rollback" ? rotation.predecessor_fingerprint : certificate.fingerprint)
      )
        return null;
      return check;
    },
    { enabled: !!reviewPath, retry: false, gcTime: 0, live: { intervalMs: 30_000 } },
  );
  if (!reviewPath || result.loading || result.errorValue) return t("certificateCockpit.automation.unknown");
  const check = result.data && liveBackendReview(result.data, now);
  const behind = check?.backends.find((b) => b.state !== "verified");
  return (
    <div className="min-w-36 max-w-60 space-y-1">
      {!check || check.state === "unknown" ? (
        <div>{t("identities.backends.incomplete")}</div>
      ) : (
        <>
          <div>{t(check.state === "verified" ? "certificateCockpit.automation.verified" : backendReviewLabel(check))}</div>
          <div>{t("identities.backends.count", { verified: String(check.verified), expected: String(check.expected) })}</div>
          {behind && (
            <div className="break-words text-xs text-muted-foreground">
              <strong>{behind.name || behind.target_id}</strong>
              <div>{t(backendLabels[behind.state as keyof typeof backendLabels] ?? "identities.backends.unknown")}</div>
              {behind.checked_at && Number.isFinite(Date.parse(behind.checked_at)) && (
                <div>
                  {t("identities.backends.checked", { time: formatDateTime(behind.checked_at), agent: behind.agent || t("identities.backends.unknown") })}
                </div>
              )}
            </div>
          )}
        </>
      )}
      <Link to={reviewPath} className="text-sm font-semibold text-brand-accent hover:underline">
        {t("identities.backends.heading")}
      </Link>
    </div>
  );
}
