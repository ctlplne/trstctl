import { type ReactNode } from "react";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { Meter } from "@/components/charts";
import { SectionCard, AttentionList, AttentionRow } from "@/components/dashboard";
import { StatusBadge } from "@/components/StatusBadge";
import { connectorReceiptStatus, type StatusTone } from "@/lib/statusVocab";
import type { CertificateHealthDashboard, ConnectorDelivery, RotationRun } from "@/lib/api";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import { daysUntil as libDaysUntil } from "@/lib/expiry";
export { ValidityReadinessPanel } from "./ValidityReadinessPanel";
export { AssuranceRecordPanel } from "./AssuranceRecordPanel";

// Display-only day count (rounds up); never use it to decide a bucket, see @/lib/expiry.
export function daysUntil(notAfter?: string): number {
  return libDaysUntil(notAfter, Date.now()) ?? Infinity;
}

export function ReadinessPanel({
  renewal,
  actions,
}: {
  /** The server's counts of all active certificates. */
  renewal?: CertificateHealthDashboard["renewal"];
  /** Optional header action — the global home passes a link into the
   * Certificates renewal-readiness tab (C-D1: numbers are doors). */
  actions?: ReactNode;
}) {
  const { t, formatNumber } = useTranslation();
  const { automatic: auto, manual, manual_expiring_47d: manualAtRisk } = renewal ?? { automatic: 0, manual: 0, manual_expiring_47d: 0, needs_action: 0 };
  const client = renewal?.client_renewed ?? 0;
  const all = auto + client + manual;
  const share = all ? Math.round((auto / all) * 100) : 0;
  // 100% only when nothing is left to renew by hand or by a client.
  const pct = manual + client > 0 ? Math.min(share, 99) : share;
  return (
    <SectionCard title={translateNow("source.47.day.renewal.readiness.971543ca36")} description="short-lived certificates require automation" actions={actions}>
      <div className="flex items-baseline gap-2">
        <span className="text-[2.25rem] font-semibold leading-none tabular-nums">{renewal ? <>{pct}%</> : "—"}</span>
        <span className="text-body text-muted-foreground">{t("certificates.readiness.trstctlRenews")}</span>
      </div>
      <p className="mt-1 text-caption text-status-warning">
        {renewal ? formatNumber(manualAtRisk) : "—"} {translateNow("source.manual.certs.expiring.within.47.days.e57062b5bf")}
      </p>
      <Meter
        className="mt-3"
        ariaLabel="Auto-renew vs manual"
        segments={[
          { value: auto, tone: "success", label: translateNow("source.auto.929260ad9b") },
          { value: client, tone: "info", label: translateNow("certificates.readiness.client") },
          { value: manual, tone: "warning", label: translateNow("source.manual.36bde66f28") },
        ]}
      />
      <p className="mt-2 text-caption text-muted-foreground">{t("certificates.readiness.countedAs")}</p>
      <div className="mt-2 flex justify-between text-caption text-muted-foreground">
        <span>{translateNow("certificates.readiness.current")}</span>
        <span>{translateNow("certificates.readiness.200DayModel")}</span>
        <span>{translateNow("certificates.readiness.100DayModel")}</span>
        <span>{translateNow("certificates.readiness.47DayTarget")}</span>
      </div>
    </SectionCard>
  );
}

function runTone(status: RotationRun["status"]): StatusTone {
  if (status === "succeeded") return "success";
  if (status === "failed") return "critical";
  if (status === "waiting") return "warning";
  return "info";
}

export function DeploymentReceipts({ deliveries, serverCut = false }: { deliveries: ConnectorDelivery[]; serverCut?: boolean }) {
  const more = useShowMore(deliveries, 8);
  const recent = more.visible;
  return (
    <SectionCard title={translateNow("source.recent.deployments.df97a4e11f")} description="last-mile connector delivery receipts">
      {recent.length === 0 ? (
        <p className="text-caption text-muted-foreground">{translateNow("source.no.deployment.receipts.yet.439880ad78")}</p>
      ) : (
        <AttentionList ariaLabel="Connector delivery receipts">
          {recent.map((receipt, index) => (
            <AttentionRow key={receipt.id} {...more.itemProps(index)}>
              <span className="flex-1 truncate">
                {receipt.connector} <span className="text-muted-foreground">→ {receipt.target || receipt.destination}</span>
              </span>
              <StatusBadge value={connectorReceiptStatus(receipt)} vocabulary="delivery" />
              {receipt.rollback_ref ? (
                <span className="w-44 truncate text-caption text-muted-foreground">
                  {translateNow("source.rollback.c48b9dea6f")} {receipt.rollback_ref}
                </span>
              ) : null}
            </AttentionRow>
          ))}
        </AttentionList>
      )}
      <ShowMore state={more} capped={serverCut} />
    </SectionCard>
  );
}

export function RenewalHistory({
  runs,
  externalController = false,
  nativeController = false,
  quiet = false,
}: {
  runs: RotationRun[];
  externalController?: boolean;
  nativeController?: boolean;
  /** The page already says how this certificate renews, so an empty history needs no sentence. */
  quiet?: boolean;
}) {
  if (runs.length === 0 && quiet) return null;
  if (runs.length === 0) {
    return (
      <p className="text-caption text-muted-foreground">
        {translateNow(
          nativeController
            ? "certificates.kubernetes.noTrstctlRotationNative"
            : externalController
              ? "certificates.kubernetes.noTrstctlRotation"
              : "source.no.renewal.history.for.this.certificate.ye.d731b9489d",
        )}
      </p>
    );
  }
  return (
    <AttentionList ariaLabel="Renewal history">
      {runs.map((renewal) => (
        <AttentionRow key={renewal.id}>
          <StatusBadge value={renewal.status} label={renewal.status} tone={runTone(renewal.status)} />
          <span className="flex-1 truncate text-caption text-muted-foreground">
            {renewal.trigger}
            {renewal.reason ? translateNow("source.value1.d610afc356", { value1: renewal.reason }) : ""}
          </span>
          <span className="w-44 truncate text-caption text-muted-foreground">{renewal.completed_at ?? renewal.created_at}</span>
        </AttentionRow>
      ))}
    </AttentionList>
  );
}
