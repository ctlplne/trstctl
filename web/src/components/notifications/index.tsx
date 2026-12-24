import { Link } from "react-router-dom";
import { SectionCard, DashboardGrid, AttentionList, AttentionRow } from "@/components/dashboard";
import { StatTile } from "@/components/charts";
import { StatusBadge } from "@/components/StatusBadge";
import type { CredentialRisk, Certificate } from "@/lib/api";
import { certificateDisplayName } from "@/lib/certificatePresentation";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import { expiresWithinDays } from "@/lib/expiry";

export type AlertSeverity = "critical" | "high" | "warning";

export interface AlertItem {
  id: string;
  severity: AlertSeverity;
  title: string;
  detail: string;
}

type AlertRisk = Pick<CredentialRisk, "credential_id" | "subject" | "score">;
type AlertCertificate = Pick<Certificate, "id" | "subject" | "not_after">;

/** The rows below the counts. A large estate has thousands of alerts, which the linked pages list. */
const shownAlerts = 10;

const severityRank: Record<AlertSeverity, number> = { critical: 0, high: 1, warning: 2 };

function daysUntil(value?: string): number {
  if (!value) return Number.POSITIVE_INFINITY;
  return Math.ceil((new Date(value).getTime() - Date.now()) / 86_400_000);
}

/** deriveAlerts turns served read models (credential risk + certificate expiry)
 * into a single severity-ranked alert stream. */
export function deriveAlerts(risks: AlertRisk[], certs: AlertCertificate[]): AlertItem[] {
  const alerts: AlertItem[] = [];
  for (const risk of risks) {
    if (risk.score >= 90)
      alerts.push({
        id: `risk-${risk.credential_id}`,
        severity: "critical",
        title: `Critical risk: ${risk.subject}`,
        detail: `composite score ${Math.round(risk.score)}`,
      });
    else if (risk.score >= 70)
      alerts.push({
        id: `risk-${risk.credential_id}`,
        severity: "high",
        title: `High risk: ${risk.subject}`,
        detail: `composite score ${Math.round(risk.score)}`,
      });
  }
  // Severity follows the served half-open rule (DP2-012); the rounded-up day
  // count is only the wording. An already-expired certificate stays critical.
  const now = Date.now();
  for (const cert of certs) {
    const days = daysUntil(cert.not_after);
    if (days <= 0 && !expiresWithinDays(cert.not_after, now, 7))
      alerts.push({ id: `cert-${cert.id}`, severity: "critical", title: `Expired: ${certificateDisplayName(cert)}`, detail: `${-days} day(s) ago` });
    else if (expiresWithinDays(cert.not_after, now, 7))
      alerts.push({ id: `cert-${cert.id}`, severity: "critical", title: `Expiring now: ${certificateDisplayName(cert)}`, detail: `${days} day(s) to expiry` });
    else if (expiresWithinDays(cert.not_after, now, 30))
      alerts.push({ id: `cert-${cert.id}`, severity: "warning", title: `Expiring soon: ${certificateDisplayName(cert)}`, detail: `${days} day(s) to expiry` });
  }
  return alerts.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);
}

/** The rows come from the first risks and the next certificates to expire. totals counts all of them. */
export function NotificationCenter({
  risks = [],
  certs = [],
  totals,
}: {
  risks?: AlertRisk[];
  certs?: AlertCertificate[];
  totals?: Record<AlertSeverity, number>;
}) {
  const { t, formatNumber } = useTranslation();
  const alerts = deriveAlerts(risks, certs);
  const counts = totals ?? {
    critical: alerts.filter((a) => a.severity === "critical").length,
    high: alerts.filter((a) => a.severity === "high").length,
    warning: alerts.filter((a) => a.severity === "warning").length,
  };
  const total = counts.critical + counts.high + counts.warning;
  return (
    <SectionCard
      title={translateNow("source.alert.center.9bbd88c00f")}
      description="Severity-ranked alerts projected from served risk and certificate-expiry events."
    >
      <DashboardGrid>
        <StatTile label="Critical" value={counts.critical} tone={counts.critical ? "critical" : undefined} />
        <StatTile label="High" value={counts.high} tone={counts.high ? "high" : undefined} />
        <StatTile label="Warning" value={counts.warning} tone={counts.warning ? "warning" : undefined} />
      </DashboardGrid>
      {alerts.length === 0 ? (
        <p className="mt-3 text-caption text-muted-foreground">{translateNow("source.no.active.alerts.c5dab5aede")}</p>
      ) : (
        <AttentionList ariaLabel="Active alerts">
          {alerts.slice(0, shownAlerts).map((alert) => (
            <AttentionRow key={alert.id}>
              <StatusBadge vocabulary="risk" value={alert.severity === "warning" ? "medium" : alert.severity} />
              <span className="flex-1 truncate text-caption">{alert.title}</span>
              <span className="w-32 truncate text-caption text-muted-foreground">{alert.detail}</span>
            </AttentionRow>
          ))}
        </AttentionList>
      )}
      {total > Math.min(alerts.length, shownAlerts) ? (
        <p className="mt-3 flex flex-wrap gap-x-3 gap-y-1 text-caption text-muted-foreground">
          <span>{t("notifications.center.more", { shown: formatNumber(Math.min(alerts.length, shownAlerts)), total: formatNumber(total) })}</span>
          <Link to="/risk?sort=score" className="font-medium text-brand-accent hover:underline">
            {t("nav.item.risk")}
          </Link>
          <Link to="/certificates?expiry=30d" className="font-medium text-brand-accent hover:underline">
            {t("nav.item.certificates")}
          </Link>
        </p>
      ) : null}
    </SectionCard>
  );
}
