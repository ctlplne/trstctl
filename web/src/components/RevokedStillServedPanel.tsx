import { Link } from "react-router-dom";
import type { CertificateHealthDashboard } from "@/lib/api";
import { useTranslation } from "@/i18n/I18nProvider";

/** Home says at once when a site still serves a certificate whose identity was revoked, and links to its replacement. */
export function RevokedStillServedPanel({ health }: { health?: Pick<CertificateHealthDashboard, "revoked_in_service" | "revoked_in_service_total"> | null }) {
  const { t, formatNumber } = useTranslation();
  const services = health?.revoked_in_service ?? [];
  const more = (health?.revoked_in_service_total ?? 0) - services.length;
  if (services.length === 0) return null;
  return (
    <ul className="mt-4 grid gap-2" aria-label={t("dashboard.revokedServed.listLabel")}>
      {services.map((service) => (
        <li
          key={`${service.identity_id} ${service.target}`}
          className="grid gap-1 rounded-control border border-status-warning/30 bg-status-warning/5 p-3 sm:grid-cols-[1fr_auto] sm:items-center"
        >
          <span>
            <strong className="block text-status-warning">{t("dashboard.revokedServed.title", { name: service.name })}</strong>
            <span className="text-sm text-muted-foreground">{t("dashboard.revokedServed.body", { site: service.target })}</span>
          </span>
          <Link className="text-sm font-medium text-brand-accent underline" to={`/identities?identity=${encodeURIComponent(service.identity_id)}`}>
            {t("dashboard.revokedServed.action")}
          </Link>
        </li>
      ))}
      {more > 0 && <li className="text-sm text-muted-foreground">{t("dashboard.revokedServed.more", { count: formatNumber(more) })}</li>}
    </ul>
  );
}
