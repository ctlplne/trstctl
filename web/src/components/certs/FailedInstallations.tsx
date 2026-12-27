import { Link } from "react-router-dom";
import { TryInstallAgain } from "@/components/certs/TryInstallAgain";
import { useTranslation } from "@/i18n/I18nProvider";
import { useFailedInstallations } from "@/lib/useFailedInstallations";

/** Every failed installation, the same list on each page that reports on delivery. */
export function FailedInstallations() {
  const { t } = useTranslation();
  const sites = useFailedInstallations();
  if (sites.length === 0) return null;
  return (
    <section className="ui-panel grid gap-3 border-status-warning/40 p-comfortable text-sm" aria-label={t("installRetry.title")}>
      <h2 className="text-title font-semibold">
        {t(sites.length === 1 ? "installRetry.countOne" : "installRetry.countMany", { count: String(sites.length) })}
      </h2>
      <ul className="grid gap-3">
        {sites.map((site) => (
          <li key={site.identity_id} className="grid gap-1">
            <Link className="font-medium underline" to={`/identities?identity=${encodeURIComponent(site.identity_id)}`}>
              {t("installRetry.site", { name: site.name, destination: site.destination })}
            </Link>
            <span className="wrap-anywhere">{site.detail}</span>
            <TryInstallAgain identityId={site.identity_id} refusal={site} />
          </li>
        ))}
      </ul>
    </section>
  );
}
