import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { AppQueryProvider, useApiQuery, useHasAppQueryProvider } from "@/lib/query";

/** The organization's own CAs, each with the page that replaces it step by step. A registered
 * issuer is chosen in the form below instead. */
export function OwnCACompromise() {
  if (useHasAppQueryProvider()) return <OwnCAList />;
  return (
    <AppQueryProvider>
      <OwnCAList />
    </AppQueryProvider>
  );
}

function OwnCAList() {
  const { t } = useTranslation();
  const authorities = useApiQuery(["fleet-reissuance", "own-authorities"], () => api.caAuthorities(), { retry: false });
  const own = authorities.data?.items ?? [];
  if (!own.length) return null;
  return (
    <div className="grid gap-1 text-sm">
      <p>{t("compromise.ownHelp")}</p>
      <ul className="flex flex-wrap gap-3">
        {own.map((authority) => (
          <li key={authority.id}>
            <Link className="text-link underline" to={`/ca-compromise?ca=${encodeURIComponent(authority.id)}`}>
              {t("compromise.ownLink", { name: authority.common_name })}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}
