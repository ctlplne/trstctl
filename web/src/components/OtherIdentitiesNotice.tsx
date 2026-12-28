import { Link } from "react-router-dom";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";

/**
 * A page that lists or counts only the identities trstctl manages says so, and
 * points at the one list of everything when that list holds more.
 */
export function OtherIdentitiesNotice({ shown }: { shown: number }) {
  const { t } = useTranslation();
  const all = useApiQuery(["nhi-inventory-totals"], () => api.nhiInventory());
  const total = all.data?.items_total ?? 0;
  if (total <= shown) return null;
  return (
    <p className="text-sm text-muted-foreground">
      {t("identities.others", { total: String(total) })}{" "}
      <Link to="/identities/all" className="font-medium text-brand-accent underline">
        {t("identities.others.link")}
      </Link>
    </p>
  );
}
