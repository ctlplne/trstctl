import { Link } from "react-router-dom";
import { UnavailableState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";

export function NotFound() {
  const { t } = useTranslation();
  return (
    <UnavailableState title={t("notFound.title")}>
      <p>{t("notFound.body")}</p>
      <Link className="underline" to="/">
        {t("notFound.home")}
      </Link>
    </UnavailableState>
  );
}
