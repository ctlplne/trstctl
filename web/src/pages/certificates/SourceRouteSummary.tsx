import { useTranslation } from "@/i18n/I18nProvider";
import type { SwitchingSourceRoute } from "@/lib/api-types.gen";

export function SourceRouteSummary({ route, expired = false }: { route?: SwitchingSourceRoute; expired?: boolean }) {
  const { t } = useTranslation();
  if (!route) return null;
  return (
    <div>
      <dl>
        {(route.policy || route.policy_named) && (
          <>
            <dt>{t("certHandoff.sourcePolicy")}</dt>
            <dd>{route.policy || t("certHandoff.sourceNameRemoved")}</dd>
          </>
        )}
        {(route.ca_account || route.ca_account_named) && (
          <>
            <dt>{t("certHandoff.sourceAccount")}</dt>
            <dd>{route.ca_account || t("certHandoff.sourceNameRemoved")}</dd>
          </>
        )}
        {route.deployment_target && (
          <>
            <dt>{t("certHandoff.sourceTarget")}</dt>
            <dd>{route.deployment_target}</dd>
          </>
        )}
      </dl>
      {route.inventory_only && !expired && <p>{t("certHandoff.sourceInventoryOnly")}</p>}
      {route.conflict && <p role="alert">{t("certHandoff.sourceConflict")}</p>}
    </div>
  );
}
