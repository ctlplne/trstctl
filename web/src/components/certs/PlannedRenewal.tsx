import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

type Props = { identityId?: string; certificateId?: string };

/** When the scheduler renews, and why then, from the same plan as Automatic renewal. It
 * shows nothing for a reader without that plan, or for a site that no time is planned for. */
export function PlannedRenewal(props: Props) {
  return useCan("lifecycle:read") ? <Planned {...props} /> : null;
}

function Planned({ identityId, certificateId }: Props) {
  const { t, formatDateTime } = useTranslation();
  const plan = useApiQuery(["lifecycle-automation-plan"], () => api.lifecycleAutomationPlan(), { retry: false });
  const item = plan.data?.items?.find((one) => (identityId ? one.identity_id === identityId : one.certificate_id === certificateId));
  if (item?.next_attempt_at)
    return <span className="block text-xs text-muted-foreground">{t("renewal.nextAttempt", { time: formatDateTime(item.next_attempt_at) })}</span>;
  if (!item?.planned_renewal_at || item.due) return null;
  return (
    <span className="block text-xs text-muted-foreground">
      {t("renewal.planned", { time: formatDateTime(item.planned_renewal_at), because: item.planned_renewal_because ?? "" })}
    </span>
  );
}
