import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";
import { orderedRolloutsApi } from "@/lib/orderedRolloutsApi";
import { destinationsOf, planOf } from "@/lib/orderedRolloutView";
import { useApiQuery } from "@/lib/query";

/** On the page of a certificate or a destination: the ordered rollouts that it
 * belongs to, with the way there. It says nothing where there is none, or where
 * the person may not read them. */
export function OrderedRolloutsFor({ identityIds, targetId }: { identityIds?: string[]; targetId?: string }) {
  const { t } = useTranslation();
  const wanted = Boolean(targetId) || (identityIds?.length ?? 0) > 0;
  const rollouts = useApiQuery(["ordered-rollouts"], () => orderedRolloutsApi.list(), { enabled: wanted, retry: false });
  const mine = (rollouts.data?.items ?? []).filter(
    (r) => r.status === "active" && (identityIds?.includes(r.identity_id) || destinationsOf(planOf(r)).some((d) => d.target_id === targetId)),
  );
  if (!wanted || mine.length === 0) return null;
  return (
    <div className="grid gap-1 rounded-control border border-border p-3 text-sm">
      {mine.map((rollout) => (
        <p key={rollout.id} className="wrap-anywhere">
          {t(targetId ? "rollout.for.destination" : "rollout.for.certificate")}{" "}
          <Link className="font-medium text-brand-accent underline" to={`/ordered-rollouts/${rollout.id}`}>
            {rollout.name}
          </Link>
        </p>
      ))}
    </div>
  );
}
