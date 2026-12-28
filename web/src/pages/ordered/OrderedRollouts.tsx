import { Link } from "react-router-dom";
import { PageHeader } from "@/components/PageHeader";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { buttonVariants } from "@/components/ui/button";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { orderedRolloutsApi } from "@/lib/orderedRolloutsApi";
import { destinationsOf, planOf } from "@/lib/orderedRolloutView";
import { useApiQuery } from "@/lib/query";

export function OrderedRollouts() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const rollouts = useApiQuery(["ordered-rollouts"], () => orderedRolloutsApi.list(), { live: { intervalMs: 15_000 } });
  const canWrite = hasPermission(user, "connectors:write") && hasPermission(user, "certs:issue");
  return (
    <div className="grid min-w-0 gap-4">
      <PageHeader
        title={t("rollout.list.title")}
        description={t("rollout.list.description")}
        actions={
          canWrite ? (
            <Link className={buttonVariants()} to="/ordered-rollouts/new">
              {t("rollout.new.title")}
            </Link>
          ) : null
        }
      />
      {rollouts.error ? <ErrorState title={t("rollout.page.unavailable")}>{rollouts.error}</ErrorState> : null}
      {!rollouts.data && !rollouts.error ? <LoadingState>{t("rollout.loading")}</LoadingState> : null}
      {rollouts.data && rollouts.data.items.length === 0 ? <p className="max-w-3xl text-sm">{t("rollout.list.empty")}</p> : null}
      <ul className="grid gap-2">
        {rollouts.data?.items.map((rollout) => (
          <li key={rollout.id} className="grid gap-1 rounded-panel border border-border bg-card p-3 text-sm">
            <Link className="w-fit font-semibold text-brand-accent underline wrap-anywhere" to={`/ordered-rollouts/${rollout.id}`}>
              {rollout.name}
            </Link>
            <p className="wrap-anywhere">
              {destinationsOf(planOf(rollout))
                .map((d) => d.target_name)
                .join(", ")}
            </p>
            <p className="text-muted-foreground wrap-anywhere">
              {rollout.status !== "active" ? t("rollout.page.ended") : t(rollout.open_run_id ? "rollout.list.running" : "rollout.list.idle")}{" "}
              {rollout.held_why ? t("rollout.page.held", { why: rollout.held_why }) : null}
            </p>
          </li>
        ))}
      </ul>
    </div>
  );
}
