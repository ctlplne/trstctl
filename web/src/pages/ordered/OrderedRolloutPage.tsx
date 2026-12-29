import { readPages } from "@/lib/readPages";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ConfirmChange } from "@/components/ConfirmChange";
import { PageHeader } from "@/components/PageHeader";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { OrderedRollout } from "@/lib/api-types.gen";
import { approvalRequestHref, waitingRequestID } from "@/lib/approvalWaiting";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { orderedRolloutsApi } from "@/lib/orderedRolloutsApi";
import { destinationsOf, hours, minutes, planOf, runOver, trafficWorks, type Plan, type RunNow } from "@/lib/orderedRolloutView";
import { useApiQuery } from "@/lib/query";
import { cn } from "@/lib/utils";
import { Panel } from "./Parts";
import { RunView } from "./RunView";
import { RunHistory } from "./RunHistory";

export type Confirm = { title: string; changes: string[]; confirm: string; run: (reason: string) => Promise<unknown> };

export function OrderedRolloutPage() {
  const { id = "" } = useParams();
  const { t } = useTranslation();
  const rollout = useApiQuery(["ordered-rollout", id], () => orderedRolloutsApi.get(id), { live: { intervalMs: 10_000 } });
  const runs = useApiQuery(["ordered-rollout-runs", id], () => orderedRolloutsApi.runs(id), { live: { intervalMs: 5_000 } });
  if (!rollout.data || !runs.data) {
    const error = rollout.error ?? runs.error;
    return error ? <ErrorState title={t("rollout.page.unavailable")}>{error}</ErrorState> : <LoadingState>{t("rollout.loading")}</LoadingState>;
  }
  return (
    <Loaded
      rollout={rollout.data}
      runs={runs.data.items as RunNow[]}
      refresh={() => {
        rollout.refetch();
        runs.refetch();
      }}
    />
  );
}

function Loaded({ rollout, runs, refresh }: { rollout: OrderedRollout; runs: RunNow[]; refresh: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const plan = planOf(rollout);
  const present = runs.find((r) => !runOver(r)) ?? runs[0];
  const identities = useApiQuery(["rollout-identities"], () => api.identities());
  const certificates = useApiQuery(["rollout-certificates-all"], () => readPages((page) => api.certificatePage(page), 100));
  const agents = useApiQuery(["rollout-agents"], () => api.agents(), { live: { intervalMs: 15_000 } });
  const [confirm, setConfirm] = useState<Confirm | null>(null);
  const [notice, setNotice] = useState<{ error?: string; waiting?: string; done?: string }>({});
  const certs = certificates.data?.items ?? [];
  const certificateBy = (fingerprint: string | undefined) => certs.find((c) => c.fingerprint === fingerprint);
  const identity = identities.data?.find((i) => i.id === rollout.identity_id);
  // The certificate of the last run, or before any run the one in service.
  const related =
    certificateBy(present?.new_fingerprint ?? present?.old_fingerprint) ??
    certs.find((c) => c.status === "active" && c.identity_ids?.includes(rollout.identity_id));
  const agentList = agents.data ?? [];
  const agentName = (id: string) => agentList.find((a) => a.id === id)?.name ?? id;
  const canWrite = hasPermission(user, "connectors:write") && hasPermission(user, "certs:issue");
  const canStart = hasPermission(user, "identities:write") && hasPermission(user, "certs:issue");
  const active = rollout.status === "active";

  async function act(ask: Confirm, reason: string) {
    setConfirm(null);
    setNotice({});
    try {
      await ask.run(reason);
      setNotice({ done: t("rollout.act.done") });
    } catch (cause) {
      const waiting = waitingRequestID(cause);
      setNotice(waiting ? { waiting } : { error: apiProblemMessage(cause, t("rollout.act.failed")) });
    }
    refresh();
  }

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <PageHeader
        title={rollout.name}
        description={t("rollout.page.description", { site: identity?.name ?? rollout.identity_id })}
        actions={
          <>
            {active && !rollout.open_run_id && canStart ? (
              <Button
                type="button"
                onClick={() =>
                  setConfirm({
                    title: t("rollout.act.startTitle"),
                    changes: [t("rollout.act.startWhat"), t("rollout.act.startChecks")],
                    confirm: t("rollout.act.start"),
                    run: (reason) => orderedRolloutsApi.start(rollout.id, reason, newIdempotencyKey()),
                  })
                }
              >
                {t("rollout.act.start")}
              </Button>
            ) : null}
            {active && canWrite ? (
              <Link className="text-sm text-brand-accent underline" to={`/ordered-rollouts/new?rollout=${rollout.id}`}>
                {t("rollout.page.change")}
              </Link>
            ) : null}
          </>
        }
      />
      {present?.traffic ? (
        <p
          role="status"
          className={cn(
            "rounded-control border p-3 text-sm font-medium wrap-anywhere",
            present.traffic === trafficWorks ? "border-border bg-muted/30" : "border-destructive bg-destructive/10",
          )}
        >
          {present.traffic}
        </p>
      ) : null}
      {!active ? <p className="text-sm">{t("rollout.page.ended")}</p> : null}
      {rollout.held_why ? <p className="text-sm font-medium">{t("rollout.page.held", { why: rollout.held_why })}</p> : null}
      {notice.error ? (
        <p role="alert" className="text-sm text-destructive">
          {notice.error}
        </p>
      ) : null}
      {notice.waiting ? (
        <p role="status" className="text-sm">
          {t("rollout.act.waiting")}{" "}
          <Link className="text-brand-accent underline" to={approvalRequestHref(notice.waiting)}>
            {t("rollout.review.openRequest")}
          </Link>
        </p>
      ) : null}
      {notice.done ? (
        <p role="status" className="text-sm">
          {notice.done}
        </p>
      ) : null}

      <Order plan={plan} agentName={agentName} />

      {present ? (
        <RunView run={present} plan={plan} agents={agentList} certificateBy={certificateBy} canWrite={canWrite} ask={setConfirm} />
      ) : (
        <Panel id="rollout-run" title={t("rollout.run.title")}>
          <p className="text-sm">
            {t(identity?.not_after ? "rollout.run.noneUntil" : "rollout.run.none", { date: identity?.not_after ? formatDateTime(identity.not_after) : "" })}
          </p>
        </Panel>
      )}

      <Panel id="rollout-related" title={t("rollout.page.related")}>
        <ul className="grid gap-1 text-sm">
          {related ? (
            <li>
              <Link className="text-brand-accent underline" to={`/certificates/${related.id}`}>
                {t("rollout.page.certificate")}
              </Link>
            </li>
          ) : null}
          <li>
            <Link className="text-brand-accent underline" to={`/identities/${rollout.identity_id}`}>
              {t("rollout.page.identity", { site: identity?.name ?? rollout.identity_id })}
            </Link>
          </li>
          {destinationsOf(plan).map((d) => (
            <li key={d.target_id}>
              <Link className="text-brand-accent underline" to={`/connectors?target=${d.target_id}`}>
                {t("rollout.page.destination", { destination: d.target_name })}
              </Link>
            </li>
          ))}
          <li>
            <Link className="text-brand-accent underline" to="/ordered-rollouts">
              {t("rollout.page.all")}
            </Link>
          </li>
        </ul>
      </Panel>

      <RunHistory runs={runs} />

      {active && canWrite ? (
        <div>
          <Button
            type="button"
            variant="destructive-outline"
            onClick={() =>
              setConfirm({
                title: t("rollout.act.endTitle"),
                changes: [t("rollout.act.endWhat"), t("rollout.act.endAfter")],
                confirm: t("rollout.act.end"),
                run: (reason) => orderedRolloutsApi.end(rollout.id, reason, endKey(rollout)),
              })
            }
          >
            {t("rollout.act.end")}
          </Button>
        </div>
      ) : null}

      {confirm ? (
        <ConfirmChange
          title={confirm.title}
          changes={confirm.changes}
          confirm={confirm.confirm}
          onClose={() => setConfirm(null)}
          onConfirm={(reason) => void act(confirm, reason)}
        />
      ) : null}
    </div>
  );
}

// Ending waits for a second person where one decides, and is then sent again with
// the same key.
const endKeys = new Map<string, string>();
function endKey(rollout: OrderedRollout) {
  const at = `${rollout.id}:${rollout.revision}`;
  if (!endKeys.has(at)) endKeys.set(at, newIdempotencyKey());
  return endKeys.get(at)!;
}

/** The order as a picture in words. */
function Order({ plan, agentName }: { plan: Plan; agentName: (id: string) => string }) {
  const { t } = useTranslation();
  const all = destinationsOf(plan);
  const home = all.find((d) => d.target_id === plan.key_home);
  const list = (rows: typeof all) => rows.map((d) => t("rollout.order.at", { destination: d.target_name, agent: agentName(d.agent_id) })).join(", ");
  return (
    <Panel id="rollout-order" title={t("rollout.order.title")}>
      <dl className="grid gap-3 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="font-medium">{t("rollout.order.made")}</dt>
        <dd className="wrap-anywhere">{home ? list([home]) : ""}</dd>
        <dt className="font-medium">{t("rollout.order.copied")}</dt>
        <dd className="wrap-anywhere">{list(all.filter((d) => d.copy)) || t("rollout.order.noCopies")}</dd>
        <dt className="font-medium">{t("rollout.order.held")}</dt>
        <dd className="wrap-anywhere">{list(all.filter((d) => d.mode === "beside")) || t("rollout.order.noHolder")}</dd>
        <dt className="font-medium">{t("rollout.order.served")}</dt>
        <dd className="wrap-anywhere">{list(all.filter((d) => d.mode === "serve"))}</dd>
        <dt className="font-medium">{t("rollout.order.checked")}</dt>
        <dd className="wrap-anywhere">
          {plan.observe ? t("rollout.order.from", { address: plan.observe.address, agent: agentName(plan.observe.agent_id) }) : t("rollout.order.noCheck")}
        </dd>
        <dt className="font-medium">{t("rollout.order.old")}</dt>
        <dd className="wrap-anywhere">
          {t(plan.revoke_old ? "rollout.order.removedRevoked" : "rollout.order.removed", {
            hours: hours(plan.overlap),
            minutes: minutes(plan.compromise_overlap),
          })}
        </dd>
      </dl>
      <ol className="grid gap-1 text-sm">
        {plan.stages.map((stage, index) => (
          <li key={index} className="wrap-anywhere">
            {t(stage.mode === "beside" ? "rollout.order.stageBeside" : stage.together ? "rollout.order.stageTogether" : "rollout.order.stageServe", {
              number: index + 1,
              names: stage.destinations.map((d) => d.target_name).join(", "),
            })}
          </li>
        ))}
      </ol>
    </Panel>
  );
}
