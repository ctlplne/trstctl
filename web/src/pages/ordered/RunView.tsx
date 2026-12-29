import { Button } from "@/components/ui/button";
import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Certificate } from "@/lib/api";
import type { Agent } from "@/lib/api-types.gen";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { orderedRolloutsApi, type RunAct } from "@/lib/orderedRolloutsApi";
import {
  canLeaveOut,
  destinationsOf,
  phaseWords,
  runActions,
  runOver,
  runSteps,
  stateWords,
  stepWords,
  type Plan,
  type RunNow,
} from "@/lib/orderedRolloutView";
import { Panel } from "./Parts";
import type { Confirm } from "./OrderedRolloutPage";

const comesNext: Record<string, keyof typeof stepWords> = {
  check: "key",
  key: "add",
  add: "switch",
  switch: "observe",
  observe: "overlap",
  overlap: "remove",
  remove: "close",
  close: "done",
  undo: "undone",
};

/** Button, dialog heading and effect of each act. */
const actWords = {
  retry: ["rollout.act.retry", "rollout.act.retryTitle", "rollout.act.retryWhat"],
  pause: ["rollout.act.pause", "rollout.act.pauseTitle", "rollout.act.pauseWhat"],
  resume: ["rollout.act.resume", "rollout.act.resumeTitle", "rollout.act.resumeWhat"],
  "take-back": ["rollout.act.takeBack", "rollout.act.takeBackTitle", "rollout.act.takeBackWhat"],
} as const;

export function RunView({
  run,
  plan,
  agents,
  certificateBy,
  canWrite,
  ask,
}: {
  run: RunNow;
  plan: Plan;
  agents: Agent[];
  certificateBy: (fingerprint: string | undefined) => Certificate | undefined;
  canWrite: boolean;
  ask: (confirm: Confirm) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const actions = runActions(run);
  const over = runOver(run);
  const word = (table: Record<string, Parameters<typeof t>[0]>, value: string | undefined) => (value && table[value] ? t(table[value]) : (value ?? ""));
  const request = (act: RunAct, extra: { destination_id?: string; unit_id?: string }) => (reason: string) =>
    orderedRolloutsApi.act(run.id, act, { sequence: run.sequence, reason, ...extra }, newIdempotencyKey());
  const button = (act: Exclude<RunAct, "leave-out">) => {
    const [name, heading, what] = actWords[act];
    return (
      <Button
        type="button"
        variant={act === "take-back" ? "destructive-outline" : "outline"}
        onClick={() => ask({ title: t(heading), changes: [t(what)], confirm: t(name), run: request(act, {}) })}
      >
        {t(name)}
      </Button>
    );
  };
  const at = runSteps.indexOf(run.step as (typeof runSteps)[number]);
  const certificates = [
    { label: "rollout.run.oldCertificate" as const, fingerprint: run.old_fingerprint },
    { label: "rollout.run.newCertificate" as const, fingerprint: run.new_fingerprint },
  ];

  return (
    <Panel id="rollout-run" title={t("rollout.run.title")}>
      <p className="text-sm wrap-anywhere">
        {t("rollout.run.summary", {
          step: word(stepWords, run.step),
          started: formatDateTime(run.started_at ?? ""),
          changed: formatDateTime(run.changed_at ?? ""),
        })}
      </p>
      {run.why ? <p className="text-sm font-medium wrap-anywhere">{t("rollout.run.why", { why: run.why })}</p> : null}
      {run.next ? <p className="text-sm wrap-anywhere">{t("rollout.run.youCan", { next: run.next })}</p> : null}
      {!over ? (
        <p className="text-sm">
          {run.step === "overlap" && run.overlap_until
            ? t("rollout.run.removesAt", { date: formatDateTime(run.overlap_until) })
            : t("rollout.run.comesNext", { step: word(stepWords, comesNext[run.step]) })}
        </p>
      ) : (
        <p className="text-sm">{t("rollout.run.endedAt", { date: formatDateTime(run.ended_at ?? run.changed_at ?? "") })}</p>
      )}
      <ol aria-label={t("rollout.run.steps")} className="flex flex-wrap gap-2 text-caption">
        {runSteps.map((name, index) => (
          <li
            key={name}
            aria-current={name === run.step ? "step" : undefined}
            className={`rounded-control border px-2 py-1 ${name === run.step ? "border-brand-accent font-semibold" : "border-border"}`}
          >
            {word(stepWords, name)}
            {run.step === "done" || (at >= 0 && index < at) ? <span className="sr-only"> {t("rollout.run.stepDone")}</span> : null}
            {run.step === "done" || (at >= 0 && index < at) ? <span aria-hidden="true"> ✓</span> : null}
          </li>
        ))}
      </ol>

      <ul className="grid gap-3">
        {run.destinations.map((destination) => {
          const units = run.units.filter((u) => u.destination_id === destination.target_id);
          const waiting = (run.waiting ?? []).find((w) => w.destination_id === destination.target_id);
          return (
            <li key={destination.target_id} className="grid min-w-0 gap-2 rounded-control border border-border p-3 text-sm">
              <h3 className="font-semibold wrap-anywhere">
                <Link className="underline decoration-dotted" to={`/connectors?target=${destination.target_id}`}>
                  {destination.name}
                </Link>
              </h3>
              <p className="wrap-anywhere">
                {destination.phase
                  ? t("rollout.run.at", { phase: word(phaseWords, destination.phase), state: word(stateWords, destination.state) })
                  : t("rollout.run.notYet")}
              </p>
              {destination.why ? <p className="wrap-anywhere">{destination.why}</p> : null}
              {waiting ? (
                <div className="grid gap-1 rounded-control border border-warning-border bg-warning-subtle p-2 text-warning-foreground wrap-anywhere">
                  <p>{t("rollout.run.waitingSince", { agent: waiting.agent ?? "", since: formatDateTime(waiting.since) })}</p>
                  <p>{waiting.why}</p>
                  <p>{t("rollout.run.lookAt", { what: waiting.look_at })}</p>
                  {waiting.agent_last_seen_at ? <p>{t("rollout.run.lastSeen", { date: formatDateTime(waiting.agent_last_seen_at) })}</p> : null}
                </div>
              ) : null}
              {units.length > 0 ? (
                <ul className="grid gap-2">
                  {units.map((unit) => (
                    <li key={unit.unit_id} className="grid gap-1 border-s-2 border-border ps-3 wrap-anywhere">
                      <p>
                        <strong>{unit.name || unit.unit_id}</strong> {t("rollout.run.unit", { state: word(stateWords, unit.state) })}
                        {unit.version ? " " + t("rollout.run.version", { version: unit.version }) : null}
                        {unit.seen_at ? <span className="text-muted-foreground"> {t("rollout.run.seen", { date: formatDateTime(unit.seen_at) })}</span> : null}
                      </p>
                      {unit.why ? <p>{unit.why}</p> : null}
                      {unit.next ? <p className="font-medium">{unit.next}</p> : null}
                      {/* A unit's row is from the last phase that asked it; what it held before a later phase says nothing now. */}
                      {(!unit.phase || unit.phase === destination.phase) && (unit.active ?? []).length > 0 ? (
                        <p className="text-muted-foreground">
                          {t("rollout.run.holds", {
                            certificates: (unit.active ?? [])
                              .map((f) =>
                                f === run.old_fingerprint
                                  ? t("rollout.run.oldShort")
                                  : f === run.new_fingerprint
                                    ? t("rollout.run.newShort")
                                    : `${f.slice(0, 16)}…`,
                              )
                              .join(", "),
                          })}
                        </p>
                      ) : null}
                      {canWrite && canLeaveOut(run, plan, unit) ? (
                        <div>
                          <Button
                            type="button"
                            size="sm"
                            variant="destructive-outline"
                            className="h-auto py-1 text-start whitespace-normal"
                            onClick={() =>
                              ask({
                                title: t("rollout.act.leaveTitle", { unit: unit.name || unit.unit_id }),
                                changes: [t("rollout.act.leaveWhat"), t("rollout.act.leaveWho")],
                                confirm: t("rollout.act.leave"),
                                run: request("leave-out", { destination_id: unit.destination_id, unit_id: unit.unit_id }),
                              })
                            }
                          >
                            {t("rollout.act.leaveNamed", { unit: unit.name || unit.unit_id })}
                          </Button>
                        </div>
                      ) : null}
                    </li>
                  ))}
                </ul>
              ) : null}
            </li>
          );
        })}
      </ul>

      {(run.left_out ?? []).map((unit) => (
        <p key={unit.unit_id} className="text-sm wrap-anywhere">
          {t("rollout.run.leftOut", { unit: unit.name || unit.unit_id, reason: unit.reason ?? "" })}
        </p>
      ))}

      <dl className="grid gap-2 text-sm sm:grid-cols-[10rem_1fr]">
        {certificates.map((entry) => {
          const known = certificateBy(entry.fingerprint);
          return (
            <div key={entry.label} className="contents">
              <dt className="font-medium">{t(entry.label)}</dt>
              <dd className="break-all">
                {entry.fingerprint ? (
                  <>
                    {known ? (
                      <Link className="text-brand-accent underline" to={`/certificates/${known.id}`}>
                        {t("rollout.run.certificateEnds", { date: formatDateTime(known.not_after ?? "") })}
                      </Link>
                    ) : null}{" "}
                    <code className="font-mono text-xs">{entry.fingerprint}</code>
                  </>
                ) : (
                  t("rollout.run.notIssued")
                )}
              </dd>
            </div>
          );
        })}
      </dl>
      {run.key_copies.length > 0 ? (
        <ul className="grid gap-1 text-sm">
          {run.key_copies.map((copy) => (
            <li key={`${copy.destination_id}-${copy.agent_id}`} className="wrap-anywhere">
              {t("rollout.run.copy", {
                destination: destinationsOf(plan).find((d) => d.target_id === copy.destination_id)?.target_name ?? copy.destination_id,
                agent: agents.find((a) => a.id === copy.agent_id)?.name ?? copy.agent_id,
                date: formatDateTime(copy.made_at ?? ""),
              })}
            </li>
          ))}
        </ul>
      ) : null}
      {run.probe ? (
        <p className="text-sm wrap-anywhere">
          {t("rollout.run.probe", { from: run.probe.from ?? "", to: run.probe.to ?? "", date: formatDateTime(run.probe.at ?? "") })}
        </p>
      ) : null}
      {run.status === "stopped" && !canWrite ? <p className="text-sm">{t("rollout.run.needRight")}</p> : null}
      {canWrite && !over ? (
        <div className="flex flex-wrap gap-2" role="group" aria-label={t("rollout.run.acts")}>
          {actions.retry ? button("retry") : null}
          {actions.pause ? button("pause") : null}
          {actions.resume ? button("resume") : null}
          {actions.takeBack ? button("take-back") : null}
        </div>
      ) : null}
    </Panel>
  );
}
