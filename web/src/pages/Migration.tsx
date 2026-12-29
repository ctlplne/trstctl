import { useCallback, useRef, useState, type ReactNode } from "react";
import { api, type MigrationAssessment, type MigrationRun, type MigrationRunStartRequest } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery } from "@/lib/query";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Dialog } from "@/components/Dialog";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import { MigrationPlanEditor } from "@/pages/MigrationPlanEditor";

type Disclosure = "plan" | "gates" | "history";

// Assessment and execution are separate operator decisions. The server still
// owns every exact-agent trust and live-listener gate; this page cannot skip one.
export function Migration() {
  const { t } = useTranslation();
  const runs = useApiQuery(["migration-runs"], api.migrationRuns);
  const [assessment, setAssessment] = useState<MigrationAssessment | null>(null);
  const [reviewed, setReviewed] = useState<MigrationRunStartRequest | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<Record<Disclosure, boolean>>({ plan: false, gates: false, history: false });
  const [rollbackRun, setRollbackRun] = useState<MigrationRun | null>(null);
  const [rollbackRefused, setRollbackRefused] = useState(false);
  const [endingRun, setEndingRun] = useState<MigrationRun | null>(null);
  const [endReason, setEndReason] = useState("");
  const planRevision = useRef(0);
  const confirmRollbackRef = useRef<HTMLButtonElement>(null);

  const runItems = runs.data?.items ?? [];
  // The server counts every run; the list holds the newest 100.
  const summary = runs.data?.summary;
  const runTotal = summary?.total ?? runItems.length;
  const activeRuns = summary?.active ?? runItems.filter((run) => ["running", "paused", "halted", "rolling_back"].includes(run.status)).length;
  const attentionRuns = summary?.attention ?? runItems.filter((run) => ["paused", "halted", "rolling_back"].includes(run.status)).length;
  const assessmentMatches = Boolean(assessment && reviewed && assessmentMatchesRequest(assessment, reviewed));
  const ready = Boolean(assessment && assessmentMatches && assessment.unknowns.length === 0 && assessment.migratable === assessment.members);
  const problem = error ?? runs.error;

  const invalidatePlan = useCallback(() => {
    planRevision.current++;
    setAssessment(null);
    setReviewed(null);
  }, []);

  async function assess(request: MigrationRunStartRequest) {
    if (busy) return;
    const revision = planRevision.current;
    setBusy(true);
    setError(null);
    try {
      const result = await api.assessMigration({
        plan_id: request.plan_id,
        require_full_trust: true,
        // P3-L4: a planned switch is assessed as one, so the review lists
        // the certificates it would revoke.
        ...(request.revoke_predecessors ? { revoke_predecessors: true } : {}),
        waves: request.waves.map((wave) => ({ ...wave, members: wave.members.map((member) => member.identity_id) })),
        // The issuer and each member's binding, so the assessment also reports
        // everything the start would refuse.
        ...(request.new_authority_id ? { new_authority_id: request.new_authority_id } : {}),
        ...(request.new_external_ca_id ? { new_external_ca_id: request.new_external_ca_id, new_trust_anchor_pem: request.new_trust_anchor_pem } : {}),
        member_bindings: request.waves.flatMap((wave) => wave.members),
      });
      if (revision !== planRevision.current) return;
      setAssessment(result);
      setReviewed(request);
      setOpen((current) => ({ ...current, gates: true }));
    } catch {
      if (revision === planRevision.current) setError(t("migration.design.operationError"));
    } finally {
      setBusy(false);
    }
  }

  async function perform(operation: "start" | "pause" | "resume" | "rollback" | "end", run?: MigrationRun) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      if (operation === "start" && reviewed) {
        const started = await api.startMigrationRun(reviewed);
        if ("approval_request_id" in started) {
          // A40: members issue under an approval-required profile. The exact
          // start is recorded for review; the same plan is started again once
          // reviewers approve it.
          setError(
            t("migration.design.pendingApproval", {
              request: started.approval_request_id,
              digest: started.intent_digest,
              required: started.required_approvals,
            }),
          );
          return;
        }
        setAssessment(null);
        setReviewed(null);
        setOpen((current) => ({ ...current, gates: false, history: true }));
        runs.refetch();
      } else if (run) {
        if (operation === "pause") await api.pauseMigrationRun(run.id);
        else if (operation === "resume") await api.resumeMigrationRun(run.id);
        else if (operation === "end") {
          await api.endMigrationRun(run.id, { reason: endReason.trim() });
          setEndingRun(null);
        } else {
          await api.rollbackMigrationRun(run.id);
          setRollbackRun(null);
        }
        runs.refetch();
      }
    } catch (err) {
      // The server says why a run cannot do this now and what it can do instead.
      setError(apiProblemMessage(err, t("migration.design.operationError")));
      setRollbackRun(null);
      setEndingRun(null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="migration-heading" className="grid min-w-0 w-full max-w-full gap-4">
      <PageHeader
        titleId="migration-heading"
        title={translateNow("source.migration.h2mig00001")}
        description={t("migration.design.answer")}
        technicalDetails={t("migration.design.technicalDetails")}
        actions={
          <Button type="button" onClick={() => setOpen((current) => ({ ...current, plan: true }))}>
            {t("migration.design.startPlan")}
          </Button>
        }
      />

      {problem && <ErrorState title={translateNow("source.migration.h2mig00001")}>{problem}</ErrorState>}

      <div className="ui-panel grid gap-2 p-comfortable" aria-live="polite">
        {runs.loading ? (
          <LoadingState>{t("migration.design.checkingRuns")}</LoadingState>
        ) : runTotal === 0 ? (
          <>
            <h2 className="text-title font-semibold">{t("migration.design.noRuns")}</h2>
            <p className="max-w-3xl text-caption text-muted-foreground">{t("migration.design.noRunsBody")}</p>
          </>
        ) : (
          <>
            <h2 className="text-title font-semibold">
              {runTotal === 1 ? t("migration.design.runCountOne") : t("migration.design.runCountMany", { count: String(runTotal) })}
            </h2>
            <p className="max-w-3xl text-caption text-muted-foreground">
              {t("migration.design.runSummary", { active: String(activeRuns), attention: String(attentionRuns) })}
            </p>
          </>
        )}
      </div>

      <MigrationDisclosure
        title={t("migration.design.disclosure.plan")}
        open={open.plan}
        onToggle={(value) => setOpen((current) => ({ ...current, plan: value }))}
        keepMounted
      >
        <MigrationPlanEditor busy={busy} onAssess={assess} onPlanChanged={invalidatePlan} />
      </MigrationDisclosure>

      <MigrationDisclosure
        title={t("migration.design.disclosure.gates")}
        open={open.gates}
        onToggle={(value) => setOpen((current) => ({ ...current, gates: value }))}
      >
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t("migration.design.dualRunBoundary")}</p>
          {!assessment ? (
            <EmptyState title={t("migration.design.noAssessment")}>{t("migration.design.noAssessmentBody")}</EmptyState>
          ) : (
            <section aria-labelledby="assessment-heading" className="grid gap-3">
              <div>
                <h2 id="assessment-heading" className="text-title font-semibold">
                  {t("migration.design.assessmentTitle")}
                </h2>
                <p className="mt-1 text-sm">
                  {t("migration.design.readyCount", { migratable: String(assessment.migratable), members: String(assessment.members) })}
                </p>
                <p className="mt-1 text-caption text-muted-foreground">{assessment.guidance}</p>
              </div>
              {assessment.unknowns.length > 0 ? (
                <div className="rounded-panel border border-status-warning/40 bg-status-warning/10 p-4">
                  <h3 className="font-semibold">{t("migration.design.blockers")}</h3>
                  <ul className="mt-2 grid gap-2 text-sm">
                    {assessment.unknowns.map((unknown, index) => (
                      <li key={`${unknown.member}:${unknown.kind}:${index}`}>
                        <code className="break-all">{unknown.member}</code> · {unknown.detail}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {assessment.trust_held?.length ? (
                <ul className="grid gap-1 rounded-panel border border-border p-4 text-sm">
                  {assessment.trust_held.map((held) => (
                    <li key={held.member}>
                      <code className="break-all">{held.member}</code> · {held.detail}
                    </li>
                  ))}
                </ul>
              ) : null}
              {assessment.needs?.length ? (
                <div className="rounded-panel border border-border p-4">
                  <h3 className="font-semibold">{t("migration.needs.title")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm">
                    {assessment.needs.map((need) => (
                      <li key={`${need.kind}:${need.name}`} className={need.ready ? undefined : "text-status-warning"}>
                        {need.kind === "agent" ? t("migration.needs.agent", { name: need.name }) : t("migration.needs.job", { name: need.name })} ·{" "}
                        {need.ready ? t("migration.needs.ready") : t("migration.needs.notReady")} · {need.detail}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {assessment.revoke_predecessors ? (
                <div className="rounded-panel border border-border p-4">
                  <h3 className="font-semibold">{t("migration.switch.predecessorsTitle")}</h3>
                  <p className="mt-1 text-caption text-muted-foreground">{t("migration.switch.predecessorsBody")}</p>
                  <ul className="mt-2 grid gap-2 text-sm">
                    {(assessment.predecessors ?? []).map((row) => (
                      <li key={row.member}>
                        <code className="break-all">{row.member}</code> ·{" "}
                        {row.revocable
                          ? t("migration.switch.predecessorRevoked", { serial: row.serial ?? "", ca: row.ca_name || row.ca_id || row.external_ca_id || "" })
                          : t("migration.switch.predecessorBlocked")}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {reviewed && !assessmentMatches ? (
                <div className="rounded-panel border border-status-warning/40 bg-status-warning/10 p-4 text-sm">{t("migration.design.assessmentMismatch")}</div>
              ) : null}
              {reviewed && ready ? (
                <div className="rounded-panel border border-status-success/40 bg-status-success/10 p-4">
                  <h3 className="font-semibold">{t("migration.design.readyToStart")}</h3>
                  <dl className="mt-3 grid gap-2 text-sm md:grid-cols-[12rem_minmax(0,1fr)]">
                    <dt className="text-muted-foreground">{t("migration.design.planId")}</dt>
                    <dd className="break-all font-mono text-xs">{reviewed.plan_id}</dd>
                    <dt className="text-muted-foreground">{t("migration.design.newAuthority")}</dt>
                    <dd className="break-all font-mono text-xs">{reviewed.new_authority_id}</dd>
                    <dt className="text-muted-foreground">{t("migration.design.waves")}</dt>
                    <dd>{reviewed.waves.length}</dd>
                    <dt className="text-muted-foreground">{t("migration.form.predecessors")}</dt>
                    <dd>{reviewed.revoke_predecessors ? t("migration.form.predecessorsRevoked") : t("migration.form.predecessorsKept")}</dd>
                  </dl>
                  <Button className="mt-4" type="button" loading={busy} onClick={() => void perform("start")}>
                    {t("migration.design.startRun")}
                  </Button>
                </div>
              ) : null}
            </section>
          )}
        </div>
      </MigrationDisclosure>

      <MigrationDisclosure
        title={t("migration.design.disclosure.history")}
        open={open.history}
        onToggle={(value) => setOpen((current) => ({ ...current, history: value }))}
      >
        {runs.loading ? (
          <LoadingState>{t("migration.design.checkingRuns")}</LoadingState>
        ) : runItems.length === 0 ? (
          <EmptyState title={t("migration.design.noRuns")}>{t("migration.design.noRunsHistory")}</EmptyState>
        ) : (
          <div className="grid gap-4">
            {runItems.map((run) => (
              <article key={run.id} className="rounded-panel border border-border bg-muted/20 p-4">
                <h2 className="text-title font-semibold">{run.plan_id || run.id}</h2>
                <p className="mt-1 text-caption text-muted-foreground">
                  <code className="break-all">{run.id}</code> · {run.status}
                </p>
                {run.revoke_predecessors ? <p className="mt-1 text-caption">{t("migration.form.predecessorsRevoked")}</p> : null}
                {run.require_observed_traffic ? (
                  <p className="mt-1 text-caption">
                    {t("migration.design.trafficGate", { minutes: String(Math.max(1, Math.round((run.observed_traffic_window_seconds ?? 0) / 60))) })}
                  </p>
                ) : null}
                {run.pause_reason ? (
                  <p className="mt-2 text-sm text-status-warning">{t("migration.design.pausedBecause", { reason: run.pause_reason })}</p>
                ) : null}
                {run.halt_reason ? <p className="mt-2 text-sm text-status-warning">{run.halt_reason}</p> : null}
                {run.status === "halted" ? <p className="mt-1 text-caption text-muted-foreground">{t("migration.design.haltedNext")}</p> : null}
                {run.end_reason ? <p className="mt-2 text-sm">{t("migration.design.endedBecause", { reason: run.end_reason })}</p> : null}
                {run.waiting?.length ? <MigrationWaiting waiting={run.waiting} /> : null}
                <ol className="mt-4 grid gap-3">
                  {run.waves.map((wave) => {
                    const verification = waveVerification(wave);
                    return (
                      <li key={wave.id} className="rounded-control border border-border bg-card p-3">
                        <h3 className="font-semibold">
                          {wave.id} · {wave.phase}
                        </h3>
                        <p className="mt-1 text-caption text-muted-foreground">
                          {t("migration.design.waveProgress", {
                            members: String(wave.members.length),
                            percent: String(verification.percent),
                            verified: String(verification.verified),
                            total: String(verification.total),
                          })}
                        </p>
                        <ul className="mt-3 grid gap-3">
                          {wave.members.map((member) => (
                            <MigrationMemberEvidence key={member.identity_id} member={member} requireTraffic={Boolean(run.require_observed_traffic)} />
                          ))}
                        </ul>
                      </li>
                    );
                  })}
                </ol>
                <div className="mt-4 flex flex-wrap gap-2">
                  {run.status === "running" ? (
                    <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void perform("pause", run)}>
                      {t("migration.design.pauseRun")}
                    </Button>
                  ) : null}
                  {run.status === "paused" ? (
                    <Button type="button" size="sm" disabled={busy} onClick={() => void perform("resume", run)}>
                      {t("migration.design.resumeRun")}
                    </Button>
                  ) : null}
                  {canRollback(run.status) ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive-outline"
                      disabled={busy}
                      onClick={() => {
                        setRollbackRefused(false);
                        setRollbackRun(run);
                      }}
                    >
                      {t("migration.design.reviewRollback")}
                    </Button>
                  ) : null}
                  {run.status === "halted" ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={busy}
                      onClick={() => {
                        setEndReason("");
                        setEndingRun(run);
                      }}
                    >
                      {t("migration.design.endRun")}
                    </Button>
                  ) : null}
                </div>
              </article>
            ))}
          </div>
        )}
      </MigrationDisclosure>

      <Dialog
        open={Boolean(rollbackRun)}
        onClose={() => !busy && setRollbackRun(null)}
        titleId="migration-rollback-title"
        descriptionId="migration-rollback-description"
        role="alertdialog"
        initialFocusRef={confirmRollbackRef}
        closeOnBackdropClick={!busy}
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative w-full max-w-lg rounded-panel border border-border bg-card shadow-elevation2"
      >
        <div className="p-5">
          <h2 id="migration-rollback-title" className="text-title font-semibold">
            {t("migration.design.confirmRollbackTitle", { plan: rollbackRun?.plan_id || rollbackRun?.id || "" })}
          </h2>
          <p id="migration-rollback-description" className="mt-2 text-sm text-muted-foreground">
            {t("migration.design.confirmRollbackBody")}
          </p>
          {rollbackRun ? <MigrationRollbackReview runId={rollbackRun.id} onRefused={setRollbackRefused} /> : null}
          <div className="mt-5 flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={() => setRollbackRun(null)}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button
              ref={confirmRollbackRef}
              type="button"
              variant="destructive-outline"
              loading={busy}
              disabled={rollbackRefused}
              onClick={() => rollbackRun && void perform("rollback", rollbackRun)}
            >
              {t("migration.design.confirmRollback")}
            </Button>
          </div>
        </div>
      </Dialog>

      <Dialog
        open={Boolean(endingRun)}
        onClose={() => !busy && setEndingRun(null)}
        titleId="migration-end-title"
        descriptionId="migration-end-description"
        closeOnBackdropClick={!busy}
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative w-full max-w-lg rounded-panel border border-border bg-card shadow-elevation2"
      >
        <form
          className="p-5"
          onSubmit={(event) => {
            event.preventDefault();
            if (endingRun) void perform("end", endingRun);
          }}
        >
          <h2 id="migration-end-title" className="text-title font-semibold">
            {t("migration.design.endTitle", { plan: endingRun?.plan_id || endingRun?.id || "" })}
          </h2>
          <p id="migration-end-description" className="mt-2 text-sm text-muted-foreground">
            {t("migration.design.endBody")}
          </p>
          <label className="mt-3 grid gap-1 text-sm font-medium" htmlFor="migration-end-reason">
            {t("migration.design.endReason")}
            <Textarea
              id="migration-end-reason"
              required
              value={endReason}
              onChange={(event) => setEndReason(event.target.value)}
              className="min-h-20 font-normal"
            />
          </label>
          <div className="mt-5 flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={() => setEndingRun(null)}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button type="submit" loading={busy} disabled={endReason.trim() === ""}>
              {t("migration.design.endRun")}
            </Button>
          </div>
        </form>
      </Dialog>
    </section>
  );
}

function MigrationDisclosure({
  title,
  open,
  onToggle,
  children,
  keepMounted = false,
}: {
  title: string;
  open: boolean;
  onToggle: (open: boolean) => void;
  children: ReactNode;
  keepMounted?: boolean;
}) {
  const [openedOnce, setOpenedOnce] = useState(open);
  return (
    <details
      className="rounded-panel border border-border bg-card shadow-elevation1"
      open={open}
      onToggle={(event) => {
        if (event.currentTarget.open) setOpenedOnce(true);
        onToggle(event.currentTarget.open);
      }}
    >
      <summary className="cursor-pointer px-4 py-3 font-semibold text-foreground">{title}</summary>
      <div className="border-t border-border p-4">{open || (keepMounted && openedOnce) ? children : null}</div>
    </details>
  );
}

function MigrationMemberEvidence({ member, requireTraffic }: { member: MigrationRun["waves"][number]["members"][number]; requireTraffic: boolean }) {
  const { t, formatDateTime } = useTranslation();
  // X3-L3: the observed-traffic gate, member by member.
  const traffic =
    member.traffic_verdict === "verified"
      ? t("migration.design.trafficObserved")
      : member.traffic_verdict === "failed"
        ? t("migration.design.trafficNotObserved")
        : member.successor_verdict === "verified" && member.live_verified_at
          ? t("migration.design.trafficWaiting", { at: formatDateTime(member.live_verified_at) })
          : t("migration.design.trafficNotLive");
  const binding = member.binding as Partial<MigrationRun["waves"][number]["members"][number]["binding"]>;
  const mapping = [binding.connector, binding.target].filter(Boolean).join(" → ") || t("migration.design.notReturned");
  const trust = `${member.trust_verdict || t("migration.design.notObserved")} / ${member.successor_verdict || t("migration.design.notObserved")}`;
  const rollback = `${member.rollback_trust_verdict || t("migration.design.notObserved")} / ${member.rollback_successor_verdict || t("migration.design.notObserved")}`;
  return (
    <li className="grid gap-2 rounded-control border border-border p-3 text-sm">
      <strong className="break-all">{member.identity_id}</strong>
      <dl className="grid gap-1 text-caption md:grid-cols-[11rem_minmax(0,1fr)]">
        <dt className="text-muted-foreground">{t("migration.design.sourceMapping")}</dt>
        <dd className="break-all">{mapping}</dd>
        <dt className="text-muted-foreground">{t("migration.design.currentFingerprint")}</dt>
        <dd className="break-all font-mono text-xs">{binding.predecessor_fingerprint || t("migration.design.notReturned")}</dd>
        <dt className="text-muted-foreground">{t("migration.design.executesOn")}</dt>
        <dd>
          {binding.execution_model === "appliance"
            ? t("migration.design.executesOnAppliance")
            : binding.execution_model === "cloud_store"
              ? t("migration.design.executesOnControlPlane")
              : t("migration.design.executesOnHost")}
        </dd>
        {binding.execution_model === "cloud_store" ? (
          <>
            <dt className="text-muted-foreground">{t("migration.design.cloudGate")}</dt>
            <dd className="break-all">
              {binding.verify_address ? t("migration.design.cloudGateEndpoint", { address: binding.verify_address }) : t("migration.design.cloudGateStoreOnly")}
            </dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">{t("migration.design.predecessorIssuer")}</dt>
        <dd className="break-all">
          {binding.predecessor_external_ca_id
            ? t("migration.design.predecessorExternal", { id: binding.predecessor_external_ca_id })
            : binding.predecessor_source || t("migration.design.notReturned")}
        </dd>
        <dt className="text-muted-foreground">{t("migration.design.nextFingerprint")}</dt>
        <dd className="break-all font-mono text-xs">{binding.successor_fingerprint || t("migration.design.notObserved")}</dd>
        <dt className="text-muted-foreground">{t("migration.design.trustEvidence")}</dt>
        <dd>{binding.trust_already_held ? t("migration.trust.held", { reason: binding.trust_already_held }) : trust}</dd>
        <dt className="text-muted-foreground">{t("migration.design.rollbackEvidence")}</dt>
        <dd>
          {rollback}
          {member.kept_successor ? <p className="text-status-warning">{t("migration.rollback.kept", { reason: member.kept_successor })}</p> : null}
        </dd>
        {requireTraffic ? (
          <>
            <dt className="text-muted-foreground">{t("migration.design.trafficEvidence")}</dt>
            <dd className={member.traffic_verdict === "failed" ? "text-status-warning" : undefined}>{traffic}</dd>
          </>
        ) : null}
      </dl>
    </li>
  );
}

function MigrationWaiting({ waiting }: { waiting: NonNullable<MigrationRun["waiting"]> }) {
  const { t, formatDateTime } = useTranslation();
  return (
    <div className="mt-3 rounded-control border border-status-warning/40 bg-status-warning/10 p-3 text-sm">
      <h3 className="font-semibold">{t("migration.waiting.title")}</h3>
      <ul className="mt-2 grid gap-1">
        {waiting.map((step) => (
          <li key={`${step.wave_id}:${step.identity_id}:${step.job_kind}`}>
            <strong>{step.service}</strong>
            <span className="block">{step.detail}</span>
            {step.since ? (
              <span className="block text-caption text-muted-foreground">{t("migration.waiting.since", { at: formatDateTime(step.since) })}</span>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

// What each service gets back, read before the rollback is confirmed.
function MigrationRollbackReview({ runId, onRefused }: { runId: string; onRefused: (refused: boolean) => void }) {
  const { t, formatDateTime } = useTranslation();
  const detail = useApiQuery(["migration-run", runId, "rollback"], async () => {
    const run = await api.migrationRun(runId);
    onRefused(Boolean(run.rollback_preview?.refused));
    return run;
  });
  if (detail.loading) return <LoadingState>{t("migration.rollback.loading")}</LoadingState>;
  const preview = detail.data?.rollback_preview;
  if (!preview) return <p className="mt-3 text-sm text-status-warning">{t("migration.rollback.unavailable")}</p>;
  return (
    <div className="mt-3 max-h-64 overflow-y-auto text-sm">
      {preview.refused ? <p className="text-status-warning">{preview.refused}</p> : null}
      <ul className="grid gap-2">
        {preview.services.map((row) => (
          <li key={row.identity_id} className="rounded-control border border-border p-2">
            <strong className="break-all">
              {row.identity_name || row.identity_id} · {row.service}
            </strong>
            <p className="break-all text-caption text-muted-foreground">
              {t("migration.rollback.certificate", {
                serial: row.serial || row.fingerprint,
                issuer: row.issuer || t("migration.design.notReturned"),
                end: row.not_after ? formatDateTime(row.not_after) : t("migration.design.notReturned"),
              })}
            </p>
            <p className={row.goes_back ? "text-caption" : "text-caption text-status-warning"}>{row.detail}</p>
          </li>
        ))}
      </ul>
    </div>
  );
}

function canRollback(status: MigrationRun["status"]): boolean {
  return status === "running" || status === "paused" || status === "halted" || status === "complete";
}

function assessmentMatchesRequest(assessment: MigrationAssessment, request: MigrationRunStartRequest): boolean {
  if (assessment.plan_id !== request.plan_id || assessment.waves.length !== request.waves.length) return false;
  // A switch's review must have listed what it revokes (P3-L4).
  if (Boolean(assessment.revoke_predecessors) !== Boolean(request.revoke_predecessors)) return false;
  return assessment.waves.every((assessedWave) => {
    const requestedWave = request.waves.find((wave) => wave.id === assessedWave.id && wave.ordinal === assessedWave.ordinal);
    if (!requestedWave) return false;
    const assessedMembers = [...assessedWave.members].sort();
    const requestedMembers = requestedWave.members.map((member) => member.identity_id).sort();
    return assessedMembers.length === requestedMembers.length && assessedMembers.every((member, index) => member === requestedMembers[index]);
  });
}

function waveVerification(wave: MigrationRun["waves"][number]): { percent: number; verified: number; total: number } {
  const total = wave.members.length * 2;
  const verified = wave.members.reduce(
    (count, member) => count + Number(member.trust_verdict === "verified") + Number(member.successor_verdict === "verified"),
    0,
  );
  return { verified, total, percent: total === 0 ? 0 : Math.floor((verified * 100) / total) };
}

export default Migration;
