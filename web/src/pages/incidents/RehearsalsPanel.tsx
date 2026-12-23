import { useRef, useState } from "react";
import { FlaskConical, Pencil, Play, Plus } from "lucide-react";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { Eyebrow, Num } from "@/components/typography";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { RehearsalRun, RehearsalScenario } from "@/lib/api-types.gen";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { gridReadState, readOutcome } from "@/lib/readOutcome";
import { listRehearsalRuns, listRehearsalScenarios, rehearsalModes, startRehearsalRun, type RehearsalMode } from "@/lib/rehearsalsApi";
import { useRetryKey } from "@/lib/useRetryKey";
import { candidateName, kindHelp, kindName, modeHelp, modeName } from "./rehearsalCopy";
import { RehearsalLabel, RehearsalRunView } from "./RehearsalRunView";
import { RehearsalScenarioWizard } from "./RehearsalScenarioWizard";

const scenariosKey = ["rehearsal-scenarios"] as const;

type View = { kind: "list" } | { kind: "wizard"; scenario: RehearsalScenario | null } | { kind: "scenario"; id: string };

/** Failure rehearsals: save a failure to rehearse, replay it in one of four
 * modes and read the run as expected against observed. The label of a run is
 * its mode's own word, so a mocked success never looks live. */
export function RehearsalsPanel() {
  const { t, formatDateTime } = useTranslation();
  const queryClient = useQueryClient();
  const canRead = useCan("incidents:read");
  const canWrite = useCan("incidents:write");
  const canRun = useCan("incidents:game-day");
  const canSandbox = useCan("connectors:write");
  const [view, setView] = useState<View>({ kind: "list" });
  const [notice, setNotice] = useState<string | null>(null);

  const scenarios = useApiQuery(scenariosKey, ({ signal }) => listRehearsalScenarios(signal), { enabled: canRead, retry: false });
  const rows = scenarios.data?.scenarios ?? [];
  const read = readOutcome(scenarios.errorValue, canRead);
  const current = view.kind === "scenario" ? (rows.find((scenario) => scenario.id === view.id) ?? null) : null;

  const columns: Array<DataGridColumn<RehearsalScenario>> = [
    { id: "name", header: t("incidents.rehearsal.list.name"), cell: (scenario) => <span className="font-medium">{scenario.name}</span> },
    { id: "kind", header: t("incidents.rehearsal.list.kind"), cell: (scenario) => t(kindName[scenario.kind]) },
    {
      id: "candidate",
      header: t("incidents.rehearsal.list.candidate"),
      cell: (scenario) => (
        <span className="grid gap-0.5">
          <span className="text-xs text-muted-foreground">{t(candidateName[scenario.candidate.kind])}</span>
          <span className="break-all font-mono text-xs">{scenario.candidate.ref}</span>
        </span>
      ),
    },
    { id: "revision", header: t("incidents.rehearsal.list.revision"), cell: (scenario) => <Num>{scenario.revision}</Num> },
    { id: "updated", header: t("incidents.rehearsal.list.updated"), cell: (scenario) => <Num>{formatDateTime(scenario.updated_at)}</Num> },
    {
      id: "open",
      header: <span className="sr-only">{t("incidents.rehearsal.list.actions")}</span>,
      cell: (scenario) => (
        <Button
          type="button"
          size="sm"
          variant="outline"
          aria-label={t("incidents.rehearsal.list.openNamed", { name: scenario.name })}
          onClick={() => setView({ kind: "scenario", id: scenario.id })}
        >
          {t("incidents.rehearsal.list.open")}
        </Button>
      ),
    },
  ];

  if (view.kind === "wizard") {
    return (
      <section aria-labelledby="rehearsals-heading" className="grid gap-3">
        <h2 id="rehearsals-heading" className="text-title font-semibold">
          {view.scenario ? t("incidents.rehearsal.reviseHeading", { name: view.scenario.name }) : t("incidents.rehearsal.newHeading")}
        </h2>
        <RehearsalScenarioWizard
          key={view.scenario?.id ?? "new"}
          scenario={view.scenario}
          onCancel={() => setView(view.scenario ? { kind: "scenario", id: view.scenario.id } : { kind: "list" })}
          onDone={(saved) => {
            void queryClient.invalidateQueries({ queryKey: scenariosKey });
            setNotice(
              view.scenario
                ? t("incidents.rehearsal.revised", { name: saved.name, revision: saved.revision })
                : t("incidents.rehearsal.saved", { name: saved.name }),
            );
            setView({ kind: "scenario", id: saved.id });
          }}
        />
      </section>
    );
  }

  if (view.kind === "scenario") {
    return (
      <ScenarioView
        scenario={current}
        loading={scenarios.loading}
        notice={notice}
        canWrite={canWrite}
        canRun={canRun}
        canSandbox={canSandbox}
        onBack={() => {
          setNotice(null);
          setView({ kind: "list" });
        }}
        onRevise={(scenario) => setView({ kind: "wizard", scenario })}
      />
    );
  }

  return (
    <section aria-labelledby="rehearsals-heading" className="grid gap-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-1">
          <h2 id="rehearsals-heading" className="text-title font-semibold">
            {t("incidents.rehearsal.heading")}
          </h2>
          <p className="max-w-3xl text-sm text-muted-foreground">{t("incidents.rehearsal.description")}</p>
        </div>
        {canWrite ? (
          <Button type="button" onClick={() => setView({ kind: "wizard", scenario: null })}>
            <Plus className="h-4 w-4" aria-hidden="true" />
            {t("incidents.rehearsal.new")}
          </Button>
        ) : null}
      </div>
      {!canWrite ? <p className="text-caption text-muted-foreground">{t("incidents.rehearsal.writeDenied")}</p> : null}
      <DataGrid
        ariaLabel={t("incidents.rehearsal.gridLabel")}
        rows={rows}
        columns={columns}
        getRowId={(scenario) => scenario.id}
        virtualization={false}
        state={gridReadState(read, scenarios.loading)}
        stateTitle={
          read === "unavailable"
            ? t("incidents.rehearsal.unavailable")
            : read === "failed"
              ? t("incidents.rehearsal.loadFailed")
              : t("incidents.rehearsal.none")
        }
        stateMessage={
          read === "denied"
            ? t("incidents.rehearsal.readDeniedDetail")
            : read === "unavailable"
              ? t("incidents.rehearsal.unavailableDetail")
              : (scenarios.error ?? t("incidents.rehearsal.noneDetail"))
        }
      />
    </section>
  );
}

function ScenarioView({
  scenario,
  loading,
  notice,
  canWrite,
  canRun,
  canSandbox,
  onBack,
  onRevise,
}: {
  scenario: RehearsalScenario | null;
  loading: boolean;
  notice: string | null;
  canWrite: boolean;
  canRun: boolean;
  canSandbox: boolean;
  onBack: () => void;
  onRevise: (scenario: RehearsalScenario) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const queryClient = useQueryClient();
  const runs = useApiQuery(["rehearsal-runs", scenario?.id ?? ""], ({ signal }) => listRehearsalRuns(scenario?.id ?? "", signal), {
    enabled: scenario !== null,
    retry: false,
  });
  const runRows = runs.data?.runs ?? [];
  const runsRead = readOutcome(runs.errorValue, true);
  const [selectedRunID, setSelectedRunID] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [mode, setMode] = useState<RehearsalMode>("mocked_rehearsal");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submitting = useRef(false);
  const openerRef = useRef<HTMLButtonElement>(null);
  const retry = useRetryKey();
  const selectedRun = runRows.find((run) => run.id === (selectedRunID ?? runRows[0]?.id)) ?? null;

  if (!scenario) {
    return (
      <section aria-labelledby="rehearsals-heading" className="grid gap-3">
        <h2 id="rehearsals-heading" className="text-title font-semibold">
          {t("incidents.rehearsal.heading")}
        </h2>
        <p className="text-sm text-muted-foreground">{loading ? t("incidents.rehearsal.loading") : t("incidents.rehearsal.gone")}</p>
        <div>
          <Button type="button" variant="outline" onClick={onBack}>
            {t("incidents.rehearsal.back")}
          </Button>
        </div>
      </section>
    );
  }

  async function start() {
    if (!scenario || submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError(null);
    try {
      const run = await startRehearsalRun(scenario.id, mode, retry.keyFor([scenario.id, scenario.revision, mode]));
      retry.finish();
      queryClient.setQueryData<{ runs: RehearsalRun[] }>(["rehearsal-runs", scenario.id], (existing) => ({
        runs: [run, ...(existing?.runs ?? [])],
      }));
      void queryClient.invalidateQueries({ queryKey: ["rehearsal-runs", scenario.id] });
      setSelectedRunID(run.id);
      setStarting(false);
    } catch (failure) {
      setError(apiProblemMessage(failure, t("incidents.rehearsal.run.startFailed")));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  const stepColumns: Array<DataGridColumn<{ n: number; action: string; target?: string; expect: string }>> = [
    { id: "n", header: t("incidents.rehearsal.run.step"), cell: (row) => <Num>{row.n}</Num> },
    { id: "action", header: t("incidents.rehearsal.run.action"), cell: (row) => <span className="font-mono text-xs">{row.action}</span> },
    { id: "expect", header: t("incidents.rehearsal.run.expected"), cell: (row) => <span className="font-mono text-xs">{row.expect}</span> },
    {
      id: "target",
      header: t("incidents.rehearsal.run.target"),
      cell: (row) => (row.target ? <span className="break-all font-mono text-xs">{row.target}</span> : "-"),
    },
  ];
  const runColumns: Array<DataGridColumn<RehearsalRun>> = [
    { id: "started", header: t("incidents.rehearsal.run.started"), cell: (run) => <Num>{formatDateTime(run.started_at)}</Num> },
    { id: "mode", header: t("incidents.rehearsal.run.mode"), cell: (run) => t(modeName[run.mode]) },
    { id: "label", header: t("incidents.rehearsal.run.label"), cell: (run) => <RehearsalLabel run={run} /> },
    { id: "revision", header: t("incidents.rehearsal.run.revision"), cell: (run) => <Num>{run.scenario_revision}</Num> },
    {
      id: "open",
      header: <span className="sr-only">{t("incidents.rehearsal.list.actions")}</span>,
      cell: (run) => (
        <Button type="button" size="sm" variant={selectedRun?.id === run.id ? "default" : "outline"} onClick={() => setSelectedRunID(run.id)}>
          {t("incidents.rehearsal.run.read")}
        </Button>
      ),
    },
  ];

  return (
    <>
      <section aria-labelledby="rehearsals-heading" className="grid gap-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="grid gap-1">
            <h2 id="rehearsals-heading" className="text-title font-semibold">
              {scenario.name}
            </h2>
            <p className="max-w-3xl text-sm text-muted-foreground">{t(kindHelp[scenario.kind])}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={onBack}>
              {t("incidents.rehearsal.back")}
            </Button>
            {canWrite ? (
              <Button type="button" variant="outline" onClick={() => onRevise(scenario)}>
                <Pencil className="h-4 w-4" aria-hidden="true" />
                {t("incidents.rehearsal.revise")}
              </Button>
            ) : null}
            {canRun ? (
              <Button
                ref={openerRef}
                type="button"
                onClick={() => {
                  setError(null);
                  setStarting(true);
                }}
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                {t("incidents.rehearsal.run.start")}
              </Button>
            ) : null}
          </div>
        </div>
        {notice ? (
          <p role="status" className="rounded-control border border-status-success/30 bg-status-success/10 p-3 text-sm">
            {notice}
          </p>
        ) : null}
        {!canRun ? <p className="text-caption text-muted-foreground">{t("incidents.rehearsal.run.denied")}</p> : null}
        <dl className="grid gap-3 text-sm sm:grid-cols-3">
          <div>
            <Eyebrow as="dt">{t("incidents.rehearsal.list.candidate")}</Eyebrow>
            <dd className="break-all">
              {t(candidateName[scenario.candidate.kind])}: <span className="font-mono text-xs">{scenario.candidate.ref}</span>
            </dd>
          </div>
          <div>
            <Eyebrow as="dt">{t("incidents.rehearsal.list.revision")}</Eyebrow>
            <dd>
              <Num>{scenario.revision}</Num>
            </dd>
          </div>
          <div>
            <Eyebrow as="dt">{t("incidents.rehearsal.view.dataSet")}</Eyebrow>
            <dd>
              {scenario.data_set.kind === "identities"
                ? t("incidents.rehearsal.wizard.reviewIdentities", { count: scenario.data_set.identity_ids?.length ?? 0 })
                : t("incidents.rehearsal.wizard.reviewFailure", { source: scenario.data_set.failure?.source ?? "", ref: scenario.data_set.failure?.ref ?? "" })}
            </dd>
          </div>
        </dl>
        <div className="grid gap-2">
          <h3 className="text-body font-semibold">{t("incidents.rehearsal.view.steps")}</h3>
          <DataGrid
            ariaLabel={t("incidents.rehearsal.view.stepsLabel")}
            rows={scenario.steps.map((step, index) => ({ n: index + 1, ...step }))}
            columns={stepColumns}
            getRowId={(row) => String(row.n)}
            virtualization={false}
          />
        </div>
        <div className="grid gap-2">
          <h3 className="text-body font-semibold">{t("incidents.rehearsal.run.heading")}</h3>
          <DataGrid
            ariaLabel={t("incidents.rehearsal.run.gridLabel")}
            rows={runRows}
            columns={runColumns}
            getRowId={(run) => run.id}
            virtualization={false}
            state={gridReadState(runsRead, runs.loading)}
            stateTitle={
              runsRead === "unavailable"
                ? t("incidents.rehearsal.unavailable")
                : runsRead === "failed"
                  ? t("incidents.rehearsal.run.loadFailed")
                  : t("incidents.rehearsal.run.none")
            }
            stateMessage={
              runsRead === "denied"
                ? t("incidents.rehearsal.readDeniedDetail")
                : runsRead === "unavailable"
                  ? t("incidents.rehearsal.unavailableDetail")
                  : (runs.error ?? t("incidents.rehearsal.run.noneDetail"))
            }
          />
        </div>
        {selectedRun ? (
          <div className="grid gap-2 border-t border-border pt-4" aria-labelledby="rehearsal-run-heading" role="region">
            <h3 id="rehearsal-run-heading" className="text-body font-semibold">
              {t("incidents.rehearsal.run.readHeading")}
            </h3>
            <RehearsalRunView run={selectedRun} />
            {selectedRun.status === "running" ? (
              <div>
                <Button type="button" variant="outline" onClick={() => runs.refetch()}>
                  {t("incidents.rehearsal.run.refresh")}
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      <Dialog
        open={starting}
        onClose={() => (busy ? undefined : setStarting(false))}
        titleId="rehearsal-start-title"
        descriptionId="rehearsal-start-description"
        returnFocusRef={openerRef}
      >
        <div className="grid gap-1">
          <h2 id="rehearsal-start-title" className="flex items-center gap-2 text-title font-semibold">
            <FlaskConical className="h-5 w-5" aria-hidden="true" />
            {t("incidents.rehearsal.run.startTitle", { name: scenario.name })}
          </h2>
          <p id="rehearsal-start-description" className="text-sm text-muted-foreground">
            {t("incidents.rehearsal.run.startDescription", { revision: scenario.revision })}
          </p>
        </div>
        <Field label={t("incidents.rehearsal.run.mode")} description={t(modeHelp[mode])}>
          {(control) => (
            <Select {...control} value={mode} onChange={(event) => setMode(event.target.value as RehearsalMode)}>
              {rehearsalModes.map((candidate) => (
                <option key={candidate} value={candidate} disabled={candidate === "sandbox_execution" && !canSandbox}>
                  {t(modeName[candidate])}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {!canSandbox ? <p className="text-caption text-muted-foreground">{t("incidents.rehearsal.run.sandboxDenied")}</p> : null}
        {error ? <ErrorState title={t("incidents.rehearsal.run.refused")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="outline" disabled={busy} onClick={() => setStarting(false)}>
            {t("incidents.rehearsal.run.cancel")}
          </Button>
          <Button type="button" loading={busy} disabled={busy} onClick={() => void start()}>
            {t("incidents.rehearsal.run.confirm", { mode: t(modeName[mode]) })}
          </Button>
        </div>
      </Dialog>
    </>
  );
}
