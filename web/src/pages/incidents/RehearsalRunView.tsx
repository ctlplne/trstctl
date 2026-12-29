import { CredentialChip } from "@/components/CredentialChip";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { StatusBadge } from "@/components/StatusBadge";
import { Eyebrow, Num } from "@/components/typography";
import { useTranslation } from "@/i18n/I18nProvider";
import type { RehearsalRun } from "@/lib/api-types.gen";
import { claimsLive, liveClaimIsBacked, rehearsalRunLabel } from "@/lib/rehearsalsApi";
import type { StatusTone } from "@/lib/statusVocab";
import { modeHelp, modeName, sourceName } from "./rehearsalCopy";
import { who } from "@/lib/people";

type StepRow = {
  index: number;
  action: string;
  target?: string;
  expected: string;
  observed?: string;
  source?: RehearsalRun["observations"][number]["source"];
  receipt?: string;
};

/** Only a live run that matched wears the success color. A mocked or previewed
 * success is informational, so it cannot be mistaken for production evidence. */
export function runTone(run: Pick<RehearsalRun, "mode" | "verdict" | "status" | "observations">): StatusTone {
  if (run.status === "running" || !run.verdict) return "neutral";
  if (run.verdict === "matched") return run.mode === "live_observation" && liveClaimIsBacked(run) ? "success" : "info";
  return run.verdict === "diverged" ? "warning" : "critical";
}

export function RehearsalLabel({ run }: { run: RehearsalRun }) {
  return <StatusBadge value={run.verdict ?? run.status} label={rehearsalRunLabel(run)} tone={runTone(run)} />;
}

/** One run read as a comparison: what each step was expected to do against
 * what it was seen to do, with the source of every observation. */
export function RehearsalRunView({ run }: { run: RehearsalRun }) {
  const { t, formatDateTime } = useTranslation();
  const rows: StepRow[] = run.expected.map((step, position) => {
    const observation = run.observations.find((candidate) => candidate.step === position + 1);
    return {
      index: position + 1,
      action: step.action,
      target: step.target,
      expected: step.expect,
      observed: observation?.effect,
      source: observation?.source,
      receipt: observation?.receipt,
    };
  });
  const columns: Array<DataGridColumn<StepRow>> = [
    { id: "step", header: t("incidents.rehearsal.run.step"), cell: (row) => <Num>{row.index}</Num> },
    {
      id: "action",
      header: t("incidents.rehearsal.run.action"),
      cell: (row) => (
        <span className="grid gap-0.5">
          <span className="font-mono text-xs">{row.action}</span>
          {row.target ? <CredentialChip value={row.target} label={t("incidents.rehearsal.run.target")} /> : null}
        </span>
      ),
    },
    { id: "expected", header: t("incidents.rehearsal.run.expected"), cell: (row) => <span className="font-mono text-xs">{row.expected}</span> },
    {
      id: "observed",
      header: t("incidents.rehearsal.run.observed"),
      cell: (row) =>
        row.observed ? (
          <span className="font-mono text-xs">{row.observed}</span>
        ) : (
          <span className="text-muted-foreground">{t("incidents.rehearsal.run.notObserved")}</span>
        ),
    },
    { id: "source", header: t("incidents.rehearsal.run.source"), cell: (row) => (row.source ? t(sourceName[row.source]) : "-") },
    {
      id: "receipt",
      header: t("incidents.rehearsal.run.receipt"),
      cell: (row) => (row.receipt ? <CredentialChip value={row.receipt} label={t("incidents.rehearsal.run.receipt")} /> : "-"),
    },
    {
      id: "result",
      header: t("incidents.rehearsal.run.result"),
      cell: (row) =>
        row.observed === undefined ? (
          <StatusBadge value="not-observed" label={t("incidents.rehearsal.run.notObserved")} tone="warning" />
        ) : row.observed === row.expected ? (
          <StatusBadge value="same" label={t("incidents.rehearsal.run.same")} tone="neutral" />
        ) : (
          <StatusBadge value="differs" label={t("incidents.rehearsal.run.differs")} tone="warning" />
        ),
    },
  ];

  return (
    <div className="grid gap-4">
      <div className="grid gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <RehearsalLabel run={run} />
          <span className="text-sm font-medium">{t(modeName[run.mode])}</span>
        </div>
        <p className="max-w-3xl text-sm text-muted-foreground">{t(modeHelp[run.mode])}</p>
        {claimsLive(run) && !liveClaimIsBacked(run) ? (
          <p role="alert" className="rounded-control border border-status-warning/40 bg-status-warning/10 p-3 text-sm">
            {t("incidents.rehearsal.run.liveNotBacked")}
          </p>
        ) : null}
        {run.detail ? <p className="text-sm">{run.detail}</p> : null}
        {run.status === "running" ? (
          <p role="status" className="text-sm text-muted-foreground">
            {t("incidents.rehearsal.run.running")}
          </p>
        ) : null}
      </div>
      <DataGrid
        ariaLabel={t("incidents.rehearsal.run.stepsLabel")}
        rows={rows}
        columns={columns}
        getRowId={(row) => String(row.index)}
        virtualization={false}
      />
      <dl className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
        <div>
          <Eyebrow as="dt">{t("incidents.rehearsal.run.candidate")}</Eyebrow>
          <dd className="break-all font-mono text-xs">
            {run.candidate.revision
              ? t("incidents.rehearsal.run.candidateAt", { kind: run.candidate.kind, ref: run.candidate.ref, revision: run.candidate.revision })
              : t("incidents.rehearsal.run.candidateValue", { kind: run.candidate.kind, ref: run.candidate.ref })}
          </dd>
        </div>
        <div>
          <Eyebrow as="dt">{t("incidents.rehearsal.run.revision")}</Eyebrow>
          <dd>
            <Num>{run.scenario_revision}</Num>
          </dd>
        </div>
        <div>
          <Eyebrow as="dt">{t("incidents.rehearsal.run.dataSet")}</Eyebrow>
          <dd>
            <CredentialChip value={run.data_set_digest} label={t("incidents.rehearsal.run.dataSet")} />
          </dd>
        </div>
        <div>
          <Eyebrow as="dt">{t("incidents.rehearsal.run.toolVersion")}</Eyebrow>
          <dd>
            <Num>{run.tool_version}</Num>
          </dd>
        </div>
        <div>
          <Eyebrow as="dt">{t("incidents.rehearsal.run.started")}</Eyebrow>
          <dd>
            <Num>{formatDateTime(run.started_at)}</Num>
            {run.started_by ? (
              <span className="ms-2 text-muted-foreground">{t("incidents.rehearsal.run.startedBy", { who: who(run.started_by, run.started_by_person) })}</span>
            ) : null}
          </dd>
        </div>
        {run.completed_at ? (
          <div>
            <Eyebrow as="dt">{t("incidents.rehearsal.run.completed")}</Eyebrow>
            <dd>
              <Num>{formatDateTime(run.completed_at)}</Num>
            </dd>
          </div>
        ) : null}
        {Object.keys(run.connector_versions).length > 0 ? (
          <div className="sm:col-span-2 lg:col-span-3">
            <Eyebrow as="dt">{t("incidents.rehearsal.run.connectors")}</Eyebrow>
            <dd className="font-mono text-xs">
              {Object.entries(run.connector_versions)
                .map(([name, version]) => `${name} ${String(version)}`)
                .join(" · ")}
            </dd>
          </div>
        ) : null}
      </dl>
    </div>
  );
}
