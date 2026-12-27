import { ConfirmChange } from "@/components/ConfirmChange";
import { Fragment, useState } from "react";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import { Button } from "@/components/ui/button";
import { PaidPanel } from "@/edition/PaidPanel";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { api, type ComplianceInventoryReport, type ComplianceReportSchedule, type NHIComplianceReport } from "@/lib/api";
import { useFeatureMode } from "@/lib/featureMode";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { who } from "@/lib/people";

// A208: the state of the legal hold a report hold sets in the archive bucket.
const storageHoldMessageKeys: Record<string, MessageKey> = {
  pending: "policy.reporting.storageHoldPending",
  applied: "policy.reporting.storageHoldApplied",
  release_pending: "policy.reporting.storageHoldReleasePending",
  released: "policy.reporting.storageHoldReleased",
  failed: "policy.reporting.storageHoldFailed",
};

// A206-L1: why the report retention's removal of a report keeps failing.
const removalFailureMessageKeys: Record<string, MessageKey> = {
  refused: "policy.reporting.removalRefused",
  kept: "policy.reporting.removalKept",
  unconfirmed: "policy.reporting.removalUnconfirmed",
  timeout: "policy.reporting.removalTimeout",
  failed: "policy.reporting.removalFailed",
};

const reportTypeMessageKeys: Record<string, MessageKey> = {
  inventory_snapshot: "policy.reportType.inventorySnapshot",
  framework_evidence_pack: "policy.reportType.frameworkEvidencePack",
  cbom_posture: "policy.reportType.cbomPosture",
  audit_summary: "policy.reportType.auditSummary",
  nhi_compliance_mapping: "policy.reportType.nhiComplianceMapping",
  crypto_risk: "policy.reportType.cryptoRisk",
  customer_assurance: "policy.reportType.customerAssurance",
  lifecycle_evidence: "policy.reportType.lifecycleEvidence",
  access_evidence: "policy.reportType.accessEvidence",
  rotation_evidence: "policy.reportType.rotationEvidence",
  incident_response_evidence: "policy.reportType.incidentResponseEvidence",
  qualification_evidence: "policy.reportType.qualificationEvidence",
};

// Resuming a schedule and retrying a run make new reports, which needs a current license. Pausing,
// reading, holding and downloading what exists never does.
function useNewReportsAllowed(): boolean {
  const mode = useFeatureMode("audit_compliance");
  return mode === null || mode === "enabled";
}

export function ComplianceInventoryReportPanel({
  report,
  schedules,
  scheduleAction,
  onToggleSchedule,
  onScheduleRunRequested,
}: {
  report: ComplianceInventoryReport;
  schedules: ComplianceReportSchedule[];
  scheduleAction: string | null;
  onToggleSchedule: (schedule: ComplianceReportSchedule) => void;
  onScheduleRunRequested?: (schedule: ComplianceReportSchedule) => void;
}) {
  const { formatDate, formatDateTime, t } = useTranslation();
  const rows = schedules.length > 0 ? schedules : report.schedules;
  const [expandedSchedule, setExpandedSchedule] = useState<string | null>(null);
  const newReports = useNewReportsAllowed();

  return (
    <section aria-labelledby="compliance-inventory-report-heading" className="ui-panel min-w-0 p-comfortable text-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id="compliance-inventory-report-heading" className="text-title font-semibold">
            {t("policy.reporting.heading")}
          </h3>
          <p className="mt-1 text-muted-foreground">
            {t("policy.reporting.generated", { capability: report.capability, date: formatDate(report.generated_at) })}
          </p>
        </div>
        <span className="rounded-md border border-border px-3 py-2 font-mono text-xs">{t("policy.reporting.auditExport")}</span>
      </div>

      <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Metric label={t("policy.reporting.inventoryRows")} value={String(report.summary.inventory_rows)} />
        <Metric label={t("policy.reporting.certificates")} value={String(report.summary.certificates)} />
        <Metric label={t("policy.reporting.cryptoAssets")} value={String(report.summary.crypto_assets)} />
        <Metric label={t("policy.reporting.discoverySchedules")} value={String(report.summary.discovery_schedules)} />
        <Metric label={t("policy.reporting.frameworks")} value={String(report.summary.frameworks_supported)} />
        <Metric label={t("policy.reporting.reportTypes")} value={String(report.summary.report_types_supported)} />
        <Metric label={t("policy.reporting.schedules")} value={String(report.summary.report_schedules)} />
        <Metric label={t("policy.reporting.enabledSchedules")} value={String(report.summary.enabled_report_schedules)} />
      </dl>

      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <EvidenceList title={t("policy.reporting.reportTypeList")} items={report.report_types.map((reportType) => reportTypeLabel(reportType, t))} />
        <EvidenceList title={t("policy.reporting.routeList")} items={report.routes} />
      </div>

      {rows.length > 0 ? (
        <ScrollableTableRegion className="mt-4" label={t("policy.reporting.tableCaption")}>
          <table className="ui-table min-w-3xl">
            <caption className="sr-only">{t("policy.reporting.tableCaption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("policy.reporting.schedule")}</th>
                <th scope="col">{t("policy.reporting.framework")}</th>
                <th scope="col">{t("policy.reporting.type")}</th>
                <th scope="col">{t("policy.reporting.cadence")}</th>
                <th scope="col">{t("policy.reporting.nextRun")}</th>
                <th scope="col">{t("policy.reporting.recovery")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((schedule) => {
                const overdue = scheduleOverdueAtReportTime(schedule, report.generated_at);
                return (
                  <Fragment key={schedule.id}>
                    <tr>
                      <td>
                        <p className="font-medium">{schedule.name}</p>
                        {schedule.recipient_ref && <p className="mt-1 font-mono text-xs text-muted-foreground">{schedule.recipient_ref}</p>}
                        {schedule.dispatch && (
                          <p className="mt-1 text-xs text-muted-foreground">
                            {t("policy.reporting.announcedOn", { targets: dispatchTargets(schedule.dispatch) })}
                          </p>
                        )}
                      </td>
                      <td>{schedule.framework}</td>
                      <td>{reportTypeLabel(schedule.report_type, t)}</td>
                      <td>{formatScheduleCadence(schedule.interval_seconds)}</td>
                      <td>
                        {schedule.enabled ? formatDateTime(schedule.next_run_at) : t("policy.reporting.noDueWhilePaused")}
                        {overdue && <strong className="mt-1 block text-destructive">{t("policy.reporting.overdue")}</strong>}
                      </td>
                      <td>
                        {(schedule.enabled || newReports) && (
                          <Button type="button" variant="outline" onClick={() => onToggleSchedule(schedule)} disabled={scheduleAction !== null}>
                            {scheduleAction === `${schedule.enabled ? "pause" : "resume"}:${schedule.id}`
                              ? schedule.enabled
                                ? t("policy.reporting.pausing")
                                : t("policy.reporting.resuming")
                              : schedule.enabled
                                ? t("policy.reporting.pause")
                                : t("policy.reporting.resume")}
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="outline"
                          className="ml-2"
                          aria-expanded={expandedSchedule === schedule.id}
                          onClick={() => setExpandedSchedule(expandedSchedule === schedule.id ? null : schedule.id)}
                        >
                          {t("policy.reporting.runs")}
                        </Button>
                        <PaidPanel place="policy.reportRunNow" props={{ schedule, onRequested: onScheduleRunRequested }} />
                      </td>
                    </tr>
                    {expandedSchedule === schedule.id && (
                      <tr>
                        <td colSpan={6}>
                          <ScheduledReportRuns schedule={schedule} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </ScrollableTableRegion>
      ) : (
        <p className="mt-4 rounded-md border border-border p-3 text-muted-foreground">{t("policy.reporting.empty")}</p>
      )}
    </section>
  );
}

// Compare two server-supplied timestamps. The browser clock can be wrong, so an
// operator sees "overdue" only when the fresh inventory report itself was
// generated after the schedule's next due time.
export function scheduleOverdueAtReportTime(schedule: ComplianceReportSchedule, reportGeneratedAt: string): boolean {
  if (!schedule.enabled) return false;
  const due = Date.parse(schedule.next_run_at);
  const observed = Date.parse(reportGeneratedAt);
  return Number.isFinite(due) && Number.isFinite(observed) && due < observed;
}

// A103: where a schedule (or one of its completed runs) announces a report.
export function dispatchTargets(dispatch: { channels?: string[]; ticket?: { table?: string } }): string {
  const targets = [...(dispatch.channels ?? [])];
  if (dispatch.ticket) targets.push(`ServiceNow ${dispatch.ticket.table ?? "incident"}`);
  return targets.join(", ");
}

function ScheduledReportRuns({ schedule }: { schedule: ComplianceReportSchedule }) {
  const { formatDateTime, t } = useTranslation();
  const queryClient = useQueryClient();
  const [cursors, setCursors] = useState<string[]>([""]);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [holdFor, setHoldFor] = useState<string | null>(null);
  const [holdReason, setHoldReason] = useState("");
  const [releaseFor, setReleaseFor] = useState<string | null>(null);
  const newReports = useNewReportsAllowed();
  const cursor = cursors[cursors.length - 1];
  const key = ["compliance-report-runs", schedule.id, cursor];
  const runs = useApiQuery(key, () => api.complianceReportRuns(schedule.id, { limit: 10, cursor: cursor || undefined }), { live: { intervalMs: 60_000 } });

  async function act(id: string, action: "requeue" | "download" | "hold" | "release", reason = "") {
    setBusy(id);
    setNotice(null);
    try {
      if (action === "requeue") {
        await api.requeueComplianceReportRun(id);
        await queryClient.invalidateQueries({ queryKey: ["compliance-report-runs", schedule.id] });
        setNotice(t("policy.reporting.requeued"));
      } else if (action === "hold") {
        await api.placeComplianceReportLegalHold(id, { reason: holdReason.trim() });
        setHoldFor(null);
        setHoldReason("");
        await queryClient.invalidateQueries({ queryKey: ["compliance-report-runs", schedule.id] });
        setNotice(t("policy.reporting.held"));
      } else if (action === "release") {
        await api.releaseComplianceReportLegalHold(id, reason);
        await queryClient.invalidateQueries({ queryKey: ["compliance-report-runs", schedule.id] });
        setNotice(t("policy.reporting.released"));
      } else {
        setNotice(t("policy.reporting.downloaded", { filename: await api.downloadScheduledReport(id) }));
      }
    } catch (error) {
      setNotice(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(null);
    }
  }

  return (
    <section aria-label={t("policy.reporting.runs")} className="rounded-md border border-border bg-muted/30 p-3">
      <div className="flex items-center justify-between gap-2">
        <h4 className="font-semibold">{t("policy.reporting.runs")}</h4>
        <Button type="button" variant="outline" onClick={runs.refetch}>
          {t("policy.reporting.refreshRuns")}
        </Button>
      </div>
      <PaidPanel place="policy.reportSigningKey" props={{}} />
      {runs.loading && <p role="status">{t("policy.reporting.loadingRuns")}</p>}
      {runs.error && (
        <p role="alert" className="text-destructive">
          {runs.error}
        </p>
      )}
      {runs.data && runs.data.items.length === 0 && <p>{t("policy.reporting.noRuns")}</p>}
      {runs.data?.items.map((run) => (
        <div key={run.id} className="mt-2 grid gap-2 border-t border-border pt-2 lg:grid-cols-[1fr_1fr_auto] lg:items-center">
          <div>
            <strong>{formatDateTime(run.due_at)}</strong>
            <p className="font-mono text-xs">{run.id}</p>
          </div>
          <div>
            <p>{t("policy.reporting.runState", { status: run.status, attempt: run.attempt })}</p>
            {run.error_code && (
              <>
                <p className="text-destructive">{run.error_code}</p>
                <p className="text-sm text-muted-foreground">
                  {run.error_code === "signer_unavailable" ? t("policy.reporting.signerUnavailableRecovery") : t("policy.reporting.runFailureRecovery")}
                </p>
              </>
            )}
            {run.next_attempt_at && <p>{t("policy.reporting.retryAt", { date: formatDateTime(run.next_attempt_at) })}</p>}
            {run.artifact_digest && (
              <p className="break-all font-mono text-xs">
                {t("policy.reporting.digest")}: {run.artifact_digest}
              </p>
            )}
            {run.dispatch && dispatchTargets(run.dispatch) !== "" && (
              <p className="text-sm text-muted-foreground">{t("policy.reporting.runAnnounced", { targets: dispatchTargets(run.dispatch) })}</p>
            )}
            {run.dispatch?.ticket_skipped && (
              <p className="text-sm text-destructive">{t("policy.reporting.ticketSkipped", { reason: run.dispatch.ticket_skipped })}</p>
            )}
            {run.legal_hold && (
              <p className="text-sm">
                {t("policy.reporting.legalHold", {
                  by: who(run.legal_hold.by, run.legal_hold.by_person),
                  date: formatDateTime(run.legal_hold.at),
                  reason: run.legal_hold.reason,
                })}
              </p>
            )}
            {run.legal_hold?.storage && (
              <p className="text-sm text-muted-foreground">
                {t(storageHoldMessageKeys[run.legal_hold.storage.status] ?? "policy.reporting.storageHoldPending", {
                  detail: run.legal_hold.storage.detail ?? "",
                })}
              </p>
            )}
            {run.artifact_expired_at && (
              <p className="text-sm text-muted-foreground">{t("policy.reporting.reportRemoved", { date: formatDateTime(run.artifact_expired_at) })}</p>
            )}
            {run.artifact_removal_deferred_until && !run.artifact_expired_at && (
              <p className="text-sm text-muted-foreground">
                {t("policy.reporting.removalDeferred", { date: formatDateTime(run.artifact_removal_deferred_until) })}
              </p>
            )}
            {run.artifact_removal_failure && !run.artifact_expired_at && (
              <>
                <p className="text-sm text-destructive">
                  {t(removalFailureMessageKeys[run.artifact_removal_failure.reason] ?? "policy.reporting.removalFailed")}
                </p>
                <p className="text-sm text-muted-foreground">
                  {run.artifact_removal_failure.retrying && run.artifact_removal_failure.next_attempt_at
                    ? t("policy.reporting.removalRetrying", {
                        attempts: run.artifact_removal_failure.attempts,
                        date: formatDateTime(run.artifact_removal_failure.next_attempt_at),
                      })
                    : t("policy.reporting.removalStopped", { attempts: run.artifact_removal_failure.attempts })}
                </p>
              </>
            )}
            {holdFor === run.id && (
              <form
                className="mt-2 grid gap-2"
                onSubmit={(event) => {
                  event.preventDefault();
                  void act(run.id, "hold");
                }}
              >
                <label className="grid gap-1 text-sm">
                  {t("policy.reporting.holdReason")}
                  <input
                    className="rounded-md border border-border bg-background px-2 py-1"
                    value={holdReason}
                    maxLength={512}
                    onChange={(event) => setHoldReason(event.target.value)}
                  />
                </label>
                <div className="flex gap-2">
                  <Button type="submit" disabled={busy !== null || holdReason.trim() === ""}>
                    {t("policy.reporting.confirmHold")}
                  </Button>
                  <Button type="button" variant="outline" onClick={() => setHoldFor(null)}>
                    {t("policy.reporting.cancelHold")}
                  </Button>
                </div>
              </form>
            )}
          </div>
          <div className="flex gap-2">
            {run.status === "completed" && !run.artifact_expired_at && (
              <Button type="button" variant="outline" disabled={busy !== null} onClick={() => void act(run.id, "download")}>
                {t("policy.reporting.downloadRun")}
              </Button>
            )}
            {run.status === "completed" && !run.artifact_expired_at && !run.legal_hold && holdFor !== run.id && (
              <Button
                type="button"
                variant="outline"
                disabled={busy !== null}
                onClick={() => {
                  setHoldFor(run.id);
                  setHoldReason("");
                }}
              >
                {t("policy.reporting.placeHold")}
              </Button>
            )}
            {run.legal_hold && (
              <Button type="button" variant="outline" disabled={busy !== null} onClick={() => setReleaseFor(run.id)}>
                {t("policy.reporting.releaseHold")}
              </Button>
            )}
            {run.status === "failed" && newReports && (
              <Button type="button" variant="outline" disabled={busy !== null} onClick={() => void act(run.id, "requeue")}>
                {t("policy.reporting.requeueRun")}
              </Button>
            )}
          </div>
        </div>
      ))}
      {releaseFor ? (
        <ConfirmChange
          title={t("policy.reporting.releaseHold")}
          changes={[t("governance.hold.releases")]}
          confirm={t("governance.rule.confirm")}
          onClose={() => setReleaseFor(null)}
          onConfirm={(reason) => {
            const id = releaseFor;
            setReleaseFor(null);
            void act(id, "release", reason);
          }}
        />
      ) : null}
      <div className="mt-2 flex gap-2">
        {cursors.length > 1 && (
          <Button type="button" variant="outline" onClick={() => setCursors(cursors.slice(0, -1))}>
            {t("policy.reporting.previousRuns")}
          </Button>
        )}
        {runs.data?.next_cursor && (
          <Button type="button" variant="outline" onClick={() => setCursors([...cursors, runs.data!.next_cursor!])}>
            {t("policy.reporting.nextRuns")}
          </Button>
        )}
      </div>
      {notice && (
        <p role="status" className="mt-2">
          {notice}
        </p>
      )}
    </section>
  );
}

export function NHIComplianceReportPanel({ report }: { report: NHIComplianceReport }) {
  const { formatDate, t } = useTranslation();
  const controlsMore = useShowMore(report.controls, 8);
  const controlRows = controlsMore.visible;

  return (
    <section aria-labelledby="nhi-compliance-report-heading" className="ui-panel min-w-0 p-comfortable text-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id="nhi-compliance-report-heading" className="text-title font-semibold">
            {t("policy.nhiCompliance.heading")}
          </h3>
          <p className="mt-1 text-muted-foreground">
            {t("policy.nhiCompliance.generated", {
              capability: report.capability,
              date: formatDate(report.generated_at),
              state: report.audit_ready ? t("policy.nhiCompliance.auditReady") : t("policy.nhiCompliance.draft"),
            })}
          </p>
        </div>
        <span className="rounded-md border border-border px-3 py-2 font-mono text-xs">{report.format}</span>
      </div>

      <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Metric label={t("policy.nhiCompliance.nhiRows")} value={String(report.summary.total_nhis)} />
        <Metric label={t("policy.nhiCompliance.frameworks")} value={String(report.summary.frameworks_supported)} />
        <Metric label={t("policy.nhiCompliance.mappedControls")} value={String(report.summary.controls_mapped)} />
        <Metric label={t("policy.nhiCompliance.overprivileged")} value={String(report.summary.overprivileged_findings)} />
        <Metric label={t("policy.nhiCompliance.staleFindings")} value={String(report.summary.stale_findings)} />
        <Metric label={t("policy.nhiCompliance.staticCredentials")} value={String(report.summary.static_credential_findings)} />
        <Metric label={t("policy.nhiCompliance.evidenceRefs")} value={String(report.summary.audit_evidence_refs)} />
        <Metric label={t("policy.nhiCompliance.attestations")} value={String(report.summary.operator_attestation_needed)} />
      </dl>

      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <EvidenceList title={t("policy.nhiCompliance.frameworkList")} items={report.frameworks.map((framework) => `${framework.name} ${framework.version}`)} />
        <EvidenceList title={t("policy.nhiCompliance.evidenceRoutes")} items={report.routes} />
      </div>

      {controlRows.length > 0 && (
        <ScrollableTableRegion className="mt-4" label={t("policy.nhiCompliance.tableCaption")}>
          <table className="ui-table min-w-232">
            <caption className="sr-only">{t("policy.nhiCompliance.tableCaption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("policy.nhiCompliance.frameworkColumn")}</th>
                <th scope="col">{t("policy.nhiCompliance.controlColumn")}</th>
                <th scope="col">{t("policy.nhiCompliance.statusColumn")}</th>
                <th scope="col">{t("policy.nhiCompliance.evidenceColumn")}</th>
              </tr>
            </thead>
            <tbody>
              {controlRows.map((control, index) => (
                <tr key={`${control.framework}:${control.control_id}`} {...controlsMore.itemProps(index)} className="align-top">
                  <td>{control.framework}</td>
                  <td>
                    <p className="font-medium">{control.title}</p>
                    <p className="mt-1 font-mono text-xs text-muted-foreground">{control.control_id}</p>
                  </td>
                  <td>
                    <p>{control.status}</p>
                    <p className="mt-1 text-xs text-muted-foreground">{t("policy.nhiCompliance.mappedSignals", { count: control.finding_count })}</p>
                  </td>
                  <td>{control.evidence_refs.join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollableTableRegion>
      )}
      <ShowMore state={controlsMore} />

      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <EvidenceList title={t("policy.reporting.reportTypeList")} items={report.report_types.map((reportType) => reportTypeLabel(reportType, t))} />
        <EvidenceList title={t("policy.nhiCompliance.residualAttestations")} items={report.residuals} />
      </div>
    </section>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="font-medium text-muted-foreground">{label}</dt>
      <dd className="text-base font-semibold">{value}</dd>
    </div>
  );
}

export function EvidenceList({ items, title }: { items: string[]; title: string }) {
  return (
    <div role="group" aria-label={title} className="rounded-md border border-border p-3">
      <p className="font-medium">{title}</p>
      {items.length > 0 ? (
        <ul className="mt-2 grid gap-1 text-muted-foreground">
          {items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-muted-foreground">{translateNow("source.no.labels.in.this.pack.afb9ef5039")}</p>
      )}
    </div>
  );
}

function reportTypeLabel(value: string, t: (key: MessageKey) => string): string {
  const key = reportTypeMessageKeys[value];
  return key ? t(key) : value;
}

// API schedules may be hourly or use an exact second interval. Never round a
// valid cadence to zero days: operators use this value to judge missed runs.
export function formatScheduleCadence(seconds: number): string {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return "-";
  const units: Array<[number, string]> = [
    [86400, "d"],
    [3600, "h"],
    [60, "m"],
    [1, "s"],
  ];
  let remaining = seconds;
  const parts: string[] = [];
  for (const [size, label] of units) {
    const count = Math.floor(remaining / size);
    if (count > 0) parts.push(`${count}${label}`);
    remaining %= size;
  }
  return parts.join(" ");
}
