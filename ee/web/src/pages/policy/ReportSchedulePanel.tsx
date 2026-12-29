// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { useState, type FormEvent } from "react";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import type { PaidPanelProps } from "@/edition/types";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { api, type ComplianceReportSchedulePreview, type ComplianceReportScheduleRequest } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useFeatureMode } from "@/lib/featureMode";
import { complianceFrameworks, frameworkLabel, type ComplianceFramework } from "@/pages/policy/complianceFrameworks";
import { LicenseNotice } from "../../components/LicenseNotice";
import { ComplianceDispatchFields, ComplianceScheduleReview, complianceDispatchRequest, emptyComplianceDispatchForm } from "./ComplianceScheduleParts";

type ComplianceReportType = ComplianceReportScheduleRequest["report_type"];

const complianceReportTypes: Array<{
  id: ComplianceReportType;
  labelKey: MessageKey;
}> = [
  { id: "inventory_snapshot", labelKey: "policy.reportType.inventorySnapshot" },
  {
    id: "framework_evidence_pack",
    labelKey: "policy.reportType.frameworkEvidencePack",
  },
  { id: "cbom_posture", labelKey: "policy.reportType.cbomPosture" },
  { id: "audit_summary", labelKey: "policy.reportType.auditSummary" },
  {
    id: "nhi_compliance_mapping",
    labelKey: "policy.reportType.nhiComplianceMapping",
  },
  { id: "crypto_risk", labelKey: "policy.reportType.cryptoRisk" },
  { id: "customer_assurance", labelKey: "policy.reportType.customerAssurance" },
  { id: "lifecycle_evidence", labelKey: "policy.reportType.lifecycleEvidence" },
  { id: "access_evidence", labelKey: "policy.reportType.accessEvidence" },
  { id: "rotation_evidence", labelKey: "policy.reportType.rotationEvidence" },
  {
    id: "incident_response_evidence",
    labelKey: "policy.reportType.incidentResponseEvidence",
  },
  {
    id: "qualification_evidence",
    labelKey: "policy.reportType.qualificationEvidence",
  },
];

/** The place on the Policy page where a new report schedule is made. */
export function ReportSchedulePanel({ onCreated }: PaidPanelProps["policy.reportSchedule"]) {
  const { t } = useTranslation();
  const mode = useFeatureMode("audit_compliance");
  if (mode === null) return null;
  if (mode === "off") return <LicenseNotice>{t("license.needed.reportSchedules")}</LicenseNotice>;
  if (mode === "read_only") return <LicenseNotice>{t("license.lapsed.reportSchedules")}</LicenseNotice>;
  return <ScheduleForm onCreated={onCreated} />;
}

function ScheduleForm({ onCreated }: PaidPanelProps["policy.reportSchedule"]) {
  const { formatDate, t } = useTranslation();
  const [scheduleForm, setScheduleForm] = useState({
    name: "Quarterly SOC 2 inventory",
    framework: "soc2" as ComplianceFramework,
    reportType: "inventory_snapshot" as ComplianceReportType,
    intervalDays: "90",
    recipientRef: "",
    ...emptyComplianceDispatchForm,
  });
  const [scheduleAction, setScheduleAction] = useState<"preview" | "create" | null>(null);
  const [schedulePreview, setSchedulePreview] = useState<ComplianceReportSchedulePreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  function scheduleRequest(): ComplianceReportScheduleRequest | null {
    const intervalDays = Number.parseInt(scheduleForm.intervalDays, 10);
    if (!Number.isFinite(intervalDays) || intervalDays < 1 || intervalDays > 366) {
      setError(t("policy.reporting.intervalError"));
      return null;
    }
    const dispatch = complianceDispatchRequest(scheduleForm);
    const recipient = scheduleForm.recipientRef.trim();
    return {
      name: scheduleForm.name.trim(),
      framework: scheduleForm.framework,
      report_type: scheduleForm.reportType,
      interval_seconds: intervalDays * 24 * 60 * 60,
      enabled: true,
      delivery: "audit_export",
      recipient_ref: recipient === "" ? undefined : recipient,
      ...(dispatch ? { dispatch } : {}),
    };
  }

  async function previewReportSchedule() {
    setScheduleAction("preview");
    setError(null);
    setNotice(null);
    setSchedulePreview(null);
    const request = scheduleRequest();
    if (!request) {
      setScheduleAction(null);
      return;
    }
    try {
      setSchedulePreview(await api.previewComplianceReportSchedule(request));
    } catch (err) {
      setError(apiProblemMessage(err, t("policy.reporting.reviewFailed")));
    } finally {
      setScheduleAction(null);
    }
  }

  async function createReportSchedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!schedulePreview?.ready) {
      setError(t("policy.reporting.reviewRequired"));
      return;
    }
    setScheduleAction("create");
    setError(null);
    setNotice(null);
    const request = scheduleRequest();
    if (!request) {
      setScheduleAction(null);
      return;
    }
    try {
      const schedule = await api.createComplianceReportSchedule(request);
      setNotice(
        t("policy.reporting.scheduled", {
          name: schedule.name,
          date: formatDate(schedule.next_run_at),
        }),
      );
      setSchedulePreview(null);
      onCreated();
    } catch (err) {
      setError(apiProblemMessage(err, t("policy.reporting.createFailed")));
    } finally {
      setScheduleAction(null);
    }
  }

  return (
    <>
      {error && <ErrorState title={t("policy.reporting.unavailableTitle")}>{error}</ErrorState>}
      <form
        className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-3 rounded-md border border-border p-4 text-sm lg:grid-cols-6"
        onSubmit={(event) => void createReportSchedule(event)}
      >
        <label className="grid gap-1 lg:col-span-2">
          <span className="font-medium">{t("policy.reporting.schedule")}</span>
          <input
            className="min-h-10 rounded-md border border-border bg-background px-3 py-2"
            value={scheduleForm.name}
            onChange={(event) => {
              setSchedulePreview(null);
              setScheduleForm((current) => ({
                ...current,
                name: event.target.value,
              }));
            }}
          />
        </label>
        <label className="grid gap-1">
          <span className="font-medium">{t("policy.reporting.framework")}</span>
          <select
            className="min-h-10 rounded-md border border-border bg-background px-3 py-2"
            value={scheduleForm.framework}
            onChange={(event) => {
              setSchedulePreview(null);
              setScheduleForm((current) => ({
                ...current,
                framework: event.target.value as ComplianceFramework,
              }));
            }}
          >
            {complianceFrameworks.map((framework) => (
              <option key={framework.id} value={framework.id}>
                {frameworkLabel(framework.id, t)}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1">
          <span className="font-medium">{t("policy.reporting.reportType")}</span>
          <select
            className="min-h-10 rounded-md border border-border bg-background px-3 py-2"
            value={scheduleForm.reportType}
            onChange={(event) => {
              setSchedulePreview(null);
              setScheduleForm((current) => ({
                ...current,
                reportType: event.target.value as ComplianceReportType,
              }));
            }}
          >
            {complianceReportTypes.map((reportType) => (
              <option key={reportType.id} value={reportType.id}>
                {t(reportType.labelKey)}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1">
          <span className="font-medium">{t("policy.reporting.cadenceDays")}</span>
          <input
            className="min-h-10 rounded-md border border-border bg-background px-3 py-2"
            inputMode="numeric"
            pattern="[0-9]*"
            value={scheduleForm.intervalDays}
            onChange={(event) => {
              setSchedulePreview(null);
              setScheduleForm((current) => ({
                ...current,
                intervalDays: event.target.value,
              }));
            }}
          />
        </label>
        <label className="grid gap-1">
          <span className="font-medium">{t("policy.reporting.recipientRef")}</span>
          <input
            className="min-h-10 rounded-md border border-border bg-background px-3 py-2"
            value={scheduleForm.recipientRef}
            onChange={(event) => {
              setSchedulePreview(null);
              setScheduleForm((current) => ({
                ...current,
                recipientRef: event.target.value,
              }));
            }}
          />
        </label>
        <ComplianceDispatchFields
          form={scheduleForm}
          onChange={(patch) => {
            setSchedulePreview(null);
            setScheduleForm((current) => ({ ...current, ...patch }));
          }}
        />
        <div className="flex flex-wrap items-end gap-2 lg:col-span-6">
          <Button type="button" variant="outline" onClick={() => void previewReportSchedule()} disabled={scheduleAction !== null}>
            {scheduleAction === "preview" ? t("policy.reporting.reviewing") : t("policy.reporting.review")}
          </Button>
          <Button type="submit" disabled={scheduleAction !== null || !schedulePreview?.ready}>
            {scheduleAction === "create" ? t("policy.reporting.scheduling") : t("policy.reporting.createSchedule")}
          </Button>
        </div>
      </form>
      {schedulePreview && <ComplianceScheduleReview preview={schedulePreview} />}
      {notice && (
        <p className="rounded-md border border-border bg-muted p-3 text-sm" role="status">
          {notice}
        </p>
      )}
    </>
  );
}
