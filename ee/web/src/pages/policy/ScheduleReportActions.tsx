// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { CredentialChip } from "@/components/CredentialChip";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import type { ComplianceReportSchedule } from "@/lib/api-types.gen";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useFeatureMode } from "@/lib/featureMode";
import { reportSigningKey, runReportScheduleNow, saveTextFile } from "@/lib/reportsApi";

/** Makes an enabled schedule due now. The signed run itself is made by the
 * report worker on its next pass, so this confirms the request, not a report. */
export function ScheduleRunNow({ schedule, onRequested }: { schedule: ComplianceReportSchedule; onRequested?: (schedule: ComplianceReportSchedule) => void }) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [requested, setRequested] = useState(false);
  const key = useRef("");
  const inFlight = useRef(false);
  const opener = useRef<HTMLButtonElement>(null);
  const mode = useFeatureMode("audit_compliance");

  // A run is a new report: after a license lapses, the schedule panel says why it is gone.
  if (mode !== "enabled" || !schedule.enabled || !hasPermission(user, "audit:write")) return null;

  async function confirm() {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      const changed = await runReportScheduleNow(schedule.id, key.current);
      setOpen(false);
      setRequested(true);
      onRequested?.(changed);
    } catch (err) {
      setError(apiProblemMessage(err, t("policy.reporting.runNow.failed")));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return (
    <>
      <Button
        ref={opener}
        type="button"
        variant="outline"
        className="ml-2"
        aria-label={t("policy.reporting.runNow.open", { name: schedule.name })}
        onClick={() => {
          key.current = newIdempotencyKey();
          setError(null);
          setRequested(false);
          setOpen(true);
        }}
      >
        {t("policy.reporting.runNow.action")}
      </Button>
      {requested ? (
        <p role="status" className="mt-1 text-caption text-muted-foreground">
          {t("policy.reporting.runNow.requested", { name: schedule.name })}
        </p>
      ) : null}
      <Dialog
        open={open}
        onClose={() => {
          if (!busy) setOpen(false);
        }}
        returnFocusRef={opener}
        titleId={`run-now-${schedule.id}-heading`}
        descriptionId={`run-now-${schedule.id}-body`}
      >
        <h3 id={`run-now-${schedule.id}-heading`} className="text-title">
          {t("policy.reporting.runNow.title", { name: schedule.name })}
        </h3>
        <div id={`run-now-${schedule.id}-body`} className="grid gap-2">
          <p>
            {t("policy.reporting.runNow.body", {
              due: formatDateTime(schedule.next_run_at),
            })}
          </p>
          {schedule.dispatch ? <p className="text-muted-foreground">{t("policy.reporting.runNow.dispatch")}</p> : null}
          <p className="text-muted-foreground">{t("policy.reporting.runNow.once")}</p>
        </div>
        {error ? <ErrorState title={t("policy.reporting.runNow.failed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="button" loading={busy} onClick={() => void confirm()}>
            {t("policy.reporting.runNow.confirm")}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setOpen(false)}>
            {t("policy.reporting.runNow.cancel")}
          </Button>
        </div>
      </Dialog>
    </>
  );
}

/** The public half of the key scheduled reports are signed with. Saving it is
 * a read; the fingerprint is shown so it can be compared over another channel. */
export function ReportSigningKeyDownload() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<{ name: string; sha256: string } | null>(null);
  const inFlight = useRef(false);
  const mode = useFeatureMode("audit_compliance");

  // The key checks reports that exist, so it stays after a license lapses.
  if (mode === null || mode === "off" || !hasPermission(user, "audit:read")) return null;

  async function download() {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    setSaved(null);
    try {
      const key = await reportSigningKey();
      setSaved({
        name: saveTextFile("trstctl-report-signing-key.pem", "application/x-pem-file", key.public_key_pem),
        sha256: key.sha256,
      });
    } catch (err) {
      setError(apiProblemMessage(err, t("policy.reporting.signingKey.failed")));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-2 border-b border-border pb-3">
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" variant="outline" loading={busy} onClick={() => void download()}>
          {t("policy.reporting.signingKey.action")}
        </Button>
        <p className="max-w-3xl text-muted-foreground">{t("policy.reporting.signingKey.purpose")}</p>
      </div>
      {error ? <ErrorState title={t("policy.reporting.signingKey.failed")}>{error}</ErrorState> : null}
      {saved ? (
        <div className="flex flex-wrap items-center gap-2">
          <p role="status">{t("policy.reporting.signingKey.saved", { name: saved.name })}</p>
          <CredentialChip value={saved.sha256} label={t("policy.reporting.signingKey.fingerprint")} />
        </div>
      ) : null}
    </div>
  );
}
