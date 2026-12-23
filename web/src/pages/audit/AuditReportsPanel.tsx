import { useMemo, useRef, useState, type FormEvent } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { LoadingState, PermissionDeniedState, UnavailableState, ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { hasPermission } from "@/lib/access";
import type { CryptoRiskReport, CustomerAssuranceReport, EvidenceReport } from "@/lib/api-types.gen";
import { ApiError, isAccessDenied } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery } from "@/lib/query";
import {
  cryptoRiskExport,
  cryptoRiskReport,
  customerAssuranceReport,
  defaultAssuranceDays,
  defaultEvidenceDays,
  evidenceReport,
  evidenceReportKinds,
  maxAssuranceDays,
  maxEvidenceWindowDays,
  safeDownloadName,
  saveTextFile,
} from "@/lib/reportsApi";
import { AssuranceResult, CryptoRiskResult, EvidenceResult } from "./ReportResults";

type EvidenceKind = (typeof evidenceReportKinds)[number];
type Choice = "customer_assurance" | "crypto_risk" | EvidenceKind;

const choiceLabels: Record<Choice, MessageKey> = {
  customer_assurance: "audit.reports.choice.customerAssurance",
  crypto_risk: "audit.reports.choice.cryptoRisk",
  lifecycle_evidence: "audit.reports.choice.lifecycle",
  access_evidence: "audit.reports.choice.access",
  rotation_evidence: "audit.reports.choice.rotation",
  incident_response_evidence: "audit.reports.choice.incidentResponse",
  qualification_evidence: "audit.reports.choice.qualification",
};

const choiceHelp: Record<Choice, MessageKey> = {
  customer_assurance: "audit.reports.help.customerAssurance",
  crypto_risk: "audit.reports.help.cryptoRisk",
  lifecycle_evidence: "audit.reports.help.lifecycle",
  access_evidence: "audit.reports.help.access",
  rotation_evidence: "audit.reports.help.rotation",
  incident_response_evidence: "audit.reports.help.incidentResponse",
  qualification_evidence: "audit.reports.help.qualification",
};

const choiceOrder: Choice[] = ["customer_assurance", "crypto_risk", ...evidenceReportKinds];
const dayMs = 86_400_000;

type Request = { choice: "customer_assurance"; days: number } | { choice: "crypto_risk" } | { choice: EvidenceKind; from: string; through: string };

type Result =
  | { choice: "customer_assurance"; report: CustomerAssuranceReport }
  | { choice: "crypto_risk"; report: CryptoRiskReport }
  | { choice: EvidenceKind; report: EvidenceReport };

function isoDay(date: Date): string {
  return date.toISOString().slice(0, 10);
}

/** The window the form's two days name, in UTC: from the start of the first day
 * through the end of the last, never later than now. Null when it is not a
 * window the server accepts. */
export function evidenceWindowFor(fromDay: string, throughDay: string, now: Date): { from: string; through: string } | "order" | "long" | "invalid" {
  const start = Date.parse(`${fromDay}T00:00:00Z`);
  const lastDay = Date.parse(`${throughDay}T00:00:00Z`);
  if (!Number.isFinite(start) || !Number.isFinite(lastDay)) return "invalid";
  const end = Math.min(lastDay + dayMs, now.getTime());
  if (end <= start) return "order";
  if (end - start > maxEvidenceWindowDays * dayMs) return "long";
  return { from: new Date(start).toISOString(), through: new Date(end).toISOString() };
}

function load(request: Request, signal: AbortSignal): Promise<Result> {
  switch (request.choice) {
    case "customer_assurance":
      return customerAssuranceReport(request.days, signal).then((report) => ({ choice: request.choice, report }));
    case "crypto_risk":
      return cryptoRiskReport(signal).then((report) => ({ choice: request.choice, report }));
    default: {
      const { choice, from, through } = request;
      return evidenceReport(choice, { from, through }, signal).then((report) => ({ choice, report }));
    }
  }
}

/** Reports an auditor or manager reads on demand and keeps as a file. Nothing
 * here changes state; the server renders every figure. */
export function AuditReportsPanel() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const canAudit = hasPermission(user, "audit:read");
  const canRisk = hasPermission(user, "risk:read");
  const choices = useMemo(() => choiceOrder.filter((choice) => (choice === "crypto_risk" ? canRisk : canAudit)), [canAudit, canRisk]);
  const today = isoDay(new Date());
  const [picked, setPicked] = useState<Choice | null>(null);
  const [days, setDays] = useState(String(defaultAssuranceDays));
  const [fromDay, setFromDay] = useState(() => isoDay(new Date(Date.now() - (defaultEvidenceDays - 1) * dayMs)));
  const [throughDay, setThroughDay] = useState(today);
  const [request, setRequest] = useState<{ value: Request; nonce: number } | null>(null);
  const [fieldError, setFieldError] = useState<{ field: "days" | "from" | "through"; message: string } | null>(null);
  const choice = picked && choices.includes(picked) ? picked : (choices[0] ?? null);

  const query = useApiQuery<Result>(
    ["audit", "reports", user?.tenant_id ?? null, user?.subject ?? null, request?.nonce ?? 0, request?.value ?? null],
    ({ signal }) => load(request!.value, signal),
    { enabled: request !== null, retry: false, gcTime: 0 },
  );

  if (choices.length === 0) {
    return (
      <section aria-labelledby="audit-reports-heading" className="grid gap-2 text-sm">
        <h2 id="audit-reports-heading" className="text-title font-semibold">
          {t("audit.reports.heading")}
        </h2>
        <PermissionDeniedState>{t("audit.reports.noPermission")}</PermissionDeniedState>
      </section>
    );
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!choice) return;
    setFieldError(null);
    let value: Request;
    if (choice === "customer_assurance") {
      const parsed = Number(days);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > maxAssuranceDays) {
        setFieldError({ field: "days", message: t("audit.reports.error.days", { max: maxAssuranceDays }) });
        return;
      }
      value = { choice, days: parsed };
    } else if (choice === "crypto_risk") {
      value = { choice };
    } else {
      const window = evidenceWindowFor(fromDay, throughDay, new Date());
      if (typeof window === "string") {
        const message =
          window === "long"
            ? t("audit.reports.error.windowLong", { max: maxEvidenceWindowDays })
            : t(window === "order" ? "audit.reports.error.windowOrder" : "audit.reports.error.windowInvalid");
        setFieldError({ field: window === "invalid" ? "from" : "through", message });
        return;
      }
      value = { choice, ...window };
    }
    setRequest((current) => ({ value, nonce: (current?.nonce ?? 0) + 1 }));
  }

  const fetching = request !== null && (query.loading || query.fetching);
  const data = request && !query.error ? query.data : null;

  return (
    <section aria-labelledby="audit-reports-heading" className="grid gap-4 text-sm">
      <div>
        <h2 id="audit-reports-heading" className="text-title font-semibold">
          {t("audit.reports.heading")}
        </h2>
        <p className="mt-1 max-w-3xl text-muted-foreground">{t("audit.reports.description")}</p>
      </div>
      <form noValidate className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label={t("audit.reports.form")} onSubmit={submit}>
        <Field label={t("audit.reports.choose")} description={choice ? t(choiceHelp[choice]) : undefined} className="lg:col-span-2">
          {(control) => (
            <Select
              {...control}
              value={choice ?? ""}
              onChange={(event) => {
                setPicked(event.target.value as Choice);
                setFieldError(null);
              }}
            >
              {choices.map((value) => (
                <option key={value} value={value}>
                  {t(choiceLabels[value])}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {choice === "customer_assurance" ? (
          <Field
            label={t("audit.reports.days")}
            description={t("audit.reports.daysHelp", { max: maxAssuranceDays })}
            error={fieldError?.field === "days" ? fieldError.message : undefined}
          >
            {(control) => (
              <Input
                {...control}
                type="number"
                inputMode="numeric"
                min={1}
                max={maxAssuranceDays}
                value={days}
                onChange={(event) => setDays(event.target.value)}
              />
            )}
          </Field>
        ) : null}
        {choice && choice !== "customer_assurance" && choice !== "crypto_risk" ? (
          <>
            <Field
              label={t("audit.reports.from")}
              description={t("audit.reports.fromHelp")}
              error={fieldError?.field === "from" ? fieldError.message : undefined}
            >
              {(control) => <Input {...control} type="date" max={today} value={fromDay} onChange={(event) => setFromDay(event.target.value)} />}
            </Field>
            <Field
              label={t("audit.reports.through")}
              description={t("audit.reports.throughHelp", { max: maxEvidenceWindowDays })}
              error={fieldError?.field === "through" ? fieldError.message : undefined}
            >
              {(control) => <Input {...control} type="date" max={today} value={throughDay} onChange={(event) => setThroughDay(event.target.value)} />}
            </Field>
          </>
        ) : null}
        <div className="flex items-end sm:col-span-2 lg:col-span-4">
          <Button type="submit" loading={fetching}>
            {t("audit.reports.show")}
          </Button>
        </div>
      </form>

      {fetching ? <LoadingState>{t("audit.reports.loading")}</LoadingState> : null}
      {!fetching && query.errorValue ? <ReadFailure error={query.errorValue} choice={choice} /> : null}
      {!fetching && data ? (
        <div className="grid gap-4">
          <ReportDownloads key={request?.nonce} result={data} />
          {data.choice === "customer_assurance" ? <AssuranceResult report={data.report} /> : null}
          {data.choice === "crypto_risk" ? <CryptoRiskResult report={data.report} /> : null}
          {data.choice !== "customer_assurance" && data.choice !== "crypto_risk" ? <EvidenceResult report={data.report} /> : null}
        </div>
      ) : null}
      {!request ? <p className="text-muted-foreground">{t("audit.reports.idle")}</p> : null}
    </section>
  );
}

function ReadFailure({ error, choice }: { error: unknown; choice: Choice | null }) {
  const { t } = useTranslation();
  const permission = choice === "crypto_risk" ? "risk:read" : "audit:read";
  if (isAccessDenied(error)) return <PermissionDeniedState>{t("audit.reports.refused", { permission })}</PermissionDeniedState>;
  // A feature that is switched off answers 404 or 503; that is the installation's
  // choice, not a fault the operator caused or can fix from this page.
  if (error instanceof ApiError && (error.status === 404 || error.status === 503)) {
    return (
      <UnavailableState title={t("audit.reports.notServed")}>
        <p>{apiProblemMessage(error, t("audit.reports.notServed"))}</p>
      </UnavailableState>
    );
  }
  return <ErrorState title={t("audit.reports.failed")}>{apiProblemMessage(error, t("audit.reports.failed"))}</ErrorState>;
}

function datePart(value: string): string {
  return value.slice(0, 10);
}

function ReportDownloads({ result }: { result: Result }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [exportTruncated, setExportTruncated] = useState(false);
  // A second click lands before React re-renders the disabled button.
  const inFlight = useRef(false);

  async function run(save: () => Promise<{ name: string; truncated?: boolean }> | { name: string; truncated?: boolean }) {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    setSaved(null);
    setExportTruncated(false);
    try {
      const done = await save();
      setSaved(done.name);
      setExportTruncated(Boolean(done.truncated));
    } catch (err) {
      setError(apiProblemMessage(err, t("audit.reports.download.failed")));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  const base =
    result.choice === "customer_assurance"
      ? `trstctl-customer-assurance-${datePart(result.report.period_through)}`
      : result.choice === "crypto_risk"
        ? `trstctl-crypto-risk-${datePart(result.report.generated_at)}`
        : `trstctl-${result.choice.replace(/_/g, "-")}-${datePart(result.report.window_from)}-${datePart(result.report.window_through)}`;

  function perform(kind: "json" | "html" | "csv") {
    void run(async () => {
      if (kind === "html" && result.choice === "customer_assurance") return { name: saveTextFile(`${base}.html`, "text/html", result.report.html) };
      if (kind === "csv") {
        const file = await cryptoRiskExport();
        return { name: saveTextFile(safeDownloadName(file.filename, `${base}.csv`), "text/csv", file.csv), truncated: file.truncated };
      }
      return { name: saveTextFile(`${base}.json`, "application/json", JSON.stringify(result.report, null, 2)) };
    });
  }

  return (
    <div className="grid gap-2" role="group" aria-label={t("audit.reports.download.group")}>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => perform("json")}>
          {t("audit.reports.download.json")}
        </Button>
        {result.choice === "customer_assurance" ? (
          <Button type="button" variant="outline" disabled={busy} onClick={() => perform("html")}>
            {t("audit.reports.download.html")}
          </Button>
        ) : null}
        {result.choice === "crypto_risk" ? (
          <Button type="button" variant="outline" disabled={busy} onClick={() => perform("csv")}>
            {t("audit.reports.download.csv")}
          </Button>
        ) : null}
      </div>
      {result.choice === "customer_assurance" ? <p className="text-caption text-muted-foreground">{t("audit.reports.download.htmlNote")}</p> : null}
      {error ? <ErrorState title={t("audit.reports.download.failed")}>{error}</ErrorState> : null}
      {saved ? (
        <p role="status" className="text-muted-foreground">
          {t("audit.reports.download.saved", { name: saved })}
        </p>
      ) : null}
      {exportTruncated ? (
        <p role="note" className="text-status-warning">
          {t("audit.reports.download.csvTruncated")}
        </p>
      ) : null}
    </div>
  );
}
