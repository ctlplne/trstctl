import { mutate, req } from "./apiTransport";
import type {
  ArchiveLegalHold,
  ArchiveLegalHoldList,
  ArchiveLegalHoldRequest,
  ComplianceReportSchedule,
  CryptoRiskExport,
  CryptoRiskReport,
  CustomerAssuranceReport,
  EnrollmentDiagnosticsSupportAddendum,
  EvidenceReport,
  ReportSigningKey,
} from "./api-types.gen";

/** The five evidence templates the server renders on demand, in the order the console lists them. */
export const evidenceReportKinds = [
  "lifecycle_evidence",
  "access_evidence",
  "rotation_evidence",
  "incident_response_evidence",
  "qualification_evidence",
] as const satisfies readonly EvidenceReport["kind"][];

/** The server refuses an evidence window longer than this. */
export const maxEvidenceWindowDays = 92;
export const maxAssuranceDays = 366;
export const defaultAssuranceDays = 30;
export const defaultEvidenceDays = 7;

export const customerAssuranceReport = (days: number, signal?: AbortSignal) =>
  req<CustomerAssuranceReport>(`/api/v1/reports/assurance?${new URLSearchParams({ days: String(days) })}`, { signal });

export const cryptoRiskReport = (signal?: AbortSignal) => req<CryptoRiskReport>("/api/v1/reports/crypto-risk", { signal });

/** The CSV arrives inside a JSON envelope with the file name the server chose. */
export const cryptoRiskExport = (signal?: AbortSignal) => req<CryptoRiskExport>("/api/v1/reports/crypto-risk/export", { signal });

export const evidenceReport = (kind: EvidenceReport["kind"], window: { from: string; through: string }, signal?: AbortSignal) =>
  req<EvidenceReport>(`/api/v1/reports/evidence/${encodeURIComponent(kind)}?${new URLSearchParams(window)}`, { signal });

export const archiveLegalHolds = (signal?: AbortSignal, cursor?: string) =>
  req<ArchiveLegalHoldList>(`/api/v1/archives/legal-holds${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`, { signal });

export const placeArchiveLegalHold = (request: ArchiveLegalHoldRequest, idempotencyKey?: string) =>
  mutate<ArchiveLegalHold>("POST", "/api/v1/archives/legal-holds", request, idempotencyKey);

const withReason = (path: string, reason?: string) => (reason?.trim() ? `${path}?reason=${encodeURIComponent(reason.trim())}` : path);

export const releaseArchiveLegalHold = (id: string, idempotencyKey?: string, reason?: string) =>
  mutate<ArchiveLegalHold>("DELETE", withReason(`/api/v1/archives/legal-holds/${encodeURIComponent(id)}`, reason), undefined, idempotencyKey);

/** Makes an enabled schedule due now; the report worker makes the signed run on its next pass. */
export const runReportScheduleNow = (id: string, idempotencyKey?: string) =>
  mutate<ComplianceReportSchedule>("POST", `/api/v1/compliance/report-schedules/${encodeURIComponent(id)}/run`, undefined, idempotencyKey);

export const reportSigningKey = (signal?: AbortSignal) => req<ReportSigningKey>("/api/v1/compliance/report-signing-key", { signal });

export const enrollmentSupportAddendum = (signal?: AbortSignal) =>
  req<EnrollmentDiagnosticsSupportAddendum>("/api/v1/enrollment/diagnostics/support-addendum", { signal });

/** Hands text the console already holds to the browser as a file. Server-supplied
 * HTML and CSV only ever leave through here; nothing renders them in the page. */
export function saveTextFile(filename: string, contentType: string, body: string): string {
  const url = URL.createObjectURL(new Blob([body], { type: contentType }));
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
  } finally {
    URL.revokeObjectURL(url);
  }
  return filename;
}

/** A server-chosen file name is used only when it is a plain name; anything else falls back. */
export function safeDownloadName(candidate: string | undefined, fallback: string): string {
  return candidate && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(candidate) ? candidate : fallback;
}
