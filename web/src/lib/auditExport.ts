import { ApiError, UnauthorizedError, csrfHeaders, previewRefusal, previewTransportIsIsolated } from "./apiTransport";
import type { AuditBundle, AuditQuery } from "./api";
import { auditQueryParams, auditReadSignal } from "./auditQuery";

// Downloading an audit record stream (epic J1).
//
// This lives outside the generic API client because it is not a JSON request.
// Every other method parses a body into a typed value; this one takes a blob and
// hands it to the browser as a file. Routing it through req<T> would mean
// parsing a year of audit events into a string the page then has to hold, which
// is the opposite of what a download is for.

/** The formats that stream records rather than returning a signed bundle. */
export type AuditStreamFormat = "ndjson" | "csv" | "splunk-hec" | "sentinel";

/** An export holds every event that matches the filters. The page size and the end of the list
 * that is shown belong to the list. */
export function wholeSelection(applied: AuditQuery): AuditQuery {
  const { limit: _pageSize, window: _shownEnd, ...selection } = applied;
  return { ...selection, limit: "all" };
}

// One signature covers about half a megabyte of records. The first part of a larger export asks
// for this many and halves until a part fits, as `trstctl-cli audit export` does.
const firstPartRecords = 400;

function tooLargeForOneSignature(error: unknown): boolean {
  return error instanceof ApiError && error.status === 413 && error.body.includes("audit_export_too_large");
}

/** The records inside a signed bundle. Nothing is trusted here: `trstctl-cli audit verify` checks
 * the signature. */
export function signedRecords(bundle: AuditBundle): Array<{ sequence: number }> {
  const payload = (bundle.bundle.split(".")[1] ?? "").replace(/-/g, "+").replace(/_/g, "/");
  const bytes = Uint8Array.from(atob(payload), (char) => char.charCodeAt(0));
  const { records } = JSON.parse(new TextDecoder().decode(bytes)) as { records?: Array<{ sequence: number }> };
  return records ?? [];
}

/** Signed evidence for a whole selection: one bundle, or numbered parts where one signature cannot
 * hold it. Each part starts after the last record of the one before and continues its chain head,
 * so a verifier notices a missing one. */
export async function signedEvidence(applied: AuditQuery, request: (query: AuditQuery) => Promise<AuditBundle>): Promise<AuditBundle[]> {
  const selection = wholeSelection(applied);
  try {
    return [await request(selection)];
  } catch (error) {
    if (!tooLargeForOneSignature(error)) throw error;
  }
  const parts: AuditBundle[] = [];
  let limit = firstPartRecords;
  let from: Pick<AuditQuery, "after" | "chainFrom"> = { after: 0 };
  for (;;) {
    let part: AuditBundle;
    try {
      part = await request({ ...selection, limit, ...from });
    } catch (error) {
      if (!tooLargeForOneSignature(error) || limit === 1) throw error;
      limit = Math.floor(limit / 2);
      continue;
    }
    parts.push(part);
    const records = signedRecords(part);
    const last = records.at(-1);
    if (!last || records.length < limit) return parts;
    from = { after: last.sequence, chainFrom: part.chain_head };
  }
}

function fileExtension(format: string): string {
  return format === "csv" ? "csv" : "ndjson";
}

/**
 * Download an audit export in a record-stream format.
 *
 * Returns the filename it saved, so a caller can tell the operator where the
 * download went rather than leaving a silent click.
 *
 * The object URL is revoked on every path, including a failed click: a leaked
 * one pins the entire export in memory for the life of the tab, and an audit
 * export is exactly the download large enough for that to matter.
 */
export async function downloadAuditExport(options: AuditQuery | undefined, format: string, signal?: AbortSignal): Promise<string> {
  const params = auditQueryParams(options);
  params.set("format", format);
  return downloadSameOriginFile(`/api/v1/audit/export?${params.toString()}`, `trstctl-audit.${fileExtension(format)}`, auditReadSignal(signal));
}

// Both audit streams and signed scheduled reports keep their exact response
// bytes. This one path also enforces preview isolation and releases Blob URLs.
export async function downloadSameOriginFile(path: string, filename: string, signal?: AbortSignal): Promise<string> {
  if (previewTransportIsIsolated()) throw previewRefusal();
  const res = await fetch(path, {
    credentials: "include",
    headers: { ...csrfHeaders("GET") },
    signal,
  });
  if (res.status === 401) throw new UnauthorizedError();
  if (!res.ok) throw new ApiError(res.status, await res.text());

  const blob = await res.blob();
  signal?.throwIfAborted();
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
  } finally {
    URL.revokeObjectURL(url);
  }
  return filename;
}
