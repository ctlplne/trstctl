import { req } from "./apiTransport";
import type { SwitchingImport, SwitchingImportList, SwitchingImportPreview, SwitchingImportRequest, SwitchingImportRowList } from "./api-types.gen";

// Bind each request to the tenant that opened the form. The server rejects
// the header if another tab has since replaced the session cookie.
const imports = "/api/v1/switching/imports";

export function previewSwitchingImport(input: SwitchingImportRequest, tenantID: string, signal?: AbortSignal) {
  return req<SwitchingImportPreview>(imports + "/preview", {
    method: "POST",
    headers: { "X-Tenant-ID": tenantID, "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
}

export function applySwitchingImport(input: SwitchingImportRequest, key: string, tenantID: string, signal?: AbortSignal) {
  return req<SwitchingImport>(imports, {
    method: "POST",
    headers: { "X-Tenant-ID": tenantID, "Content-Type": "application/json", "Idempotency-Key": key },
    body: JSON.stringify(input),
    signal,
  });
}

export function listSwitchingImports(tenantID: string, signal?: AbortSignal) {
  return req<SwitchingImportList>(imports + "?limit=5", { headers: { "X-Tenant-ID": tenantID }, signal });
}

export function getSwitchingImport(id: string, tenantID: string, signal?: AbortSignal) {
  return req<SwitchingImport>(imports + "/" + encodeURIComponent(id), { headers: { "X-Tenant-ID": tenantID }, signal });
}

export function switchingImportRows(id: string, after: string, tenantID: string, signal?: AbortSignal) {
  const params = new URLSearchParams({ limit: "25" });
  if (after) params.set("after", after);
  return req<SwitchingImportRowList>(imports + "/" + encodeURIComponent(id) + "/rows?" + params, { headers: { "X-Tenant-ID": tenantID }, signal });
}
