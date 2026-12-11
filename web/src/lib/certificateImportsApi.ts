import { req } from "./apiTransport";
import type {
  SwitchingExport,
  SwitchingImport,
  SwitchingImportList,
  SwitchingImportPreview,
  SwitchingImportRequest,
  SwitchingImportRowList,
  SwitchingWave,
  SwitchingWaveList,
  SwitchingWavePreview,
  SwitchingWaveRequest,
  SwitchingWaveResumeRequest,
  SwitchingWaveRollbackRequest,
} from "./api-types.gen";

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

type ReviewedAccount = { tenant_id: string; subject: string };

export function exportSelectedCertificates(ids: string[], account: ReviewedAccount, signal?: AbortSignal) {
  const query = new URLSearchParams({ certificate_ids: ids.join(",") });
  return req<SwitchingExport>("/api/v1/switching/export?" + query, {
    headers: { "X-Tenant-ID": account.tenant_id, "X-Trstctl-Expected-Subject": encodeURIComponent(account.subject) },
    signal,
  });
}

const waves = (importID: string) => imports + "/" + encodeURIComponent(importID) + "/waves";

function wavePost(
  input: SwitchingWaveRequest | SwitchingWaveRollbackRequest | SwitchingWaveResumeRequest,
  tenantID: string,
  signal?: AbortSignal,
  retry?: { key: string; subject: string },
): RequestInit {
  return {
    method: "POST",
    headers: {
      "X-Tenant-ID": tenantID,
      "Content-Type": "application/json",
      ...(retry ? { "Idempotency-Key": retry.key, "X-Trstctl-Expected-Subject": encodeURIComponent(retry.subject) } : {}),
    },
    body: JSON.stringify(input),
    signal,
  };
}

export function previewSwitchingWave(importID: string, input: SwitchingWaveRequest, tenantID: string, signal?: AbortSignal) {
  return req<SwitchingWavePreview>(waves(importID) + "/preview", wavePost(input, tenantID, signal));
}

export function cutOverSwitchingWave(importID: string, input: SwitchingWaveRequest, key: string, account: ReviewedAccount, signal?: AbortSignal) {
  return req<SwitchingWave>(waves(importID), wavePost(input, account.tenant_id, signal, { key, subject: account.subject }));
}

export function listSwitchingWaves(importID: string, tenantID: string, signal?: AbortSignal) {
  return req<SwitchingWaveList>(waves(importID), { headers: { "X-Tenant-ID": tenantID }, signal });
}

export function rollbackSwitchingWave(id: string, input: SwitchingWaveRollbackRequest, key: string, account: ReviewedAccount, signal?: AbortSignal) {
  return req<SwitchingWave>(
    "/api/v1/switching/waves/" + encodeURIComponent(id) + "/rollback",
    wavePost(input, account.tenant_id, signal, { key, subject: account.subject }),
  );
}

export function resumeSwitchingWave(id: string, input: SwitchingWaveResumeRequest, key: string, account: ReviewedAccount, signal?: AbortSignal) {
  return req<SwitchingWave>(
    "/api/v1/switching/waves/" + encodeURIComponent(id) + "/resume",
    wavePost(input, account.tenant_id, signal, { key, subject: account.subject }),
  );
}
