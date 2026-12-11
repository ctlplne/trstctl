import { req } from "./apiTransport";
import type { SwitchingImport, SwitchingImportList, SwitchingImportPreview, SwitchingImportRequest, SwitchingImportRowList } from "./api-types.gen";

const imports = "/api/v1/switching/imports";

export function previewSwitchingImport(input: SwitchingImportRequest, signal?: AbortSignal) {
  return req<SwitchingImportPreview>(imports + "/preview", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
}

export function applySwitchingImport(input: SwitchingImportRequest, key: string, signal?: AbortSignal) {
  return req<SwitchingImport>(imports, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Idempotency-Key": key },
    body: JSON.stringify(input),
    signal,
  });
}

export function listSwitchingImports(signal?: AbortSignal) {
  return req<SwitchingImportList>(imports + "?limit=5", { signal });
}

export function getSwitchingImport(id: string, signal?: AbortSignal) {
  return req<SwitchingImport>(imports + "/" + encodeURIComponent(id), { signal });
}

export function switchingImportRows(id: string, after: string, signal?: AbortSignal) {
  const params = new URLSearchParams({ limit: "25" });
  if (after) params.set("after", after);
  return req<SwitchingImportRowList>(imports + "/" + encodeURIComponent(id) + "/rows?" + params, { signal });
}
