// SPDX-License-Identifier: BUSL-1.1
import type { Me } from "@/lib/api";
import type { ProviderPermissions } from "@/lib/api-types.gen";
import { mutate, req } from "@/lib/apiTransport";

export const permissionClasses = ["read", "configure", "brand", "export", "enroll", "suspend", "offboard", "release"] as const;
export type Operation = (typeof permissionClasses)[number];
export type Choice = "allow" | "refuse";
export type ProviderSettings = Omit<ProviderPermissions, "operations"> & { operations: Record<Operation, Choice> };
const endpoint = "/api/v1/tenant/provider-permissions";

export function verifiedShape(data: ProviderPermissions | null): data is ProviderSettings {
  return (
    !!data &&
    typeof data.configured === "boolean" &&
    typeof data.claimed === "boolean" &&
    typeof data.set_by === "string" &&
    typeof data.set_at === "string" &&
    !!data.operations &&
    Object.keys(data.operations).length === permissionClasses.length &&
    permissionClasses.every((name) => data.operations[name] === "allow" || data.operations[name] === "refuse")
  );
}

export function readProviderSettings(signal?: AbortSignal) {
  return req<ProviderPermissions>(endpoint, { signal, mode: "same-origin", redirect: "error", cache: "no-store" });
}

// The server merges classes. Leave every other class implicit so new tenant
// defaults and choices by another administrator remain intact.
export function changeProviderSetting(actor: Pick<Me, "tenant_id" | "subject">, operation: Operation, mode: Choice, key: string) {
  return mutate<ProviderPermissions>("PUT", endpoint, { operations: { [operation]: mode } }, key, actor);
}
