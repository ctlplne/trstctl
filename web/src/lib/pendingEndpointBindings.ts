import type { EndpointBindingRequest } from "@/lib/api-types.gen";

/** A request for an endpoint that waits for a second person. The server keeps the approval and the
 * reviewed plan under the request key, so what the browser keeps is only that key and the exact
 * request that went with it: a page that was closed can then send the same request again and
 * finish the approved work. Nothing here grants anything; the server still checks who asks. */
export type PendingEndpointBinding = {
  key: string;
  request: EndpointBindingRequest;
  /** What a person recognizes it by. */
  siteName: string;
  destinationName: string;
  savedAt: string;
};

const prefix = "trstctl.pending-endpoint-requests.";

function storageKey(scope: string): string {
  let sum = 0x811c9dc5;
  for (const character of scope) sum = Math.imul(sum ^ character.charCodeAt(0), 0x01000193) >>> 0;
  return prefix + sum.toString(16);
}

/** One person on one installation: another person on the same browser sees none of these. */
export function pendingScope(user: { subject?: string; tenant_id?: string } | null | undefined): string {
  return `${user?.tenant_id ?? ""}|${user?.subject ?? ""}`;
}

/** Everything that decides what the server would do, without the fingerprint of a preview: the
 * preview of a site that already has its request differs from the first one, the content does not. */
export function planContent(request: Omit<EndpointBindingRequest, "preview_fingerprint">): string {
  const { identity_name, issuer, owner_id, pool_identity_id, profile_name, reason, replace_identity_id, subject_key_algorithm, target_id } = request;
  return JSON.stringify({
    identity_name,
    issuer: { source: issuer.source, id: issuer.id },
    owner_id,
    pool_identity_id: pool_identity_id ?? "",
    profile_name: profile_name ?? "",
    reason: reason ?? "",
    replace_identity_id: replace_identity_id ?? "",
    subject_key_algorithm: subject_key_algorithm ?? "",
    target_id: target_id ?? "",
  });
}

export function readPendingBindings(scope: string): PendingEndpointBinding[] {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(storageKey(scope)) ?? "[]") as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is PendingEndpointBinding =>
        typeof item?.key === "string" && typeof item?.request?.identity_name === "string" && typeof item?.request?.preview_fingerprint === "string",
    );
  } catch {
    return [];
  }
}

function write(scope: string, items: PendingEndpointBinding[]): void {
  try {
    if (items.length === 0) window.localStorage.removeItem(storageKey(scope));
    else window.localStorage.setItem(storageKey(scope), JSON.stringify(items));
  } catch {
    // A browser that keeps nothing loses the shortcut only; the approval stays on the server.
  }
  window.dispatchEvent(new Event(changeEvent));
}

export const changeEvent = "trstctl-pending-endpoint-requests";

export function findPendingBinding(scope: string, request: Omit<EndpointBindingRequest, "preview_fingerprint">): PendingEndpointBinding | undefined {
  const content = planContent(request);
  return readPendingBindings(scope).find((item) => planContent(item.request) === content);
}

export function rememberPendingBinding(scope: string, item: PendingEndpointBinding): void {
  const content = planContent(item.request);
  write(scope, [...readPendingBindings(scope).filter((other) => planContent(other.request) !== content), item]);
}

export function forgetPendingBinding(scope: string, key: string): void {
  write(
    scope,
    readPendingBindings(scope).filter((item) => item.key !== key),
  );
}
