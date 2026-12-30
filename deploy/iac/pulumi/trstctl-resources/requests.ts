import { createHash } from "node:crypto";

// The requests the example sends, kept free of any Pulumi import so they run
// and are tested without an account.

export type ResourcePlan = {
  ownerName: string;
  profileName: string;
  secretName: string;
};

export type Kind = "owner" | "profile" | "secret";

export type Request = { method: "POST" | "DELETE"; path: string; body?: Record<string, unknown> };

export function createRequest(kind: Kind, plan: ResourcePlan, secretValue = ""): Request {
  switch (kind) {
    case "owner":
      return {
        method: "POST",
        path: "/api/v1/owners",
        body: {
          kind: "team",
          name: plan.ownerName,
        },
      };
    case "profile":
      return {
        method: "POST",
        path: "/api/v1/profiles",
        body: {
          name: plan.profileName,
          spec: { allowed_key_algorithms: ["ECDSA-P256"], max_validity: "1h" },
        },
      };
    case "secret":
      return {
        method: "POST",
        path: "/api/v1/secrets/store",
        body: {
          name: plan.secretName,
          value: secretValue,
        },
      };
  }
}

// An owner is removed by its id and a secret by its name. A profile version is part of the
// audit history, so removing the resource from Pulumi leaves it in trstctl.
export function deleteRequest(kind: Kind, id: string): Request | undefined {
  switch (kind) {
    case "owner":
      return { method: "DELETE", path: `/api/v1/owners/${encodeURIComponent(id)}` };
    case "secret":
      return { method: "DELETE", path: `/api/v1/secrets/store/${id.split("/").map(encodeURIComponent).join("/")}` };
    default:
      return undefined;
  }
}

// The key follows the request, so running the same change again after it was held for a second
// approver repeats the same command instead of opening a second request.
export function idempotencyKey(operation: "create" | "delete", kind: Kind, name: string, request: Request): string {
  const digest = createHash("sha256").update(JSON.stringify(request)).digest("hex").slice(0, 16);
  return `pulumi-${operation}-${kind}-${name}-${digest}`;
}

// Pulumi persists a dynamic resource's outs in its state. Never keep key material there
// (N0089): drop every private-key or plaintext field the server returns, and mark the
// remaining result secret so it is encrypted in state.
export function stateSafe(out: Record<string, unknown>): Record<string, unknown> {
  const safe: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(out)) {
    if (/private_key|plaintext|secret/i.test(key)) continue;
    safe[key] = value;
  }
  return safe;
}

// Pulumi can relay an exception to the CLI and CI logs. Only the fixed route
// and a validated approval reference are safe to show. The actual path may
// contain a secret name, and response text can echo any input.
function approvalReference(out: Record<string, unknown>): string | undefined {
  const id = out.approval_request_id ?? out.approval_id;
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (id !== undefined) return typeof id === "string" && uuid.test(id) ? id : undefined;

  // Earlier refusals put the reference in detail instead of a separate field.
  if (typeof out.detail !== "string") return undefined;
  const legacy = /(?:^|\s)approval_required(?::\S+)?\s+request_id=(\S+)/.exec(out.detail)?.[1];
  if (legacy && (uuid.test(legacy) || /^ap-[0-9]{1,12}$/.test(legacy))) return legacy;
  return undefined;
}

export async function send(
  endpoint: string,
  bearer: string,
  request: Request,
  key: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Record<string, unknown>> {
  const headers: Record<string, string> = { Authorization: `Bearer ${bearer}`, "Idempotency-Key": key };
  if (request.body) headers["Content-Type"] = "application/json";
  const route = ["/api/v1/owners", "/api/v1/profiles", "/api/v1/secrets/store"].find(
    (path) => request.path === path || request.path.startsWith(path + "/"),
  );
  const operation = `trstctl ${request.method} ${route ?? "resource"}`;
  let res: Response;
  try {
    res = await fetchImpl(endpoint.replace(/\/+$/, "") + request.path, {
      method: request.method,
      headers,
      body: request.body ? JSON.stringify(request.body) : undefined,
    });
  } catch {
    throw new Error(`${operation}: request failed. Check the endpoint and connection before retrying.`);
  }

  const status = `${operation}: ${res.status}`;
  if (res.status === 204) return {};
  let out: Record<string, unknown>;
  try {
    const parsed: unknown = await res.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
    out = parsed as Record<string, unknown>;
  } catch {
    // JSON and transport exceptions can include fragments of the payload.
    throw new Error(`${status} unreadable response. Check the operation in trstctl before retrying.`);
  }

  const waiting = res.status === 202 || (res.ok && out.approval_id !== undefined);
  if (waiting || res.status === 403) {
    const id = approvalReference(out);
    // A proxy can reflect a UUID-shaped input in the expected field.
    if (id && id !== bearer && id !== request.body?.value && !request.path.includes(id)) {
      throw new Error(`${status} waiting for another person to approve ${id}. Once approved, run pulumi up again.`);
    }
    if (waiting) throw new Error(`${status} check pending approvals in trstctl before retrying.`);
  }
  if (!res.ok) throw new Error(`${status} request refused. Check access and the operation in trstctl.`);
  return out;
}
