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

export async function send(
  endpoint: string,
  bearer: string,
  request: Request,
  key: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Record<string, unknown>> {
  const headers: Record<string, string> = { Authorization: `Bearer ${bearer}`, "Idempotency-Key": key };
  if (request.body) headers["Content-Type"] = "application/json";
  const res = await fetchImpl(endpoint.replace(/\/+$/, "") + request.path, {
    method: request.method,
    headers,
    body: request.body ? JSON.stringify(request.body) : undefined,
  });
  if (!res.ok) {
    throw new Error(`trstctl ${request.method} ${request.path}: ${res.status} ${await res.text()}`);
  }
  const text = await res.text();
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}
