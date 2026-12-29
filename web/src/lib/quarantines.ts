// SPDX-License-Identifier: BUSL-1.1
import { mutate, req } from "./apiTransport";

// The attached reconciliation routes describe these fields in
// internal/reconcile/api/openapi.go, outside the base SDK document.
export type AuthorityHold = {
  tenant_id: string;
  authority_id: string;
  witness_id: string;
  state: string;
  open: boolean;
  reason?: string;
  witness_authorities?: string[];
};

export type QuarantineList = { quarantines: AuthorityHold[]; override_configured: boolean };
const textFields = [
  "tenant_id",
  "authority_id",
  "witness_id",
  "algorithm",
  "public_key_der",
  "signature",
  "operator_id",
  "key_id",
  "justification_ref",
  "release_reason_text",
] as const;
export type SignedOverride = Record<(typeof textFields)[number], string> & { signed_at: number };

export function sameHold(a: AuthorityHold, b: Pick<AuthorityHold, "tenant_id" | "authority_id" | "witness_id">) {
  return a.tenant_id === b.tenant_id && a.authority_id === b.authority_id && a.witness_id === b.witness_id;
}

export function verifiedList(list: QuarantineList, tenant: string) {
  if (
    typeof list.override_configured !== "boolean" ||
    !Array.isArray(list.quarantines) ||
    !list.quarantines.every(
      (row) =>
        row.tenant_id === tenant &&
        row.open === true &&
        row.state === "quarantined" &&
        typeof row.authority_id === "string" &&
        row.authority_id.trim() &&
        typeof row.witness_id === "string" &&
        row.witness_id.trim() &&
        (row.reason === undefined || typeof row.reason === "string") &&
        (row.witness_authorities === undefined || (Array.isArray(row.witness_authorities) && row.witness_authorities.every((v) => typeof v === "string"))),
    )
  )
    throw new Error("Unexpected quarantine record");
  return list;
}

// The service alone verifies the operator's signature. Reject a wrong target,
// extra fields and accidental key paste before any bytes reach the service.
export function readSignedOverride(input: string, hold: AuthorityHold): SignedOverride | null {
  try {
    if (input.length > 65536 || /PRIVATE KEY/i.test(input)) return null;
    const data = JSON.parse(input) as SignedOverride;
    if (
      !textFields.every((name) => typeof data[name] === "string" && data[name].trim()) ||
      Object.keys(data).length !== textFields.length + 1 ||
      !Number.isSafeInteger(data.signed_at) ||
      data.signed_at <= 0 ||
      !sameHold(hold, data) ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(data.public_key_der) ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(data.signature)
    )
      return null;
    return data;
  } catch {
    return null;
  }
}

export function listQuarantines() {
  return req<QuarantineList>("/api/v1/reconcile/quarantines", { cache: "no-store", redirect: "error", mode: "same-origin" });
}

export function releaseQuarantine(input: SignedOverride, key: string, reviewer: { tenant_id: string; subject: string }) {
  return mutate<{ released: boolean; record: AuthorityHold }>("POST", "/api/v1/reconcile/quarantines/release", input, key, reviewer);
}
