import type { BulkRevokeRequest, Identity } from "@/lib/api";

/** The UI reason list is checked against the OpenAPI-generated request enum.
 * A backend contract change therefore fails TypeScript instead of letting a
 * browser submit a reason the server no longer accepts. */
export const revocationReasons = [
  "unspecified",
  "keyCompromise",
  "caCompromise",
  "affiliationChanged",
  "superseded",
  "cessationOfOperation",
  "certificateHold",
  "privilegeWithdrawn",
  "aaCompromise",
] as const satisfies readonly BulkRevokeRequest["reason"][];

/** Resolve the certificate graph node used by the Identities and Certificates
 * destructive-action journeys. N0296: the node is derived only from the
 * server-assigned identity id. Free-form identity attributes (graph_node_id,
 * credential_id, ...) are client-writable at create time, so they never choose
 * which node the blast-radius evidence describes. */
export function graphNodeIdForIdentity(identity: Identity): string | null {
  return identity.kind === "x509_certificate" && identity.id ? `id:${identity.id}` : null;
}
