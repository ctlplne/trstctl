import type { Certificate, IdentityApplicationView, Me } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { certificateIdentityPath, certificateLifecycleActive } from "@/lib/certificatePresentation";

export function backendReviewPath(user: Me | null | undefined, certificate: Certificate) {
  if (
    !user ||
    user.tenant_id !== certificate.tenant_id ||
    !certificateLifecycleActive(certificate) ||
    certificate.identity_ids?.length !== 1 ||
    !certificate.identity_ids[0] ||
    !["identities:read", "certs:read", "connectors:read"].every((p) => hasPermission(user, p))
  )
    return;
  return certificateIdentityPath(certificate) + "#backend-verification";
}

export type BackendReview = NonNullable<IdentityApplicationView["backend_verification"]>;

export const backendLabels = {
  verified: "identities.backends.success",
  previous: "identities.backends.previous",
  missing: "identities.backends.waiting",
  stale: "identities.backends.stale",
  unreachable: "identities.backends.unreachable",
  different: "identities.backends.different",
  unconfirmed: "identities.backends.proof",
  superseded: "identities.backends.superseded",
  address_changed: "identities.backends.wrongAddress",
  revision_changed: "identities.backends.changed",
  invalid: "identities.backends.invalid",
  conflict: "identities.backends.conflict",
} as const;

// Only the service can verify a reading. A cached success can expire while
// this tab is open, or become unusable if the view is incomplete. Never
// promote an open or unknown server decision to a successful one here.
export const observationLifetime = 2 * 60 * 60 * 1000; // cbom.ApplicationObservationLifetime

export function liveBackendReview(check: BackendReview, now: number): BackendReview {
  const start = Date.parse(check.started_at);
  const asOf = Date.parse(check.as_of);
  const targetIDs = new Set(check.backends.map((b) => b.target_id));
  if (
    !check.review_id ||
    !check.fingerprint ||
    !(start <= asOf) ||
    !["replace", "rollback"].includes(check.direction) ||
    check.expected < 1 ||
    check.expected !== check.backends.length ||
    targetIDs.size !== check.expected ||
    targetIDs.has("") ||
    !Number.isInteger(check.verified) ||
    check.verified < 0 ||
    check.verified > check.expected
  ) {
    return { ...check, state: "unknown", verified: 0, backends: check.backends.map((b) => ({ ...b, state: "unknown" })) };
  }
  const backends = check.backends.map((b) => {
    if (b.state !== "verified") return b;
    const at = Date.parse(b.checked_at ?? "");
    if (!(at >= start && at <= asOf && Math.max(asOf, now) - at < observationLifetime)) return { ...b, state: "stale" };
    if (b.revision_changed) return { ...b, state: "revision_changed" };
    if (!b.revision || !b.address || !b.agent || !b.evidence_digest || b.observed_fingerprint?.toLowerCase() !== check.fingerprint?.toLowerCase())
      return { ...b, state: "unconfirmed" };
    return b;
  });
  const verified = Math.min(check.verified, backends.filter((b) => b.state === "verified").length);
  const complete = check.direction === "rollback" ? "rolled_back" : "verified";
  const state = check.state === "open" || check.state === complete ? (verified === check.expected ? check.state : "open") : "unknown";
  return { ...check, backends, state, verified };
}

export function backendReviewLabel(check: BackendReview) {
  if (check.state === "verified") return "identities.backends.verified";
  if (check.state === "rolled_back") return "identities.backends.rollback";
  if (check.state === "open") return check.direction === "rollback" ? "identities.backends.rollbackOpen" : "identities.backends.open";
  return "identities.backends.incomplete";
}
