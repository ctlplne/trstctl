import { ApiError } from "@/lib/apiTransport";
import type { IdentityTransitionPreview } from "@/lib/api";

export type LifecycleApproval = { requestId: string; status: string };

// The server fingerprint binds tenant, authenticated requester, identity,
// lifecycle version, target state, reason, and public CSR. Reopening a review
// therefore recovers the same command without storing authority in the browser.
// A deliberate successor to a terminal request uses that request's immutable ID.
export function lifecycleCommandKey(plan: IdentityTransitionPreview, closedRequestId?: string): string {
  return reviewedCommandKey("identity-transition", plan.request_fingerprint, closedRequestId);
}

// The API reserves colon-delimited keys for internal commands. Public
// command keys must still be stable across retries and distinct when an
// operator starts a new review after a terminal decision.
export function reviewedCommandKey(command: "identity-transition" | "identity-compromise", fingerprint: string, closedRequestId?: string): string {
  return `${command}-${encodeURIComponent(fingerprint)}${closedRequestId ? `-${encodeURIComponent(closedRequestId)}` : ""}`;
}

// Escape the original request only in the new header. The lookup and
// retry body must retain the original key, including pre-upgrade keys.
export function compromiseRetryKey(effect: "ca" | "host", requestKey: string, jobID: number | undefined, attempts: number): string {
  return `identity-compromise-retry-${effect}-${encodeURIComponent(requestKey)}-${jobID ?? "none"}-${attempts}`;
}

export function lifecycleApproval(error: unknown): LifecycleApproval | null {
  if (!(error instanceof ApiError) || error.status !== 403) return null;
  try {
    const body = JSON.parse(error.body) as Record<string, unknown>;
    if (
      body.code !== "identity_approval_required" ||
      typeof body.approval_request_id !== "string" ||
      !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(body.approval_request_id) ||
      typeof body.approval_status !== "string" ||
      !["pending", "approved", "denied", "expired", "superseded"].includes(body.approval_status)
    )
      return null;
    return { requestId: body.approval_request_id, status: body.approval_status };
  } catch {
    return null;
  }
}

export function canRestartLifecycleApproval(approval: LifecycleApproval): boolean {
  return ["denied", "expired", "superseded"].includes(approval.status);
}
