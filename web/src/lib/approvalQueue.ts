import type { Me, PendingApprovalRequest } from "@/lib/api";

export type ApprovalActionKind = PendingApprovalRequest["action"];
export type ApprovalQueueRow = PendingApprovalRequest;
// Mirrors authz.ApprovalRights (a Go test compares them); an administrator holds them all. The
// API still checks the right for each request.
export const reviewPermissions = [
  "policy:write",
  "access:write",
  "privacy:write",
  "certs:issue",
  "issuers:write",
  "keys:approve",
  "ssh:krl.adopt",
  "access:approve",
  "secrets:write",
] as const;

// A different reviewer can see a different set of pending and historical decisions.
// Never retain a prior role's cached list, open review or draft denial.
export function reviewScope(user: Me | null) {
  return JSON.stringify([user?.tenant_id, user?.subject, user?.signed_in_at, [...(user?.permissions ?? [])].sort()]);
}

export const approvalRequestsQueryKey = ["approval-requests", { status: "pending" }] as const;
export const approvalRequestHistoryQueryKey = ["approval-requests", { status: "all" }] as const;

/** S-C18: the queue rendered whatever the served `approvals` attribute held —
 * "1 of 2", "1/2", a bare count, or a placeholder — so "how many more do I
 * need" was a reading-comprehension exercise per row. This parses the shapes
 * the server actually emits into have/need; anything else keeps its raw text
 * rather than being guessed at. */
export type ApprovalProgress = { have: number; need: number; remaining: number };

export function parseApprovalProgress(raw: string): ApprovalProgress | null {
  const value = raw.trim();
  if (!value) return null;
  // "1 of 2", "1/2", "1 de 2" — a count, a separator, a threshold.
  const pair = value.match(/^(\d+)\s*(?:\/|of|de|von)\s*(\d+)$/i);
  if (pair) {
    const have = Number(pair[1]);
    const need = Number(pair[2]);
    if (need <= 0) return null;
    return { have, need, remaining: Math.max(0, need - have) };
  }
  return null;
}

/** AUD-77: the queue is a projection of real approval requests. An identity's
 * lifecycle state is inventory, not proof that anybody requested an action. */
export function approvalRows(requests: PendingApprovalRequest[]): ApprovalQueueRow[] {
  return requests.filter((request) => request.status === "pending");
}

export function requesterMatchesPrincipal(row: ApprovalQueueRow, user: Me | null): boolean {
  if (!user) return false;
  // The server also knows which API tokens the signed-in person created.
  if (row.own_request) return true;
  const requester = row.requester.toLowerCase();
  if (!requester) return false;
  return requester === user.email?.toLowerCase() || requester === user.subject.toLowerCase();
}

export function approvalAuditHref(row: ApprovalQueueRow): string {
  // Audit q matches a contiguous substring; the ID and digest are separate
  // event fields. The request ID finds both the request and its decisions.
  const q = new URLSearchParams({ q: row.id });
  return `/audit?${q.toString()}`;
}
