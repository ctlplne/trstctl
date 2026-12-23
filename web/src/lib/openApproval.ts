import { req } from "./apiTransport";
import type { ApprovalRequestList, PendingApprovalRequest } from "./api-types.gen";

const MAX_PAGES = 5;

/** The person's own open request (waiting, or approved and not yet used) for one
 * object and action: the one a person who closed the page comes back to. The
 * object is named by its resource kind and a reference the server keeps with the
 * request. Returns null when there is none or when the person may not read the
 * approval queue, so the caller then relies on asking again, which the server
 * answers with the same request for the same values. */
export async function findOwnOpenApproval(
  match: { requester: string; kind: PendingApprovalRequest["resource_kind"]; actions: string[]; reference: string },
  signal?: AbortSignal,
): Promise<PendingApprovalRequest | null> {
  const found: PendingApprovalRequest[] = [];
  try {
    for (const status of ["pending", "approved"] as const) {
      let cursor = "";
      for (let page = 0; page < MAX_PAGES; page += 1) {
        const query = new URLSearchParams({ status, limit: "100" });
        if (cursor) query.set("cursor", cursor);
        const list = await req<ApprovalRequestList>(`/api/v1/approval-requests?${query.toString()}`, { signal });
        for (const item of list.items ?? []) {
          if (
            (item.own_request || item.requester === match.requester) &&
            item.resource_kind === match.kind &&
            match.actions.includes(item.action) &&
            (item.resource_id === match.reference || (item.evidence_refs ?? []).includes(match.reference))
          ) {
            found.push(item);
          }
        }
        cursor = list.next_cursor ?? "";
        if (!cursor) break;
      }
    }
  } catch {
    return null;
  }
  const open = found.filter((item) => Date.parse(item.expires_at) > Date.now() || Number.isNaN(Date.parse(item.expires_at)));
  open.sort((a, b) => b.created_at.localeCompare(a.created_at));
  return open[0] ?? null;
}
