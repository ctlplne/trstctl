// SPDX-License-Identifier: BUSL-1.1

import type { Notification } from "./api";

const findingID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Only a matching pair of server-issued keys identifies the record. An
// observed path or alert message can describe more than one key.
export function riskFindingID(notice: Notification | undefined): string | undefined {
  if (notice?.kind !== "risk.urgent" || notice.destination !== "notification.risk") return;
  const key = notice.operation_id;
  if (!key?.startsWith("urgent-risk:") || key !== notice.idempotency_key) return;
  const id = key.slice("urgent-risk:".length);
  return findingID.test(id) ? id : undefined;
}

// null means ordinary inventory. An invalid alert must stay scoped even
// on refresh, because the server interprets an empty ID as no filter.
export function discoveryAlertScope(params: URLSearchParams): string | null {
  const ids = params.getAll("finding_id");
  if (!ids.length) return null;
  return ids.length === 1 && findingID.test(ids[0]) ? ids[0] : "";
}
