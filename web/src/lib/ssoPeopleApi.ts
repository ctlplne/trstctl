import { mutate, req } from "./apiTransport";
import type { SSOPersonList, SSOPersonSessionsEnded } from "./api-types.gen";

// People who signed in through an identity provider or a directory. They have
// no member record until an administrator adds one.
export const listSSOPeople = (options?: { limit?: number; cursor?: string }) => {
  const qs = new URLSearchParams();
  if (options?.limit != null) qs.set("limit", String(options.limit));
  if (options?.cursor) qs.set("cursor", options.cursor);
  const suffix = qs.toString();
  return req<SSOPersonList>(`/api/v1/access/sso-people${suffix ? `?${suffix}` : ""}`);
};

export const endSSOPersonSessions = (subject: string, idempotencyKey?: string) =>
  mutate<SSOPersonSessionsEnded>("POST", `/api/v1/access/sso-people/${encodeURIComponent(subject)}/end-sessions`, {}, idempotencyKey);
