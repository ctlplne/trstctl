import { mutate, newIdempotencyKey } from "./apiTransport";
import type { PAMRecording, PAMSession } from "./api-types.gen";

const session = (id: string) => `/api/v1/access/sessions/${encodeURIComponent(id)}`;

// Ending another person's live gateway session needs access:terminate, not access:write.
export const terminatePAMSession = (id: string, reason: string, idempotencyKey = newIdempotencyKey()) =>
  mutate<PAMSession>("POST", `${session(id)}/terminate`, { reason }, idempotencyKey);

export const holdPAMRecording = (id: string, reason: string, idempotencyKey = newIdempotencyKey()) =>
  mutate<PAMRecording>("POST", `${session(id)}/recording/legal-hold`, { reason }, idempotencyKey);

export const releasePAMRecording = (id: string, idempotencyKey = newIdempotencyKey()) =>
  mutate<PAMRecording>("DELETE", `${session(id)}/recording/legal-hold`, undefined, idempotencyKey);
