import { mutate } from "./apiTransport";
import type { TransitDeleteRequest, TransitKey, TransitKeyDeleted, TransitTrimRequest } from "./api-types.gen";

/** Destroys every version below minAvailableVersion. Irreversible. Needs keys:approve. */
export const trimTransitKey = (request: TransitTrimRequest, idempotencyKey?: string) =>
  mutate<TransitKey>("POST", "/api/v1/transit/keys/trim", request, idempotencyKey);

/** Destroys the key and every version of it. Irreversible. Needs keys:approve and the key's name repeated. */
export const deleteTransitKey = (request: TransitDeleteRequest, idempotencyKey?: string) =>
  mutate<TransitKeyDeleted>("POST", "/api/v1/transit/keys/delete", request, idempotencyKey);
