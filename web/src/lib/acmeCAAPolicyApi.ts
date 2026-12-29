import { mutate, req } from "./apiTransport";
import type { ACMECAAPolicy, ACMECAAPolicyInput } from "./api-types.gen";

export const getACMECAAPolicy = (signal?: AbortSignal) => req<ACMECAAPolicy>("/api/v1/acme/caa-policy", { signal });

/** An empty issuer_domain turns the tenant-wide check off. */
export const putACMECAAPolicy = (input: ACMECAAPolicyInput, idempotencyKey?: string) =>
  mutate<ACMECAAPolicy>("PUT", "/api/v1/acme/caa-policy", input, idempotencyKey);
