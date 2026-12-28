import { mutate, req } from "./apiTransport";
import type {
  AuditVerificationKeySet,
  OrderedRollout,
  OrderedRolloutActRequest,
  OrderedRolloutList,
  OrderedRolloutPreview,
  OrderedRolloutRecord,
  OrderedRolloutRequest,
  OrderedRolloutRun,
  OrderedRolloutRunList,
} from "./api-types.gen";

const rollouts = "/api/v1/ordered-rollouts";
const runs = "/api/v1/ordered-rollout-runs";
const one = (base: string, id: string) => `${base}/${encodeURIComponent(id)}`;

export type RunAct = "retry" | "leave-out" | "take-back" | "pause" | "resume";

export const orderedRolloutsApi = {
  list: (signal?: AbortSignal) => req<OrderedRolloutList>(rollouts, { signal }),
  get: (id: string, signal?: AbortSignal) => req<OrderedRollout>(one(rollouts, id), { signal }),
  preview: (request: OrderedRolloutRequest) => mutate<OrderedRolloutPreview>("POST", `${rollouts}/preview`, request),
  create: (request: OrderedRolloutRequest, key: string) => mutate<OrderedRollout>("POST", rollouts, request, key),
  update: (id: string, request: OrderedRolloutRequest, key: string) => mutate<OrderedRollout>("PUT", one(rollouts, id), request, key),
  end: (id: string, reason: string, key: string) => mutate<OrderedRollout>("POST", `${one(rollouts, id)}/end`, { reason }, key),
  runs: (id: string, signal?: AbortSignal) => req<OrderedRolloutRunList>(`${one(rollouts, id)}/runs`, { signal }),
  start: (id: string, reason: string, key: string) => mutate<unknown>("POST", `${one(rollouts, id)}/runs`, { reason }, key),
  act: (runID: string, act: RunAct, request: OrderedRolloutActRequest, key: string) =>
    mutate<OrderedRolloutRun>("POST", `${one(runs, runID)}/${act}`, request, key),
  record: (runID: string) => req<OrderedRolloutRecord>(`${one(runs, runID)}/record`),
  verificationKeys: () => req<AuditVerificationKeySet>("/api/v1/audit/verification-keys"),
};
