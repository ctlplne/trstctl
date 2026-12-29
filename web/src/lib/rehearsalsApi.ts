import { mutate, req } from "./apiTransport";
import type { RehearsalRun, RehearsalRunList, RehearsalRunRequest, RehearsalScenario, RehearsalScenarioList, RehearsalScenarioRequest } from "./api-types.gen";

export type RehearsalMode = RehearsalRunRequest["mode"];
export type RehearsalKind = RehearsalScenarioRequest["kind"];
export type RehearsalCandidateKind = RehearsalScenarioRequest["candidate"]["kind"];
export type RehearsalStep = NonNullable<RehearsalScenarioRequest["steps"]>[number];

export const rehearsalKinds: readonly RehearsalKind[] = [
  "approval_resumption",
  "target_outage",
  "renewal_failure",
  "revoked_credential",
  "stale_policy",
  "restore",
  "retry",
];
export const rehearsalModes: readonly RehearsalMode[] = ["static_preview", "mocked_rehearsal", "sandbox_execution", "live_observation"];
export const rehearsalCandidateKinds: readonly RehearsalCandidateKind[] = ["identity", "issuer", "profile", "target", "binary"];

/** The server answers 404 when the incident feature is switched off and 501 when the deployment does not serve it. */
export const listRehearsalScenarios = (signal?: AbortSignal) => req<RehearsalScenarioList>("/api/v1/rehearsals/scenarios", { signal });

export const getRehearsalScenario = (id: string, signal?: AbortSignal) =>
  req<RehearsalScenario>(`/api/v1/rehearsals/scenarios/${encodeURIComponent(id)}`, { signal });

/** Saving a scenario with no steps makes the server write the steps it proposes for the kind. */
export const saveRehearsalScenario = (request: RehearsalScenarioRequest, idempotencyKey?: string) =>
  mutate<RehearsalScenario>("POST", "/api/v1/rehearsals/scenarios", request, idempotencyKey);

export const reviseRehearsalScenario = (id: string, request: RehearsalScenarioRequest, idempotencyKey?: string) =>
  mutate<RehearsalScenario>("PUT", `/api/v1/rehearsals/scenarios/${encodeURIComponent(id)}`, request, idempotencyKey);

export const listRehearsalRuns = (scenarioID: string, signal?: AbortSignal) =>
  req<RehearsalRunList>(`/api/v1/rehearsals/scenarios/${encodeURIComponent(scenarioID)}/runs`, { signal });

export const getRehearsalRun = (id: string, signal?: AbortSignal) => req<RehearsalRun>(`/api/v1/rehearsals/runs/${encodeURIComponent(id)}`, { signal });

export const startRehearsalRun = (scenarioID: string, mode: RehearsalMode, idempotencyKey?: string) =>
  mutate<RehearsalRun>("POST", `/api/v1/rehearsals/scenarios/${encodeURIComponent(scenarioID)}/runs`, { mode } satisfies RehearsalRunRequest, idempotencyKey);

/** The word a run's label starts with for each mode. A mocked success must never read as live. */
export const rehearsalModeWord: Record<RehearsalMode, string> = {
  static_preview: "preview",
  mocked_rehearsal: "mocked",
  sandbox_execution: "sandbox",
  live_observation: "live",
};

/** The label the server recorded, or the label the mode's word and the verdict give while the server has none yet. */
export function rehearsalRunLabel(run: Pick<RehearsalRun, "label" | "mode" | "verdict" | "status">): string {
  if (run.label) return run.label;
  return `${rehearsalModeWord[run.mode]}: ${run.verdict ?? (run.status === "running" ? "running" : "unknown")}`;
}

/** Whether a label claims a live run. Used to hold the claim to the observations behind it. */
export function claimsLive(run: Pick<RehearsalRun, "label" | "mode" | "verdict" | "status">): boolean {
  return rehearsalRunLabel(run).startsWith("live:");
}

export function liveClaimIsBacked(run: Pick<RehearsalRun, "observations">): boolean {
  return run.observations.length > 0 && run.observations.every((observation) => observation.source === "live_receipt");
}
