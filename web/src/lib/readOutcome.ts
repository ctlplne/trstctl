import { ApiError } from "./apiTransport";

export type ReadOutcome = "denied" | "unavailable" | "failed" | "ok";

/** How a refused or failed read is told to the operator. A feature that is
 * switched off answers 404, 501 or 503; that is not a fault of the installation. */
export function readOutcome(error: unknown, permitted: boolean): ReadOutcome {
  if (!permitted) return "denied";
  if (error instanceof ApiError && error.status === 403) return "denied";
  if (error instanceof ApiError && [404, 501, 503].includes(error.status)) return "unavailable";
  return error ? "failed" : "ok";
}

export type GridReadState = "permission-denied" | "loading" | "unavailable" | "error" | undefined;

export function gridReadState(outcome: ReadOutcome, loading: boolean): GridReadState {
  if (outcome === "denied") return "permission-denied";
  if (loading) return "loading";
  if (outcome === "unavailable") return "unavailable";
  if (outcome === "failed") return "error";
  return undefined;
}
