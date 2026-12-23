import { mutate, req } from "./apiTransport";
import type { Observation, ObservationList, Observer, ObserverList, ObserverRequest } from "./api-types.gen";

export type ObserverVerdict = Observation["verdict"];

export const listObservers = (signal?: AbortSignal) => req<ObserverList>("/api/v1/observers", { signal });

export const registerObserver = (request: ObserverRequest, idempotencyKey?: string) => mutate<Observer>("POST", "/api/v1/observers", request, idempotencyKey);

/** The update replaces the whole configuration, so a field left out is cleared. */
export const updateObserver = (id: string, request: ObserverRequest, idempotencyKey?: string) =>
  mutate<Observer>("PUT", `/api/v1/observers/${encodeURIComponent(id)}`, request, idempotencyKey);

export function listObservations(filter: { observerID?: string; endpoint?: string; limit?: number }, signal?: AbortSignal) {
  const query = new URLSearchParams();
  if (filter.observerID) query.set("observer_id", filter.observerID);
  if (filter.endpoint) query.set("endpoint", filter.endpoint);
  query.set("limit", String(filter.limit ?? 100));
  return req<ObservationList>(`/api/v1/observations?${query.toString()}`, { signal });
}
