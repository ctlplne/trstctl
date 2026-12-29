import { req } from "./apiTransport";
import type {
  IssuerMove,
  IssuerMoveActionRequest,
  IssuerMoveLeftovers,
  IssuerMoveList,
  IssuerMovePreview,
  IssuerMoveRequest,
  IssuerMoveRevokeRequest,
  IssuerMoveRevokeResult,
  IssuerSiteList,
} from "./api-types.gen";

const moves = "/api/v1/lifecycle/issuer-moves";

/** Whose certificates move: exactly one of these is set. */
export type IssuerSelector = { distrust_entry?: string; issuer?: string; authority_id?: string };

export const selectorKeys = ["distrust_entry", "issuer", "authority_id"] as const;

export function selectorFrom(params: URLSearchParams): IssuerSelector | null {
  for (const key of selectorKeys) {
    const value = params.get(key);
    if (value) return { [key]: value };
  }
  return null;
}

/** The console page that starts a move from one place in the product. */
export function moveCertificatesPath(selector: IssuerSelector): string {
  return "/move-certificates?" + new URLSearchParams(selector as Record<string, string>);
}

function post<T>(path: string, body: unknown, key?: string) {
  return req<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(key ? { "Idempotency-Key": key } : {}) },
    body: JSON.stringify(body),
  });
}

export const issuerMovesApi = {
  sites: (selector: IssuerSelector, cursor = "") =>
    req<IssuerSiteList>(moves + "/sites?" + new URLSearchParams({ ...(selector as Record<string, string>), ...(cursor ? { cursor } : {}) })),
  preview: (input: IssuerMoveRequest) => post<IssuerMovePreview>(moves + "/preview", input),
  start: (input: IssuerMoveRequest, key: string) => post<IssuerMove>(moves, input, key),
  list: () => req<IssuerMoveList>(moves),
  get: (id: string) => req<IssuerMove>(moves + "/" + encodeURIComponent(id)),
  proceed: (id: string, input: IssuerMoveActionRequest, key: string) => post<IssuerMove>(moves + "/" + encodeURIComponent(id) + "/continue", input, key),
  leftovers: (id: string) => req<IssuerMoveLeftovers>(moves + "/" + encodeURIComponent(id) + "/leftovers"),
  revokeLeftovers: (id: string, input: IssuerMoveRevokeRequest, key: string) =>
    post<IssuerMoveRevokeResult>(moves + "/" + encodeURIComponent(id) + "/revoke-leftovers", input, key),
  rollback: (id: string, input: IssuerMoveActionRequest, key: string) => post<IssuerMove>(moves + "/" + encodeURIComponent(id) + "/rollback", input, key),
};
