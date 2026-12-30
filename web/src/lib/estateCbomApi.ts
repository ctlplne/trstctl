// SPDX-License-Identifier: BUSL-1.1

import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/estate";

export interface EstateCard {
  format: string;
  share_id: string;
  center: string;
  data: string[];
  expires_at: string;
  fingerprint: string;
  public_jwks: unknown;
}

export interface EstateFetch {
  reader: string;
  last_at: string;
  count: number;
  entries: number;
}

export interface EstateCardPreview {
  center: string;
  key_fingerprint: string;
  earlier: { name: string; key_fingerprint: string; removed: boolean }[];
}

export interface EstateUpload {
  state: "queued" | "working" | "done" | "failed" | "held";
  entries: number;
  to_record: number;
  recorded: number;
  added: number;
  changed: number;
  removed: number;
  error?: string;
}

export interface EstateShare {
  id: string;
  center: string;
  reader: string;
  data: string[];
  expires_at: string;
  active: boolean;
  card?: EstateCard;
  key_fingerprint?: string;
  current_key_fingerprint?: string;
  agreed_by?: string;
  fetches: number;
  last_fetch?: EstateFetch;
  needs_confirmation: boolean;
  why?: string;
}

export interface EstateInstallation {
  id: string;
  name: string;
  business_unit: string;
  method: "network" | "file";
  url?: string;
  share_id?: string;
  schedule_enabled?: boolean;
  key_fingerprint: string;
  import?: EstateUpload;
  data_taken_at?: string;
  stale: boolean;
  items: number;
  missing: string[];
  why: string;
}

export interface EstatePicture {
  total: {
    items: number;
    certificates: number;
    keys: number;
    at_risk: number;
    quantum_vulnerable: number;
    unknown_algorithm: number;
    conflicts: number;
  };
  groups: {
    value: string;
    items: number;
    at_risk: number;
    quantum_vulnerable: number;
  }[];
  truncated: boolean;
  not_covered: string[];
}

export interface EstateItem {
  identity: string;
  class: string;
  name: string;
  algorithm?: string;
  owner?: string;
  at_risk: boolean;
  places: { installation: string; locations: string[] }[];
  conflicts: string[];
}

export interface EstateConflict {
  identity: string;
  attribute: string;
  name?: string;
  values: { value: string; installation_id: string; installation: string }[];
  open: boolean;
  decision?: { value: string; reason: string; by: string };
}

export const estateApi = {
  picture: (view: string, risk: boolean) => req<EstatePicture>(`${base}/picture?view=${encodeURIComponent(view)}&risk=${risk}`),
  items: (risk: boolean, cursor = "") =>
    req<{ items: EstateItem[]; next_cursor?: string }>(`${base}/items?limit=50&risk=${risk}&cursor=${encodeURIComponent(cursor)}`),
  installations: () => req<{ items: EstateInstallation[] }>(`${base}/installations`),
  register: (body: unknown) => mutate<EstateInstallation>("POST", `${base}/installations`, body),
  remove: (id: string) => mutate<EstateInstallation>("DELETE", `${base}/installations/${encodeURIComponent(id)}`),
  importBundle: (id: string, bundle: unknown) => mutate<{ state: string }>("POST", `${base}/installations/${encodeURIComponent(id)}/import`, bundle),
  preview: (card: unknown) => mutate<EstateCardPreview>("POST", `${base}/installations/preview`, { card }),
  confirm: (id: string) => mutate<EstateShare>("POST", `${base}/shares/${encodeURIComponent(id)}/confirm`),
  schedule: (id: string, enabled: boolean) => mutate<EstateInstallation>("POST", `${base}/installations/${encodeURIComponent(id)}/schedule`, { enabled }),
  collect: (id: string) => mutate<EstateInstallation>("POST", `${base}/installations/${encodeURIComponent(id)}/collect`),
  conflicts: (cursor = "", signal?: AbortSignal) =>
    req<{ items: EstateConflict[]; next_cursor?: string }>(`${base}/conflicts?limit=50&cursor=${encodeURIComponent(cursor)}`, { signal }),
  decide: (body: { identity: string; attribute: string; value: string; reason: string }) => mutate<EstateConflict>("POST", `${base}/conflicts/decide`, body),
  shares: () => req<{ items: EstateShare[] }>(`${base}/shares`),
  allow: (body: { center: string; reader: string; data: string[]; expires_at: string }) => mutate<EstateShare>("POST", `${base}/shares`, body),
  end: (id: string) => mutate<EstateShare>("DELETE", `${base}/shares/${encodeURIComponent(id)}`),
  exportShare: (id: string) => req<unknown>(`${base}/shares/${encodeURIComponent(id)}/export`),
  evidence: () => req<unknown>(`${base}/evidence`),
  table: () => req<{ csv: string }>(`${base}/export?format=csv`),
};
