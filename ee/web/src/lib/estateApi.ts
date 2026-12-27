// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/estate";

export interface EstateCard {
  format: string;
  share_id: string;
  center: string;
  data: string[];
  expires_at: string;
  public_jwks: unknown;
}

export interface EstateShare {
  id: string;
  center: string;
  reader: string;
  data: string[];
  expires_at: string;
  active: boolean;
  card?: EstateCard;
}

export interface EstateInstallation {
  id: string;
  name: string;
  business_unit: string;
  method: "network" | "file";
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
  importBundle: (id: string, bundle: unknown) =>
    mutate<{ added: number; changed: number; removed: number }>("POST", `${base}/installations/${encodeURIComponent(id)}/import`, bundle),
  collect: (id: string) => mutate<EstateInstallation>("POST", `${base}/installations/${encodeURIComponent(id)}/collect`),
  conflicts: () => req<{ items: EstateConflict[] }>(`${base}/conflicts?limit=200`),
  decide: (body: { identity: string; attribute: string; value: string; reason: string }) => mutate<EstateConflict>("POST", `${base}/conflicts/decide`, body),
  shares: () => req<{ items: EstateShare[] }>(`${base}/shares`),
  allow: (body: { center: string; reader: string; data: string[]; expires_at: string }) => mutate<EstateShare>("POST", `${base}/shares`, body),
  end: (id: string) => mutate<EstateShare>("DELETE", `${base}/shares/${encodeURIComponent(id)}`),
  exportShare: (id: string) => req<unknown>(`${base}/shares/${encodeURIComponent(id)}/export`),
  evidence: () => req<unknown>(`${base}/evidence`),
  table: () => req<{ csv: string }>(`${base}/export?format=csv`),
};
