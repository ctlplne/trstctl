// SPDX-License-Identifier: BUSL-1.1

import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/cmdb-sync/instances";

export type FieldOwner = "trstctl" | "customer" | "nobody";

export interface CmdbSyncField {
  column: string;
  value?: string;
  ownership: FieldOwner;
}

export interface CmdbSyncSettings {
  name: string;
  url: string;
  auth: "basic" | "api_key" | "bearer";
  username?: string;
  class: string;
  api: "cmdb_instance" | "table";
  source: string;
  mode: "update" | "link";
  scope?: {
    include_imported?: boolean;
    owner_ids?: string[];
    issuer_contains?: string;
    name_suffixes?: string[];
  };
  fields?: CmdbSyncField[];
  relation_type?: string;
  ca_pem?: string;
  private_egress_cidrs?: string[];
  check_minutes?: number;
  max_writes_per_minute?: number;
}

export interface CmdbSyncInstance {
  id: string;
  settings: CmdbSyncSettings;
  state: "draft" | "enabled" | "off";
  previewed: boolean;
  paused_until?: string;
  last_error?: string;
  last_success_at?: string;
  checked_at?: string;
  counts: Record<string, number>;
  waiting: number;
}

export interface CmdbSyncPreview {
  total: number;
  records: {
    certificate_id: string;
    name: string;
    action: string;
    sys_id?: string;
    changes?: string[];
    note?: string;
  }[];
}

export interface CmdbSyncItem {
  item_id: string;
  name: string;
  status: "synced" | "conflict" | "duplicate" | "failed" | "missing";
  sys_id?: string;
  conflicts?: { field: string; ours: string; theirs: string }[];
  kept?: Record<string, string>;
  error?: string;
  note?: string;
  synced_at?: string;
}

const one = (id: string) => `${base}/${encodeURIComponent(id)}`;

export const cmdbSyncApi = {
  ownerChoices: (cursor = "") =>
    req<{ items: { id: string; name: string }[]; next_cursor?: string }>(`/api/v1/owners?limit=100&cursor=${encodeURIComponent(cursor)}`),
  list: () => req<{ items: CmdbSyncInstance[] }>(base),
  get: (id: string) => req<CmdbSyncInstance>(one(id)),
  create: (body: CmdbSyncSettings & { credential: string }) => mutate<CmdbSyncInstance>("POST", base, body),
  update: (id: string, body: CmdbSyncSettings & { credential?: string }) => mutate<CmdbSyncInstance>("PUT", one(id), body),
  credential: (id: string, credential: string) => mutate<CmdbSyncInstance>("PUT", `${one(id)}/credential`, { credential }),
  remove: (id: string) => mutate<CmdbSyncInstance>("DELETE", one(id)),
  preview: (id: string) => mutate<CmdbSyncPreview>("POST", `${one(id)}/preview`),
  enable: (id: string, reason: string) => mutate<CmdbSyncInstance>("POST", `${one(id)}/enable`, { reason }),
  disable: (id: string) => mutate<{ stays: string }>("POST", `${one(id)}/disable`),
  sync: (id: string) => mutate<CmdbSyncInstance>("POST", `${one(id)}/sync`),
  items: (id: string, status: string, cursor = "") =>
    req<{ items: CmdbSyncItem[]; next_cursor?: string }>(`${one(id)}/items?status=${encodeURIComponent(status)}&cursor=${encodeURIComponent(cursor)}`),
  decide: (id: string, item: string, decision: "keep" | "overwrite" | "recreate", reason: string, field?: string) =>
    mutate<CmdbSyncItem>("POST", `${one(id)}/items/${encodeURIComponent(item)}/decide`, { decision, reason, field }),
};
