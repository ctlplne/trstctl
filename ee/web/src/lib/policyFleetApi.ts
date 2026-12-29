// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/policy-fleet";

export interface PolicyRef {
  kind: string;
  key: string;
}

export interface PolicyRelease {
  id: string;
  number: number;
  name: string;
  state: "draft" | "published";
  created_by: string;
  approved_by?: string;
  kinds: string[];
}

export interface PolicySite {
  id: string;
  name: string;
  asked_release?: number;
  asked_action: string;
  follows: number;
  state: string;
  why?: string;
  heard_at?: string;
  drift: PolicyRef[];
  exemptions: {
    id: string;
    object: PolicyRef;
    accountable_owner: string;
    reason: string;
    ends_at: string;
    closed: boolean;
    expired: boolean;
  }[];
  failed_objects: { kind: string; key: string; error?: string }[];
}

export interface PolicyRollout {
  id: string;
  release_id: string;
  stages: string[][];
  open_stages: number;
  state: "running" | "paused" | "halted" | "completed" | "taken_back";
  why?: string;
}

export interface PolicyCenter {
  id: string;
  name: string;
  key_fingerprint: string;
  kinds: string[];
  url?: string;
  ended_at?: string;
  offer_action: "none" | "follow" | "take_back" | "hold";
  offer_release?: number;
  offer_name?: string;
  created_by?: string;
  approved_by?: string;
  state: string;
  why?: string;
  follows: number;
  follows_name?: string;
  items: { kind: string; key: string; outcome: string; error?: string }[];
  drift: PolicyRef[];
  last_error?: string;
  not_restored: PolicyRef[];
}

export interface PolicyPreview {
  action: string;
  release_name: string;
  plan: {
    plan_digest: string;
    items: {
      kind: string;
      key: string;
      action: string;
      approvals: string[];
      fields?: { field: string; current: string; planned: string }[];
    }[];
  };
  conflicts: { kind: string; key: string; why: string }[];
  exempted: PolicyRef[];
  not_restored: PolicyRef[];
  policy_module?: string;
  try?: {
    evaluated: number;
    now_refused: number;
    now_allowed: number;
    changed: { names: string[]; was_allowed: boolean; would_allow: boolean }[];
  };
  try_note?: string;
}

export interface PolicyExemption {
  id: string;
  center_id: string;
  object: PolicyRef;
  accountable_owner: string;
  reason: string;
  compensating_control: string;
  ends_at: string;
  closed_at?: string;
  closure_evidence?: string;
}

export interface PolicyKeep extends PolicyRef {
  accountable_owner: string;
  reason: string;
  compensating_control: string;
  ends_at: string;
}

const id = (value: string) => encodeURIComponent(value);
const rollout = (value: string) => `${base}/rollouts/${id(value)}`;
const center = (value: string) => `${base}/centers/${id(value)}`;

export const policyFleetApi = {
  releases: () => req<{ items: PolicyRelease[] }>(`${base}/releases`),
  draft: (name: string, changeSet: unknown) =>
    mutate<PolicyRelease>("POST", `${base}/releases`, {
      name,
      change_set: changeSet,
    }),
  publish: (release: string, reason: string) =>
    mutate<PolicyRelease>("POST", `${base}/releases/${id(release)}/publish`, {
      reason,
    }),
  sites: () => req<{ items: PolicySite[] }>(`${base}/sites`),
  addSite: (installation_id: string, centerName: string, reader: string) =>
    mutate<unknown>("POST", `${base}/sites`, {
      installation_id,
      center: centerName,
      reader,
    }),
  siteCard: (site: string) => req<unknown>(`${base}/sites/${id(site)}/card`),
  removeSite: (site: string) => mutate<unknown>("DELETE", `${base}/sites/${id(site)}`),
  installations: () => req<{ items: { id: string; name: string }[] }>("/api/v1/estate/installations"),
  offer: (enrollment: string) => req<unknown>(`${base}/offers/${id(enrollment)}`),
  receiveReport: (enrollment: string, report: unknown) => mutate<unknown>("POST", `${base}/offers/${id(enrollment)}/report`, report),
  rollouts: () => req<{ items: PolicyRollout[] }>(`${base}/rollouts`),
  start: (release_id: string, stages: string[][]) => mutate<PolicyRollout>("POST", `${base}/rollouts`, { release_id, stages }),
  advance: (value: string, reason: string) => mutate<PolicyRollout>("POST", `${rollout(value)}/advance`, { reason }),
  pause: (value: string) => mutate<PolicyRollout>("POST", `${rollout(value)}/pause`),
  resume: (value: string, reason: string) => mutate<PolicyRollout>("POST", `${rollout(value)}/resume`, { reason }),
  leaveOut: (value: string, site: string, reason: string) => mutate<PolicyRollout>("POST", `${rollout(value)}/sites/${id(site)}/leave-out`, { reason }),
  takeBack: (value: string, sites: string[], reason: string) =>
    mutate<PolicyRollout>("POST", `${rollout(value)}/take-back`, {
      sites,
      reason,
    }),
  centers: () => req<{ items: PolicyCenter[] }>(`${base}/centers`),
  accept: (body: { card: unknown; fingerprint: string; kinds: string[]; url?: string; token?: string; ca_pem?: string; private_egress_cidrs?: string[] }) =>
    mutate<PolicyCenter>("POST", `${base}/centers`, body),
  kinds: (value: string, kinds: string[]) => mutate<PolicyCenter>("POST", `${center(value)}/kinds`, { kinds }),
  end: (value: string) => mutate<PolicyCenter>("DELETE", center(value)),
  importOffer: (value: string, offer: unknown) => mutate<PolicyCenter>("POST", `${center(value)}/offer`, offer),
  check: (value: string) => mutate<PolicyCenter>("POST", `${center(value)}/check`),
  report: (value: string) => req<unknown>(`${center(value)}/report`),
  preview: (value: string, keep: PolicyRef[], put_back: PolicyRef[]) => mutate<PolicyPreview>("POST", `${center(value)}/release-preview`, { keep, put_back }),
  apply: (value: string, plan_digest: string, keep: PolicyKeep[], put_back: PolicyRef[]) =>
    mutate<PolicyCenter>("POST", `${center(value)}/apply`, { plan_digest, keep, put_back }),
  refuse: (value: string, reason: string) => mutate<PolicyCenter>("POST", `${center(value)}/refuse`, { reason }),
  exemptions: () => req<{ items: PolicyExemption[] }>(`${base}/exemptions`),
  exempt: (center_id: string, keep: PolicyKeep) =>
    mutate<PolicyExemption>("POST", `${base}/exemptions`, {
      center_id,
      ...keep,
    }),
  close: (value: string, evidence: string) =>
    mutate<PolicyExemption>("POST", `${base}/exemptions/${id(value)}/close`, {
      evidence,
    }),
};
