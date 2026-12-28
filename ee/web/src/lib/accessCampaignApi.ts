// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/access";

export interface AccessRoundSummary {
  id: string;
  number: number;
  state: "collecting" | "open" | "closed";
  ends_at: string;
  counts?: { rows: number; waiting: number; kept: number; withdrawn: number; excepted: number; proven_gone: number; still_open: number };
}

export interface AccessCampaign {
  id: string;
  definition: {
    name: string;
    scope: { type: string; value?: string };
    every_months: number;
    undecided: string;
  };
  next_start?: string;
  stopped_at?: string;
  rounds?: AccessRoundSummary[];
}

export interface AccessItem {
  item_id: string;
  round_id: string;
  access_ref: string;
  kind: string;
  display_name: string;
  resource: string;
  entitlement: string;
  risk: "high" | "medium" | "low";
  facts: string[];
  owner_record?: string;
  change: string;
  previous_decision?: string;
  reviewer?: string;
  reviewer_rule: string;
  decision?: string;
  decided_by?: string;
  on_behalf_of?: string;
  decided_at?: string;
  reason?: string;
  withdrawal?: "due" | "open" | "proven";
  withdrawal_detail?: string;
  checked_at?: string;
}

export interface AccessRound extends AccessRoundSummary {
  campaign_name: string;
  problems: string[];
  items: AccessItem[];
}

export interface AccessException {
  id: string;
  display_name: string;
  accountable: string;
  reason: string;
  control: string;
  granted_by: string;
  ends_at: string;
  asked_at?: string;
  ended_at?: string;
  end_reason?: string;
}

export interface AccessDelegation {
  id: string;
  reviewer: string;
  delegate: string;
  until: string;
  reason: string;
  active: boolean;
  ended_at?: string;
}

export interface AccessQueue {
  items: (AccessItem & { campaign_name: string; ends_at: string })[];
  exceptions: AccessException[];
}

export interface AccessDecision {
  item_id: string;
  decision: "keep" | "withdraw" | "exception";
  reason?: string;
  accountable?: string;
  control?: string;
  ends_at?: string;
}

export const accessCampaignApi = {
  queue: () => req<AccessQueue>(`${base}/campaign-queue`),
  decide: (round: string, decisions: AccessDecision[]) =>
    mutate<{ decided: string[]; refused: { item_id: string; why: string }[] }>("POST", `${base}/campaign-rounds/${round}/decisions`, { decisions }),
  campaigns: () => req<{ items: AccessCampaign[] }>(`${base}/campaigns`),
  create: (definition: Record<string, unknown>) => mutate<AccessCampaign>("POST", `${base}/campaigns`, definition),
  stop: (id: string) => mutate<AccessCampaign>("POST", `${base}/campaigns/${id}/stop`),
  start: (id: string) => mutate<AccessRound>("POST", `${base}/campaigns/${id}/rounds`, {}),
  round: (id: string) => req<AccessRound>(`${base}/campaign-rounds/${id}`),
  close: (id: string) => mutate<AccessRound>("POST", `${base}/campaign-rounds/${id}/close`),
  reassign: (id: string, item_ids: string[], reviewer: string, reason: string) =>
    mutate<AccessRound>("POST", `${base}/campaign-rounds/${id}/reassign`, { item_ids, reviewer, reason }),
  withdraw: (id: string, item_id: string) => mutate<AccessRound>("POST", `${base}/campaign-rounds/${id}/withdrawals`, { item_id }),
  result: (id: string) => req<unknown>(`${base}/campaign-rounds/${id}/result`),
  exceptions: () => req<{ items: AccessException[] }>(`${base}/exceptions`),
  answer: (id: string, answer: { answer: "renew" | "end"; reason: string; ends_at?: string }) =>
    mutate<AccessException>("POST", `${base}/exceptions/${id}/answer`, answer),
  delegations: () => req<{ items: AccessDelegation[] }>(`${base}/delegations`),
  delegate: (body: { reviewer?: string; delegate: string; until: string; reason: string }) => mutate<AccessDelegation>("POST", `${base}/delegations`, body),
  endDelegation: (id: string) => mutate<AccessDelegation>("DELETE", `${base}/delegations/${id}`),
};
