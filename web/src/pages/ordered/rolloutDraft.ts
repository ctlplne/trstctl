import type { Agent, DeploymentTarget, OrderedRolloutRequest } from "@/lib/api-types.gen";
import type { Certificate, Identity } from "@/lib/api";
import { agentOf, destinationsOf, hours, minutes, verifyAddressOf, type Plan } from "@/lib/orderedRolloutView";

/** What a person has chosen so far in the guided way. It holds no secret, so it
 * may wait in the tab while somebody else approves. */
export type Draft = {
  firewalls: string[];
  windowAllowed: string[];
  identityId: string;
  servers: string[];
  together: boolean;
  pins: Record<string, string>;
  /** Who hears when a destination holds a run up, by destination. */
  owners: Record<string, string>;
  observeAgent: string;
  observeAddress: string;
  serverName: string;
  overlapHours: string;
  compromiseMinutes: string;
  revokeOld: boolean;
  name: string;
  reason: string;
};

export const emptyDraft: Draft = {
  firewalls: [],
  windowAllowed: [],
  identityId: "",
  servers: [],
  together: false,
  pins: {},
  owners: {},
  observeAgent: "",
  observeAddress: "",
  serverName: "",
  overlapHours: "24",
  compromiseMinutes: "5",
  revokeOld: false,
  name: "",
  reason: "",
};

// Kept while the console stays loaded: a person leaves for the approval request
// and comes back to the same choices.
const drafts = new Map<string, Draft>();

export const savedDraft = (rollout: string): Draft | null => drafts.get(rollout) ?? null;

export function keepDraft(rollout: string, draft: Draft | null) {
  if (draft) drafts.set(rollout, draft);
  else drafts.delete(rollout);
}

export function draftOfRollout(plan: Plan, name: string): Draft {
  const all = destinationsOf(plan);
  const serve = plan.stages.find((stage) => stage.mode === "serve");
  return {
    ...emptyDraft,
    firewalls: all.filter((d) => d.mode === "beside").map((d) => d.target_id),
    windowAllowed: all.filter((d) => d.window_allowed).map((d) => d.target_id),
    identityId: plan.identity_id,
    servers: all.filter((d) => d.mode === "serve" && d.target_id !== plan.key_home).map((d) => d.target_id),
    together: Boolean(serve?.together),
    owners: Object.fromEntries(all.flatMap((d) => (d.owner_id ? [[d.target_id, d.owner_id]] : []))),
    observeAgent: plan.observe?.agent_id ?? "",
    observeAddress: plan.observe?.address ?? "",
    serverName: plan.observe?.server_name ?? "",
    overlapHours: String(hours(plan.overlap)),
    compromiseMinutes: String(minutes(plan.compromise_overlap)),
    revokeOld: Boolean(plan.revoke_old),
    name,
  };
}

export const keyHomeOf = (identity: Identity | undefined) =>
  typeof identity?.attributes?.deployment_target_id === "string" ? identity.attributes.deployment_target_id : "";

/** The certificate that the identity serves today: the active one that ends last. */
export function certificateOf(identity: Identity | undefined, certificates: Certificate[]): Certificate | undefined {
  if (!identity) return undefined;
  return certificates
    .filter((c) => c.status === "active" && c.identity_ids?.includes(identity.id))
    .sort((a, b) => (b.not_after ?? "").localeCompare(a.not_after ?? ""))[0];
}

/** Whether the key of this destination is made where it is used. */
export const makesItsOwnKey = (target: DeploymentTarget) => target.config?.executor === "agent" || target.config?.key_generation === "appliance";

export function observeDefaults(draft: Draft, home: DeploymentTarget | undefined, names: string[]) {
  return {
    agent: draft.observeAgent || (home ? agentOf(home) : ""),
    address: draft.observeAddress || verifyAddressOf(home),
    serverName: draft.serverName || names.find((n) => /[a-z]/i.test(n) && !n.includes("*")) || "",
  };
}

export function requestOf(draft: Draft, home: DeploymentTarget | undefined, agents: Agent[], names: string[]): OrderedRolloutRequest {
  const observe = observeDefaults(draft, home, names);
  const owned = (id: string) => (draft.owners[id] ? { owner_id: draft.owners[id] } : {});
  const beside = draft.firewalls.map((id) => ({ target_id: id, copy_key: true, window_allowed: draft.windowAllowed.includes(id), ...owned(id) }));
  const serve = [
    { target_id: home?.id ?? "", ...owned(home?.id ?? "") },
    ...draft.servers.filter((id) => id !== home?.id).map((id) => ({ target_id: id, copy_key: true, ...owned(id) })),
  ];
  return {
    name: draft.name.trim(),
    identity_id: draft.identityId,
    stages: [
      ...(beside.length > 0 ? [{ mode: "beside" as const, destinations: beside }] : []),
      { mode: "serve" as const, together: draft.together, destinations: serve },
    ],
    overlap_hours: Number(draft.overlapHours),
    compromise_overlap_minutes: Number(draft.compromiseMinutes),
    revoke_old: draft.revokeOld,
    ...(observe.address && agents.some((a) => a.id === observe.agent)
      ? { observe: { agent_id: observe.agent, address: observe.address.trim(), server_name: observe.serverName.trim() } }
      : {}),
    ...(draft.reason.trim() ? { reason: draft.reason.trim() } : {}),
  };
}
