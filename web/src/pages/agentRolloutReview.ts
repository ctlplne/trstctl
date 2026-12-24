import { z } from "zod";
import type { Agent, AgentUpgradeCampaign } from "@/lib/api";
import type { AgentRingInput, AgentRingAutoAssignInput, AgentRingAutoAssignment } from "@/lib/api-types.gen";

export type RolloutAgent = Agent & { upgrade_ring?: string };
export type RolloutSnapshot = AgentUpgradeCampaign & { review_revision?: string };
export const rings = ["canary", "early", "broad"] as const;

export function resumeRing(snapshot: RolloutSnapshot) {
  const ring = snapshot.status === "halted" && snapshot.halted_at_ring ? snapshot.halted_at_ring : snapshot.current_ring;
  if (!ring && (snapshot.status === "pending" || snapshot.status === "paused") && !snapshot.dispatch_round) return "canary";
  return rings.find((value) => value === ring) ?? null;
}

export function controlAction(s: RolloutSnapshot) {
  if (
    !s.active ||
    !s.id?.trim() ||
    !s.target_version?.trim() ||
    !s.review_revision ||
    !/^[0-9a-f]{64}$/.test(s.review_revision) ||
    typeof s.observe_only !== "boolean" ||
    !resumeRing(s)
  )
    return null;
  if (s.status === "paused" || s.status === "halted") return "resume";
  if (s.status === "pending" || s.status === "running") return "pause";
  return null;
}

// canCancel holds while the campaign has sent no ring, so that nothing is installed.
export function canCancel(s: RolloutSnapshot) {
  return controlAction(s) !== null && (s.status === "pending" || s.status === "paused") && !s.dispatch_round && !s.dispatched_ring;
}

export function reviewTag(s: RolloutSnapshot) {
  return JSON.stringify([
    s.active,
    s.id,
    s.target_version,
    s.status,
    s.current_ring,
    s.halted_at_ring,
    s.dispatched_ring,
    s.dispatch_round,
    s.observe_only,
    s.soak_seconds,
    s.review_revision,
    s.reason,
    s.functional_checks,
    rings.map((r) => s.rings[r]),
    s.rings.unassigned,
  ]);
}

export function assignmentReadback(command: AgentRingInput, name: string, rows: RolloutAgent[]) {
  if (rows.length !== 1 || command.ring === undefined) return false;
  const member = rows[0];
  return member.id === command.agent_id && member.name === name && member.upgrade_ring === command.ring && member.status !== "offboarded";
}

export function autoReadback(input: Required<AgentRingAutoAssignInput>, receipt: AgentRingAutoAssignment, unassigned: number) {
  const rest = unassigned - input.canary_count;
  const early = Math.min(rest - 1, Math.max(1, Math.ceil((rest * input.early_percent) / 100)));
  return (
    rest >= 2 &&
    receipt.assigned === unassigned &&
    receipt.canary.length === input.canary_count &&
    receipt.early_count === early &&
    receipt.broad_count === rest - early &&
    receipt.canary.every((row) => row.agent_id && row.name) &&
    new Set(receipt.canary.map((row) => row.agent_id)).size === input.canary_count
  );
}

const artifact = z.object({
  os: z.string().trim().min(1),
  arch: z.string().trim().min(1),
  url: z
    .string()
    .trim()
    .url()
    .refine((address) => {
      try {
        const url = new URL(address);
        return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash;
      } catch {
        return false;
      }
    }),
  sha256: z
    .string()
    .trim()
    .regex(/^[0-9a-f]{64}$/i),
  signature: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9+/]{86}==$/),
});
export const rolloutInput = z
  .object({
    mode: z.enum(["observe", "dispatch"]),
    target_version: z.string().trim().min(1),
    soak_seconds: z.number().int().min(0).max(604800),
    artifacts: z.array(artifact),
  })
  .refine(
    ({ mode, artifacts }) =>
      mode === "observe"
        ? artifacts.length === 0
        : artifacts.length > 0 && new Set(artifacts.map((a) => JSON.stringify([a.os.toLowerCase(), a.arch.toLowerCase()]))).size === artifacts.length,
    { path: ["artifacts"] },
  );
