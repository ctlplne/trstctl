import { describe, expect, it } from "vitest";
import type { Agent, AgentUpgradeCampaign } from "@/lib/api";
import { controlAction, reviewTag, resumeRing, assignmentReadback, autoReadback, rolloutInput, startRequest } from "@/pages/agentRolloutReview";
const active = {
  active: true,
  id: "original",
  target_version: "v2",
  status: "running",
  current_ring: "early",
  halted_at_ring: "canary",
  review_revision: "b".repeat(64),
  observe_only: false,
  dispatch_round: 4,
  rings: { canary: 1, early: 2, broad: 5 },
  versions: {},
  guidance: "",
} as const;
// What the form holds when nobody touched the pace of the rollout.
const unpaced = { release: "", batch_size: 0, windows: [] as [] };

describe("campaign operator evidence", () => {
  it("distinguishes a pause from a historical halt and uses canary before first dispatch", () => {
    expect(resumeRing({ ...active, status: "paused" })).toBe("early");
    expect(resumeRing({ ...active, status: "halted" })).toBe("canary");
    expect(resumeRing({ ...active, status: "pending", current_ring: undefined, dispatch_round: 0 })).toBe("canary");
    expect(resumeRing({ ...active, status: "paused", current_ring: undefined })).toBeNull();
  });
  it.each([
    { id: undefined },
    { status: undefined },
    { review_revision: undefined },
    { review_revision: "a" },
    { observe_only: undefined },
    { target_version: undefined },
    { current_ring: "unexpected" },
    { status: "complete" },
  ])("withholds controls for incomplete evidence %j", (update) => {
    expect(controlAction({ ...active, ...update } as AgentUpgradeCampaign)).toBeNull();
  });
  it.each([
    { id: "other" },
    { current_ring: "broad" },
    { status: "paused" },
    { dispatch_round: 5 },
    { target_version: "v4" },
    { review_revision: "c".repeat(64) },
  ])("invalidates review when evidence changes %j", (update) => {
    expect(reviewTag({ ...active, ...update } as AgentUpgradeCampaign)).not.toBe(reviewTag(active));
  });
  it("requires exact per-agent readback, including an explicit unassignment", () => {
    const row = { id: "one", name: "node", upgrade_ring: "canary", status: "active" } as unknown as Agent;
    const command = { agent_id: "one", ring: "canary" } as const;
    expect(assignmentReadback(command, "node", [row])).toBe(true);
    expect(assignmentReadback(command, "other", [row])).toBe(false);
    expect(assignmentReadback({ ...command, agent_id: "two" }, "node", [row])).toBe(false);
    expect(assignmentReadback(command, "node", [row, row])).toBe(false);
    expect(assignmentReadback({ ...command, ring: "" }, "node", [{ id: "one", name: "node", status: "active" } as Agent])).toBe(false);
  });
  it("fails a partial, duplicate or unrelated automatic result", () => {
    const result = { canary: [{ name: "one", agent_id: "one" }], assigned: 8, early_count: 2, broad_count: 5, rule: "explicit" };
    const req = { canary_count: 1, early_percent: 28 };
    expect(autoReadback(req, result, 8)).toBe(true);
    expect(autoReadback(req, result, 9)).toBe(false);
    expect(autoReadback(req, { ...result, early_count: 1 }, 8)).toBe(false);
    expect(autoReadback({ ...req, canary_count: 2 }, { ...result, canary: [...result.canary, ...result.canary], assigned: 9 }, 9)).toBe(false);
  });
  it("requires a pinned signed build for every named platform in dispatch mode", () => {
    const artifact = { os: "linux", arch: "amd64", sha256: "a".repeat(64), signature: "b".repeat(86) + "==", url: "https://example.test/agent" };
    const input = { ...unpaced, mode: "dispatch", target_version: "v2", soak_seconds: 10, artifacts: [artifact] };
    expect(rolloutInput.safeParse(input).success).toBe(true);
    for (const artifacts of [
      [],
      [artifact, { ...artifact, os: "Linux" }],
      [{ ...artifact, signature: "" }],
      [{ ...artifact, url: "https://name:pass@example.test/agent" }],
      [{ ...artifact, url: "file:/tmp/a" }],
      [{ ...artifact, sha256: "na" }],
    ])
      expect(rolloutInput.safeParse({ ...input, artifacts }).success).toBe(false);
    expect(rolloutInput.safeParse({ ...input, mode: "observe", artifacts: [] }).success).toBe(true);
    expect(rolloutInput.safeParse({ ...input, mode: "observe" }).success).toBe(false);
  });
  it("delivers an official release by its name alone", () => {
    const input = { ...unpaced, mode: "release", target_version: "", release: "v0.8.0", soak_seconds: 0, artifacts: [] } as const;
    expect(rolloutInput.safeParse({ ...input, release: "" }).success).toBe(false);
    expect(startRequest(rolloutInput.parse(input))).toEqual({ release: "v0.8.0", soak_seconds: 0 });
  });
  it("sends the pace and the maintenance window that the reviewer read, and refuses one it cannot keep", () => {
    const input = {
      ...unpaced,
      mode: "observe",
      target_version: "v2",
      soak_seconds: 0,
      artifacts: [],
      batch_size: 25,
      windows: [{ days: ["sun"], start: "02:30", minutes: 240 }],
    };
    const second = { days: ["mon", "thu"], start: "23:00", minutes: 120 };
    expect(startRequest(rolloutInput.parse({ ...input, windows: [...input.windows, second] }))).toEqual({
      target_version: "v2",
      soak_seconds: 0,
      batch_size: 25,
      maintenance_windows: [{ days: ["sun"], start: "02:30", minutes: 240 }, second],
    });
    const broken = [{ start: "" }, { start: "24:00" }, { minutes: 5 }, { days: [] }].map((change) => ({ windows: [{ ...second, ...change }] }));
    for (const wrong of [...broken, { batch_size: 1001 }, { batch_size: -1 }]) expect(rolloutInput.safeParse({ ...input, ...wrong }).success).toBe(false);
  });
});
