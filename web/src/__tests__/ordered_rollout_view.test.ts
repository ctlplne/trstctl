import { describe, expect, it } from "vitest";

import type { Agent, DeploymentTarget, DiscoveryFinding, OrderedRolloutRun } from "@/lib/api-types.gen";
import { agentProblems, allowCommand, firewallProblems, inspectionFindings, runActions } from "@/lib/orderedRolloutView";

const run = (patch: Partial<OrderedRolloutRun>): OrderedRolloutRun => ({
  id: "run",
  rollout_id: "r",
  identity_id: "i",
  sequence: 1,
  step: "check",
  status: "running",
  destinations: [],
  units: [],
  key_copies: [],
  ...patch,
});
describe("the acts on a run", () => {
  it("offers only the acts that the state takes", () => {
    expect(runActions(run({ status: "stopped", step: "add" }))).toMatchObject({ retry: true, pause: false, takeBack: true });
    expect(runActions(run({ step: "done" }))).toEqual({ retry: false, pause: false, resume: false, takeBack: false, leaveOut: false });
  });
});

describe("what a rule's reading says before a run", () => {
  const target = { id: "fw", name: "edge", connector: "paloalto", config: { inspection_rule: "inbound-web" } } as unknown as DeploymentTarget;
  const row = (metadata: object, fingerprint = "aa"): DiscoveryFinding =>
    ({
      ref: `panos://1/vsys1/inbound-web/${fingerprint}`,
      fingerprint,
      last_seen_at: "2026-12-28T00:00:00Z",
      metadata: { rule: "inbound-web", vsys: "vsys1", serial: "1", firewall: "fw-1", version: "11.1.4", object: fingerprint, findings: [], ...metadata },
    }) as unknown as DiscoveryFinding;
  const keys = (rows: DiscoveryFinding[], fingerprint = "aa", window = false) =>
    firewallProblems(target, inspectionFindings(rows), fingerprint, window).map((p) => p.key);

  it("names what stops a renewal", () => {
    expect(keys([row({})])).toEqual([]);
    expect(keys([])).toEqual(["rollout.problem.ruleNotRead"]);
    expect(keys([row({})], "bb")).toContain("rollout.problem.notInRule");
    expect(keys([row({ findings: ["successful_handshakes_not_logged"], key_in_hsm: true })])).toEqual(["rollout.problem.notLogged", "rollout.problem.hsm"]);
    expect(keys([row({ version: "10.1.9" })])).toEqual(["rollout.problem.oneCertificate"]);
    expect(keys([row({ version: "10.1.9" })], "aa", true)).toEqual(["rollout.problem.window"]);
    expect(keys(Array.from({ length: 12 }, (_, i) => row({}, i === 0 ? "aa" : `c${i}`)))).toEqual(["rollout.problem.full"]);
  });

  it("asks a network relay for no host profile, as the control plane does not", () => {
    const relay = {
      name: "edge-relay",
      roles: ["network"],
      presence: { online: true, state: "online" },
      reported_capabilities: [{ kind: "rollout.step", enabled: false, connectors: [], missing_flags: ["--host-exec-profile"] }],
    } as unknown as Agent;
    expect(agentProblems(target, relay, ["rollout.step"])).toEqual([]);
    expect(agentProblems(target, { ...relay, roles: ["host"] }, ["rollout.step"]).map((p) => p.key)).toEqual(["rollout.problem.agentFlags"]);
  });

  it("puts only a pin that a person pasted into the host's command", () => {
    expect(allowCommand("relay", ["shop.example.com"], "nonsense", "fw.example.com:443")).toContain("sha256:<pin>");
    expect(allowCommand("relay", ["shop.example.com"], `sha256:${"0".repeat(64)}`, "[2001:db8::1]:443")).toBe(
      `sudo /usr/lib/trstctl-agent/allow-service key-copy relay shop.example.com sha256:${"0".repeat(64)} --device '[2001:db8::1]:443'`,
    );
  });
});
