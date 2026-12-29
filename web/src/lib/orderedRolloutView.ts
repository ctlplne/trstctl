import type { MessageKey } from "@/i18n/messages";
import { shellArg } from "./agentInstall";
import type { Agent, DeploymentTarget, DiscoveryFinding, OrderedRollout, OrderedRolloutRun } from "./api-types.gen";

/** What the pages of ordered rollouts decide from what they read. No sentence is
 * made here: each result names a message and its values. */

export type Words = { key: MessageKey; values?: Record<string, string | number> };

export type PlanDestination = {
  target_id: string;
  target_name: string;
  connector: string;
  agent_id: string;
  agent_role: string;
  copy?: boolean;
  window_allowed?: boolean;
  owner_id?: string;
  verify_address?: string;
};
export type Plan = {
  id: string;
  identity_id: string;
  stages: { mode: "beside" | "serve"; together?: boolean; destinations: PlanDestination[] }[];
  key_home: string;
  /** Nanoseconds, as the order stores them. */
  overlap: number;
  compromise_overlap: number;
  revoke_old?: boolean;
  observe?: { agent_id: string; address: string; server_name?: string };
};

export const planOf = (rollout: OrderedRollout) => rollout.order as unknown as Plan;
export const hours = (nanoseconds: number) => Math.round(nanoseconds / 3_600_000_000_000);
export const minutes = (nanoseconds: number) => Math.round(nanoseconds / 60_000_000_000);
export const destinationsOf = (plan: Plan) => plan.stages.flatMap((stage) => stage.destinations.map((d) => ({ ...d, mode: stage.mode })));

export const runSteps = ["check", "key", "add", "switch", "observe", "overlap", "remove", "close"] as const;
export const runOver = (run: Pick<OrderedRolloutRun, "step">) => run.step === "done" || run.step === "undone" || run.step === "ended";

export const stepWords: Record<string, MessageKey> = {
  check: "rollout.step.check",
  key: "rollout.step.key",
  add: "rollout.step.add",
  switch: "rollout.step.switch",
  observe: "rollout.step.observe",
  overlap: "rollout.step.overlap",
  remove: "rollout.step.remove",
  close: "rollout.step.close",
  undo: "rollout.step.undo",
  done: "rollout.step.done",
  undone: "rollout.step.undone",
  ended: "rollout.step.ended",
};
export const phaseWords: Record<string, MessageKey> = {
  check: "rollout.phase.check",
  add: "rollout.phase.add",
  switch: "rollout.phase.switch",
  observe: "rollout.phase.observe",
  remove: "rollout.phase.remove",
  undo: "rollout.phase.undo",
};
export const stateWords: Record<string, MessageKey> = {
  wanted: "rollout.state.wanted",
  sent: "rollout.state.sent",
  done: "rollout.state.done",
  stopped: "rollout.state.stopped",
  working: "rollout.state.working",
  waiting: "rollout.state.waiting",
  failed: "rollout.state.failed",
  refused: "rollout.state.refused",
};

/** Versions before 10.2 hold one certificate in a decryption rule. */
export function holdsOneCertificate(version: string | undefined): boolean {
  const match = /^(\d+)\.(\d+)/.exec(version ?? "");
  if (!match) return false;
  const [major, minor] = [Number(match[1]), Number(match[2])];
  return major < 10 || (major === 10 && minor < 2);
}

// ---- what the control plane says beside what the generated types hold ----

export type Waiting = {
  destination_id: string;
  name: string;
  agent?: string;
  since: string;
  agent_last_seen_at?: string;
  why: string;
  look_at: string;
};
export type RunNow = OrderedRolloutRun & { traffic?: string; waiting?: Waiting[] };
/** The one sentence with which the control plane says that nothing fails. */
export const trafficWorks = "Traffic keeps working.";

export type RunActions = { retry: boolean; pause: boolean; resume: boolean; takeBack: boolean; leaveOut: boolean };

export function runActions(run: OrderedRolloutRun): RunActions {
  const open = !runOver(run);
  return {
    retry: open && run.status === "stopped",
    pause: open && run.status === "running",
    resume: open && run.status === "paused",
    takeBack: open && run.step !== "undo" && run.step !== "close",
    leaveOut: open && run.status !== "paused" && run.step !== "undo" && run.step !== "close",
  };
}

/** A unit that can be left out: it is not the key's home and it is not finished. */
export const canLeaveOut = (run: OrderedRolloutRun, plan: Plan, unit: OrderedRolloutRun["units"][number]) =>
  runActions(run).leaveOut && unit.destination_id !== plan.key_home && unit.state !== "done";

// ---- what is missing before an order can work ----

export type Finding = {
  firewall: string;
  serial: string;
  version: string;
  vsys: string;
  rule: string;
  object?: string;
  fingerprint: string;
  names: string[];
  servers: string[];
  matched_by?: string;
  findings: string[];
  not_after?: string;
  key_in_hsm?: boolean;
};

/** What does not fit between a rule and the servers, in words. */
export const findingWords: Record<string, MessageKey> = {
  certificate_without_server: "rollout.finding.noServer",
  server_certificate_not_in_rule: "rollout.finding.serverMissing",
  certificate_ends_soon: "rollout.finding.endsSoon",
  successful_handshakes_not_logged: "rollout.finding.notLogged",
};

/** The newest reading of each certificate of each rule. */
export function inspectionFindings(rows: DiscoveryFinding[]): Finding[] {
  const newest = new Map<string, DiscoveryFinding>();
  for (const row of rows) {
    if (row.removed_at) continue;
    const at = `${row.ref}\n${row.fingerprint}`;
    const known = newest.get(at);
    if (!known || known.last_seen_at < row.last_seen_at) newest.set(at, row);
  }
  return [...newest.values()].map((row) => {
    const m = row.metadata as Partial<Finding>;
    return {
      firewall: m.firewall || m.serial || "",
      serial: m.serial ?? "",
      version: m.version ?? "",
      vsys: m.vsys ?? "vsys1",
      rule: m.rule ?? "",
      object: m.object,
      fingerprint: row.fingerprint,
      names: m.names ?? [],
      servers: m.servers ?? [],
      matched_by: m.matched_by,
      findings: m.findings ?? [],
      not_after: m.not_after,
      key_in_hsm: m.key_in_hsm,
    };
  });
}

const config = (target: DeploymentTarget, field: string) => {
  const value = target.config?.[field];
  return typeof value === "string" ? value : "";
};

export const isFirewall = (target: DeploymentTarget) => target.connector === "paloalto" && config(target, "inspection_rule") !== "";
export const agentOf = (target: DeploymentTarget) => config(target, "required_agent_id");
export const verifyAddressOf = (target: DeploymentTarget | undefined) => (target ? config(target, "verify_address") : "");

/** The readings of the rule that a firewall destination keeps current. */
export function ruleFindings(target: DeploymentTarget, findings: Finding[]): Finding[] {
  const rule = config(target, "inspection_rule");
  const vsys = config(target, "vsys") || "vsys1";
  return findings.filter((f) => f.rule === rule && f.vsys === vsys);
}

export type Problem = Words & { level: "block" | "warn" };

const has = (agent: Agent, kind: string) => (agent.reported_capabilities ?? []).find((c) => c.kind === kind);

/** Whether the agent of a destination can do its part. */
export function agentProblems(target: DeploymentTarget, agent: Agent | undefined, needs: string[]): Problem[] {
  const values = { destination: target.name, agent: agent?.name ?? "" };
  if (!agent) return [{ level: "block", key: "rollout.problem.noAgent", values }];
  if (agent.presence.state === "offboarded") return [{ level: "block", key: "rollout.problem.agentRemoved", values }];
  if (!agent.reported_capabilities) return [{ level: "block", key: "rollout.problem.agentSilent", values }];
  const missing = needs.map((kind) => ({ kind, found: has(agent, kind) }));
  if (missing.some((m) => !m.found)) return [{ level: "block", key: "rollout.problem.agentOld", values }];
  // A network relay works on appliances and needs no host profile for them.
  const flags = [...new Set(missing.flatMap((m) => m.found?.missing_flags ?? []))].filter(
    (f) => f !== "--host-exec-profile" || !agent.roles.includes("network"),
  );
  if (flags.length > 0) return [{ level: "block", key: "rollout.problem.agentFlags", values: { ...values, flags: flags.join(" ") } }];
  if (!agent.presence.online) return [{ level: "warn", key: "rollout.problem.agentOffline", values }];
  return [];
}

/** What a firewall's rule, as it was last read, says against this certificate. */
export function firewallProblems(target: DeploymentTarget, findings: Finding[], fingerprint: string | undefined, windowAllowed: boolean): Problem[] {
  const rows = ruleFindings(target, findings);
  const rule = config(target, "inspection_rule");
  const values = { destination: target.name, rule };
  if (rows.length === 0) return [{ level: "warn", key: "rollout.problem.ruleNotRead", values }];
  const out: Problem[] = [];
  for (const serial of [...new Set(rows.map((r) => r.serial))]) {
    const held = rows.filter((r) => r.serial === serial && r.object);
    const firewall = rows.find((r) => r.serial === serial)!;
    const at = { ...values, firewall: firewall.firewall, version: firewall.version };
    const same = held.some((r) => fingerprint && sameFingerprint(r.fingerprint, fingerprint));
    if (fingerprint && !same) out.push({ level: "block", key: "rollout.problem.notInRule", values: at });
    if (held.some((r) => r.findings.includes("successful_handshakes_not_logged"))) out.push({ level: "block", key: "rollout.problem.notLogged", values: at });
    if (held.some((r) => r.key_in_hsm)) out.push({ level: "block", key: "rollout.problem.hsm", values: at });
    if (holdsOneCertificate(firewall.version)) {
      out.push({ level: windowAllowed ? "warn" : "block", key: windowAllowed ? "rollout.problem.window" : "rollout.problem.oneCertificate", values: at });
    } else if (held.length >= 12) {
      out.push({ level: "block", key: "rollout.problem.full", values: { ...at, count: held.length } });
    }
  }
  return out;
}

export function sameFingerprint(a: string, b: string): boolean {
  const plain = (v: string) =>
    v
      .toLowerCase()
      .replace(/^sha256:/, "")
      .replaceAll(":", "");
  return plain(a) === plain(b);
}

// ---- the lines for a host's administrator ----

const pinPattern = /^sha256:[0-9a-f]{64}$/;
export const validPin = (pin: string) => pinPattern.test(pin);

/** The sending host's command; the pin is the one that a person carried over
 * from the receiving host, never one that the control plane says. */
export function allowCommand(receiver: string, names: string[], pin: string, device: string): string {
  return `sudo /usr/lib/trstctl-agent/allow-service key-copy ${shellArg(receiver)} ${shellArg(names.join(","))} ${shellArg(validPin(pin) ? pin : "sha256:<pin>")} --device ${shellArg(device)}`;
}

export const checkCommand = (receiver: string, names: string[], pin: string, device: string) =>
  `sudo trstctl-agent key-copy check --names ${shellArg(names.join(","))} --agent ${shellArg(receiver)} --device ${shellArg(device)}${validPin(pin) ? ` --pin ${shellArg(pin)}` : ""}`;

/** The DNS names and addresses of a certificate: every one has to be listed. */
export const certificateNames = (sans: string[] | undefined) => [...new Set((sans ?? []).map((s) => s.replace(/^(DNS|IP Address|IP):/i, "")))];
