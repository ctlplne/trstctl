import type { MessageKey } from "@/i18n/messages";
import type { Role } from "@/lib/api";

/** What each scope lets a key holder do, in one line. */
export const scopeMeaningKeys: Record<string, MessageKey> = {
  "owners:read": "admin.access.scope.owners:read",
  "owners:write": "admin.access.scope.owners:write",
  "issuers:read": "admin.access.scope.issuers:read",
  "issuers:write": "admin.access.scope.issuers:write",
  "identities:read": "admin.access.scope.identities:read",
  "identities:write": "admin.access.scope.identities:write",
  "certs:read": "admin.access.scope.certs:read",
  "certs:write": "admin.access.scope.certs:write",
  "certs:request": "admin.access.scope.certs:request",
  "certs:issue": "admin.access.scope.certs:issue",
  "certs:revoke": "admin.access.scope.certs:revoke",
  "certs:attest": "admin.access.scope.certs:attest",
  "audit:read": "admin.access.scope.audit:read",
  "audit:write": "admin.access.scope.audit:write",
  "audit:archive.read": "admin.access.scope.audit:archive.read",
  "ssh:krl.adopt": "admin.access.scope.ssh:krl.adopt",
  "ssh:krl.reset": "admin.access.scope.ssh:krl.reset",
  "privacy:read": "admin.access.scope.privacy:read",
  "privacy:write": "admin.access.scope.privacy:write",
  "graph:read": "admin.access.scope.graph:read",
  "risk:read": "admin.access.scope.risk:read",
  "agents:read": "admin.access.scope.agents:read",
  "agents:write": "admin.access.scope.agents:write",
  "agents:trust.manage": "admin.access.scope.agents:trust.manage",
  "agents:verify": "admin.access.scope.agents:verify",
  "agents:heartbeat": "admin.access.scope.agents:heartbeat",
  "agents:job.poll": "admin.access.scope.agents:job.poll",
  "agents:job.complete": "admin.access.scope.agents:job.complete",
  "agents:job.report": "admin.access.scope.agents:job.report",
  "agents:relay.grant": "admin.access.scope.agents:relay.grant",
  "discovery:read": "admin.access.scope.discovery:read",
  "discovery:write": "admin.access.scope.discovery:write",
  "nhi:read": "admin.access.scope.nhi:read",
  "policy:read": "admin.access.scope.policy:read",
  "policy:write": "admin.access.scope.policy:write",
  "notifications:read": "admin.access.scope.notifications:read",
  "notifications:write": "admin.access.scope.notifications:write",
  "connectors:read": "admin.access.scope.connectors:read",
  "connectors:write": "admin.access.scope.connectors:write",
  "lifecycle:read": "admin.access.scope.lifecycle:read",
  "incidents:read": "admin.access.scope.incidents:read",
  "incidents:write": "admin.access.scope.incidents:write",
  "incidents:game-day": "admin.access.scope.incidents:game-day",
  "egress:private": "admin.access.scope.egress:private",
  "capabilities:read": "admin.access.scope.capabilities:read",
  "changes:write": "admin.access.scope.changes:write",
  "access:read": "admin.access.scope.access:read",
  "access:review": "admin.access.scope.access:review",
  "access:write": "admin.access.scope.access:write",
  "access:approve": "admin.access.scope.access:approve",
  "access:targets.write": "admin.access.scope.access:targets.write",
  "access:role.assign": "admin.access.scope.access:role.assign",
  "access:bundle.run": "admin.access.scope.access:bundle.run",
  "access:terminate": "admin.access.scope.access:terminate",
  "access:sessions.open": "admin.access.scope.access:sessions.open",
  "recordings:read": "admin.access.scope.recordings:read",
  "recordings:export": "admin.access.scope.recordings:export",
  "secrets:read": "admin.access.scope.secrets:read",
  "secrets:write": "admin.access.scope.secrets:write",
  "secrets:members.manage": "admin.access.scope.secrets:members.manage",
  "secrets:session.self": "admin.access.scope.secrets:session.self",
  "profiles:read": "admin.access.scope.profiles:read",
  "profiles:write": "admin.access.scope.profiles:write",
  "provider-permissions:write": "admin.access.scope.provider-permissions:write",
  "keys:read": "admin.access.scope.keys:read",
  "keys:write": "admin.access.scope.keys:write",
  "keys:approve": "admin.access.scope.keys:approve",
  "keys:sign": "admin.access.scope.keys:sign",
  "decoys:read": "admin.access.scope.decoys:read",
  "decoys:write": "admin.access.scope.decoys:write",
  "estate:read": "admin.access.scope.estate:read",
  "estate:manage": "admin.access.scope.estate:manage",
  "estate:export": "admin.access.scope.estate:export",
  "policy_fleet:read": "admin.access.scope.policy_fleet:read",
  "policy_fleet:manage": "admin.access.scope.policy_fleet:manage",
  "policy_fleet:sync": "admin.access.scope.policy_fleet:sync",
  "decoys:events.report": "admin.access.scope.decoys:events.report",
  "operations:platform.read": "admin.access.scope.operations:platform.read",
  "provider:tenants.provision": "admin.access.scope.provider:tenants.provision",
};

/** Scopes that a custom role may carry and no built-in role does, so the role list cannot name them. */
/** Rights that the server works out by itself for one route. No key or role can hold them. */
export const computedScopes = [
  "mcp:tools",
  "approvals:review",
  "secrets:members.manage",
  "secrets:session.self",
  "access:keys.own",
  "access:signing_keys.stop",
];

export const customRoleOnlyScopes = ["audit:read", "audit:archive.read", "ssh:krl.adopt"];

/** The scopes that exist: every one that a role carries or may carry, which is how the server knows them. */
export function existingScopes(roles: readonly Pick<Role, "permissions">[]): string[] {
  if (roles.length === 0) return [];
  const scopes = new Set<string>(customRoleOnlyScopes);
  for (const role of roles) for (const permission of role.permissions) if (permission !== "*") scopes.add(permission);
  return [...scopes].sort();
}

/** The scopes this person may give: the ones they hold, or all of them for a person who holds everything. */
export function giveableScopes(existing: readonly string[], holds: (scope: string) => boolean): string[] {
  return existing.filter(holds);
}

export const commonScopeSets: { id: "read" | "secrets" | "request" | "issue"; labelKey: MessageKey; scopes: (all: readonly string[]) => string[] }[] = [
  { id: "read", labelKey: "admin.access.scopePicker.set.read", scopes: (all) => all.filter((scope) => scope.endsWith(":read")) },
  { id: "secrets", labelKey: "admin.access.scopePicker.set.secrets", scopes: () => ["secrets:read", "secrets:write"] },
  { id: "request", labelKey: "admin.access.scopePicker.set.request", scopes: () => ["certs:read", "certs:request"] },
  { id: "issue", labelKey: "admin.access.scopePicker.set.issue", scopes: () => ["certs:read", "certs:request", "certs:issue"] },
];

/** Splits the typed scopes and sorts them into those that may be given, those held by nobody, and those the person lacks. */
export function sortTypedScopes(typed: readonly string[], existing: readonly string[], giveable: readonly string[]) {
  const known = new Set(existing);
  const mayGive = new Set(giveable);
  return {
    unknown: typed.filter((scope) => !known.has(scope)),
    notHeld: typed.filter((scope) => known.has(scope) && !mayGive.has(scope)),
  };
}
