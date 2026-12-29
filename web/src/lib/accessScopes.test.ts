import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { computedScopes, customRoleOnlyScopes, existingScopes, scopeMeaningKeys, sortTypedScopes } from "@/lib/accessScopes";

// The scopes are named in the Go source of the server. A scope that the server knows and the console
// does not describe would reach a person as a bare code, so this list is checked against the source.
const computedOrReserved = new Set(["*", ...computedScopes]);

describe("access key scopes", () => {
  it("describes every scope that the server defines", () => {
    const source = readFileSync(path.resolve(__dirname, "../../../internal/authz/authz.go"), "utf8");
    const defined = [...source.matchAll(/Permission = "([^"]+)"/g)].map((match) => match[1] as string).filter((scope) => !computedOrReserved.has(scope));
    expect(defined.length).toBeGreaterThan(50);
    expect(defined.filter((scope) => !(scope in scopeMeaningKeys))).toEqual([]);
  });

  it("takes the scopes that exist from the roles, adds those only a custom role carries, and leaves out the wildcard", () => {
    const scopes = existingScopes([{ permissions: ["*"] }, { permissions: ["certs:read", "access:read"] }, { permissions: ["certs:read"] }]);
    expect(scopes).toEqual(["access:read", "audit:archive.read", "audit:read", "certs:read", "ssh:krl.adopt"]);
  });

  it("names the same custom-role-only scopes as the server", () => {
    const source = readFileSync(path.resolve(__dirname, "../../../internal/authz/authz.go"), "utf8");
    const vocabulary = /AgentsJobReport\), ([^)]*)\)\r?\n/.exec(source)?.[1] ?? "";
    const values = vocabulary.split(",").map((name) => new RegExp(`\\b${name.trim()}\\s+Permission = "([^"]+)"`).exec(source)?.[1]);
    expect(values).toEqual(customRoleOnlyScopes);
  });

  it("names the same computed rights as the server", () => {
    const source = readFileSync(path.resolve(__dirname, "../../../internal/authz/authz.go"), "utf8");
    const names = /return (perm == MCPTools[^\n]*)/.exec(source)?.[1] ?? "";
    const values = [...names.matchAll(/perm == (\w+)/g)].map((match) => new RegExp(`\\b${match[1]}\\s+Permission = "([^"]+)"`).exec(source)?.[1]);
    expect(values).toEqual(computedScopes);
  });

  it("tells a scope that nobody holds from one that this person lacks", () => {
    expect(sortTypedScopes(["certs:read", "approvals:read", "certs:issue"], ["certs:read", "certs:issue"], ["certs:read"])).toEqual({
      unknown: ["approvals:read"],
      notHeld: ["certs:issue"],
    });
  });
});
