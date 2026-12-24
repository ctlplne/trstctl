import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { messages } from "@/i18n/messages";
import { plainCapability, plainDays, plainValue, plainValueSets, type PlainValueSet } from "@/lib/plainValues";

const contract = readFileSync(`${process.cwd()}/src/lib/api-types.gen.ts`, "utf8");

function unionMembers(field: string): string[][] {
  const found: string[][] = [];
  for (const match of contract.matchAll(new RegExp(`\\b${field}: ((?:"[a-z_]+" \\| )+"[a-z_]+");`, "g"))) {
    found.push([...match[1].matchAll(/"([a-z_]+)"/g)].map((member) => member[1]));
  }
  return found;
}

describe("plain values", () => {
  it("names every member of every listed set", () => {
    for (const [set, members] of Object.entries(plainValueSets)) {
      for (const member of members) {
        const key = `plain.${set}.${member}`;
        expect(messages, key).toHaveProperty([key]);
        expect(plainValue(set as PlainValueSet, member)).not.toBe(member);
      }
    }
  });

  it("covers every value the contract lists for these fields, so a new value cannot appear raw", () => {
    const ownerStatuses = unionMembers("owner_status").flat();
    expect(ownerStatuses.length).toBeGreaterThan(0);
    for (const value of ownerStatuses) expect(plainValueSets.ownerStatus as readonly string[]).toContain(value);
    for (const union of unionMembers("status").filter((members) => members.includes("consumed"))) {
      for (const value of union) expect(plainValueSets.approvalStatus as readonly string[], value).toContain(value);
    }
  });

  it("shows an unknown value as it came and never an empty cell", () => {
    expect(plainValue("findingType", "brand_new_finding")).toBe("brand_new_finding");
    expect(plainValue("ownerStatus", "")).toBe("");
  });

  it("hides internal capability numbers and keeps real names", () => {
    expect(plainCapability("CAP-POST-02")).toBe("");
    expect(plainCapability("nhi_stale_posture")).toBe("nhi stale posture");
  });

  it("says ages in words", () => {
    expect(plainDays(0)).toBe("today");
    expect(plainDays(1)).toBe("1 day ago");
    expect(plainDays(45)).toBe("45 days ago");
    expect(plainDays(120)).toBe("4 months ago");
    expect(plainDays(800)).toBe("2 years ago");
  });
});
