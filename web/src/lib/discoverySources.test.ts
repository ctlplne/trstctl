import { describe, expect, it } from "vitest";
import type { DiscoverySource } from "./api-types.gen";
import { readAllDiscoverySources } from "./discoverySources";

const source = (id: string) => ({ id }) as DiscoverySource;

describe("readAllDiscoverySources", () => {
  it("reads every page of sources", async () => {
    const all = await readAllDiscoverySources(async ({ cursor }) =>
      cursor ? { items: [source("c")] } : { items: [source("a"), source("b")], next_cursor: "n" },
    );
    expect(all.map((s) => s.id)).toEqual(["a", "b", "c"]);
  });

  it("refuses a repeated cursor", async () => {
    await expect(readAllDiscoverySources(async () => ({ items: [], next_cursor: "same" }))).rejects.toThrow(/same page twice/);
  });
});
