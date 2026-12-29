import { describe, expect, it, vi } from "vitest";
import { countAcrossPages, countPhrase, countTile, readRows, readRowsWithinCap } from "./countAcrossPages";

describe("countAcrossPages", () => {
  it("counts matching rows on every page", async () => {
    const read = vi.fn(async ({ cursor }: { cursor?: string }) =>
      cursor === "b" ? { items: [1, 1] } : cursor === "a" ? { items: [0, 1], next_cursor: "b" } : { items: [1], next_cursor: "a" },
    );
    expect(await countAcrossPages(read, (row) => row === 1)).toEqual({ count: 4, more: false });
    expect(read).toHaveBeenCalledTimes(3);
  });

  it("stops at the page cap", async () => {
    const read = vi.fn(async () => ({ items: [1], next_cursor: "more" }));
    expect(await countAcrossPages(read, () => true, 3)).toEqual({ count: 3, more: true });
  });
});

describe("lower bounds and whole reads", () => {
  it("names a count past the cap a lower bound", async () => {
    const counted = await countAcrossPages(
      async () => ({ items: [1], next_cursor: "more" }),
      () => true,
      2,
    );
    expect(counted).toEqual({ count: 2, more: true });
    expect(countPhrase(counted)).toBe("2 or more");
    expect(countPhrase({ count: 2000, more: true })).toBe("2,000 or more");
    expect(countPhrase({ count: 7, more: false })).toBe("7");
    expect(countTile({ count: 2000, more: true })).toBe("2,000+");
  });

  it("reads every row, or none when the list is past the cap", async () => {
    const pages = async ({ cursor }: { limit: number; cursor?: string }) => (cursor ? { items: [3] } : { items: [1, 2], next_cursor: "b" });
    expect(await readRowsWithinCap(pages)).toEqual({ items: [1, 2, 3] });
    expect(await readRowsWithinCap(async () => ({ items: [1], next_cursor: "more" }), 3)).toBeNull();
  });
});

describe("readRows", () => {
  it("returns the rows read and says when the cap cut the list", async () => {
    expect(await readRows(async () => ({ items: [1], next_cursor: "more" }), 2)).toEqual({ items: [1, 1], more: true });
    expect(await readRows(async () => ({ items: [1, 2] }))).toEqual({ items: [1, 2], more: false });
  });

  it("counts at most three pages by default, so a long list reads 300 or more", async () => {
    const read = vi.fn(async () => ({ items: Array.from({ length: 100 }, () => 1), next_cursor: "more" }));
    const counted = await countAcrossPages(read, () => true);
    expect(read).toHaveBeenCalledTimes(3);
    expect(countPhrase(counted)).toBe("300 or more");
  });
});
