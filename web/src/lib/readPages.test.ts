import { describe, expect, it } from "vitest";
import { readPages } from "@/lib/readPages";

const rows = (count: number) => Array.from({ length: count }, (_, n) => ({ n }));

describe("reading every page of a list", () => {
  it("reads past the first page, which is no sample of the newest records", async () => {
    const pages = [{ items: rows(100), next_cursor: "a" }, { items: rows(40) }];
    let read = 0;
    const result = await readPages(async () => pages[read++]!);
    expect(result.items).toHaveLength(140);
    expect(result.next_cursor).toBeUndefined();
  });

  it("says when it stopped with records left", async () => {
    const result = await readPages(async () => ({ items: rows(100), next_cursor: "more" }), 3);
    expect(result.items).toHaveLength(300);
    expect(result.next_cursor).toBe("more");
  });
});
