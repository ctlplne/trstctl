import { describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { useLoadMore } from "./useLoadMore";

type Row = { id: string };
const id = (row: Row) => row.id;

describe("useLoadMore", () => {
  it("appends later pages after the first and stops at the last", async () => {
    const readPage = vi.fn(async (cursor: string) => (cursor === "b" ? { items: [{ id: "3" }] } : { items: [{ id: "2" }], next_cursor: "b" }));
    const { result } = renderHook(() => useLoadMore({ items: [{ id: "1" }], next_cursor: "a" }, "all", id, readPage));
    expect(result.current.more).toBe(true);
    await act(async () => result.current.loadMore());
    await waitFor(() => expect(result.current.items.map(id)).toEqual(["1", "2"]));
    await act(async () => result.current.loadMore());
    await waitFor(() => expect(result.current.items.map(id)).toEqual(["1", "2", "3"]));
    expect(result.current.more).toBe(false);
  });

  it("drops the later pages when the filter changes", async () => {
    const readPage = vi.fn(async () => ({ items: [{ id: "2" }] }));
    const { result, rerender } = renderHook(({ key }) => useLoadMore({ items: [{ id: "1" }], next_cursor: "a" }, key, id, readPage), {
      initialProps: { key: "x" },
    });
    await act(async () => result.current.loadMore());
    await waitFor(() => expect(result.current.items).toHaveLength(2));
    rerender({ key: "y" });
    await waitFor(() => expect(result.current.items.map(id)).toEqual(["1"]));
    expect(result.current.more).toBe(true);
  });
});
