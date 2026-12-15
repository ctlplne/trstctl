import { act, renderHook } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { useLeaseDeadlines } from "@/pages/secrets/useLeaseDeadlines";

it("updates each deadline without waiting for a new read and disarms timers when history changes", () => {
  vi.useFakeTimers();
  try {
    const start = Date.now();
    const row = (offset: number) => ({ state: "active", expires_at: new Date(start + offset).toISOString() });
    const { result, rerender, unmount } = renderHook((rows) => useLeaseDeadlines(rows), {
      initialProps: [row(3000), { ...row(100), state: "revoked" }, row(1000)],
    });
    act(() => vi.advanceTimersByTime(999));
    expect(result.current).toBe(start);
    act(() => vi.advanceTimersByTime(1));
    expect(result.current).toBe(start + 1000);
    act(() => vi.advanceTimersByTime(2000));
    expect(result.current).toBe(start + 3000);
    rerender([row(4000)]);
    rerender([row(5000)]);
    act(() => vi.advanceTimersByTime(1000));
    expect(result.current).toBe(start + 3000);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});
