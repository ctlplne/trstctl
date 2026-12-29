import { afterEach, describe, expect, it, vi } from "vitest";
import { expiryBadgeFor } from "@/lib/statusVocab";

afterEach(() => vi.useRealTimers());

describe("the badge of a certificate in the list of what needs attention", () => {
  const now = new Date("2026-12-01T10:00:00Z");
  const after = (ms: number) => new Date(now.getTime() + ms).toISOString();

  it("does not call a certificate that ends in 19 minutes healthy for more than 90 days", () => {
    vi.useFakeTimers({ now });
    const badge = expiryBadgeFor(false, after(-6 * 60_000), after(19 * 60_000));
    expect(badge.label).toBe("No action needed");
  });

  it("keeps the long-life wording for a certificate that lives for more than 90 days", () => {
    vi.useFakeTimers({ now });
    expect(expiryBadgeFor(false, after(-86_400_000), after(120 * 86_400_000))).toEqual({ value: "healthy" });
  });

  it("shows what the days say when somebody has to act", () => {
    vi.useFakeTimers({ now });
    expect(expiryBadgeFor(true, after(-86_400_000), after(3 * 86_400_000))).toEqual({ value: "critical" });
  });
});
