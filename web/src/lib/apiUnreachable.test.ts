import { afterEach, describe, expect, it, vi } from "vitest";
import { ServerUnreachableError, mutate, req } from "@/lib/apiTransport";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("a server that cannot be reached", () => {
  it("is told in words that say what to do, not in the browser's own", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    const error = await req("/api/v1/owners").catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ServerUnreachableError);
    expect((error as Error).message).toMatch(/cannot be reached.*try again/i);
    expect((error as Error).message).not.toMatch(/failed to fetch/i);
  });

  it("sends a change once, and the next press with the same key goes through when the server is back", async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(Response.json({ id: "owner-1" }, { status: 201 }));
    vi.stubGlobal("fetch", fetchMock);
    const press = () => mutate<{ id: string }>("POST", "/api/v1/owners", { name: "web-ops" }, "same-key");
    const lost = await press().catch((caught: unknown) => caught);
    // Still a TypeError: a page that treats a lost answer as uncertain keeps doing so.
    expect(lost).toBeInstanceOf(TypeError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(await press()).toEqual({ id: "owner-1" });
  });
});
