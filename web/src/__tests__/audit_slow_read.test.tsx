import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { Audit } from "@/pages/Audit";

const { apiMock } = vi.hoisted(() => ({ apiMock: { auditWindow: vi.fn(), auditFeeds: vi.fn() } }));

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

describe("a long change-history search", () => {
  it("says what it is doing after two seconds, and stops when asked", async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    apiMock.auditFeeds.mockResolvedValue({ items: [] });
    apiMock.auditWindow.mockImplementation((_options: unknown, requestSignal: AbortSignal) => {
      signal = requestSignal;
      return new Promise(() => {});
    });
    render(
      <AppQueryProvider>
        <MemoryRouter initialEntries={["/audit"]}>
          <Audit />
        </MemoryRouter>
      </AppQueryProvider>,
    );
    await act(() => vi.advanceTimersByTimeAsync(1_900));
    expect(screen.queryByRole("button", { name: "Stop" })).toBeNull();
    await act(() => vi.advanceTimersByTimeAsync(200));
    expect(screen.getByText(/still reading the change history/i)).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await act(() => vi.advanceTimersByTimeAsync(10));
    expect(signal?.aborted).toBe(true);
    expect(screen.getByText("Search stopped")).toBeVisible();
    expect(screen.getByRole("button", { name: "Search again" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Stop" })).toBeNull();
    vi.useRealTimers();
  });
});
