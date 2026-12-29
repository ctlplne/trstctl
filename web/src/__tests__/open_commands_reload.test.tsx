import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import * as auth from "@/auth/AuthProvider";
import { ApiError } from "@/lib/apiTransport";
import { recallCommand, rememberCommand, settleRefused } from "@/lib/openCommands";
import { DeletedSecrets } from "@/pages/secrets/DeletedSecrets";

const mocks = vi.hoisted(() => ({ listDeletedSecrets: vi.fn(), restoreDeletedSecret: vi.fn(), purgeDeletedSecret: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: mocks }));

beforeEach(() => {
  vi.resetAllMocks();
  sessionStorage.clear();
  vi.spyOn(auth, "useAuth").mockReturnValue({ user: { tenant_id: "t1", subject: "editor", permissions: ["secrets:write"] } } as never);
  mocks.listDeletedSecrets.mockResolvedValue({ items: [{ name: "app/db", version: 2, deleted_at: "2026-12-01T00:00:00Z" }] });
});

it("restores with the same key when the answer was lost and the page reloaded", async () => {
  mocks.restoreDeletedSecret.mockRejectedValue(new TypeError("offline"));
  for (let load = 0; load < 2; load++) {
    render(<DeletedSecrets refreshKey={0} onRestored={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: /restore/i }));
    await screen.findByRole("alert");
    cleanup();
  }
  const [first, again] = mocks.restoreDeletedSecret.mock.calls;
  expect(again).toEqual(first);
});

it("drops a key the server refused, and keeps one that waits", () => {
  rememberCommand("who", ["delete", "a"], { key: "k1" });
  settleRefused("who", ["delete", "a"], new ApiError(403, "waiting for approval"));
  settleRefused("who", ["delete", "a"], new ApiError(503, "busy"));
  expect(recallCommand("who", ["delete", "a"])?.key).toBe("k1");
  expect(recallCommand("another", ["delete", "a"])).toBeUndefined();
  settleRefused("who", ["delete", "a"], new ApiError(404, "not found"));
  expect(recallCommand("who", ["delete", "a"])).toBeUndefined();
});
