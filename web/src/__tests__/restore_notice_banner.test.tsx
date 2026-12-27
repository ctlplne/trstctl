import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RestoreNoticeBanner } from "@/components/RestoreNoticeBanner";

const { apiMock, can, notice, invalidate } = vi.hoisted(() => ({
  apiMock: { restoreNotice: vi.fn(), acknowledgeRestoreNotice: vi.fn() },
  can: { value: true },
  notice: { value: { pending: true, cut_at: "2026-12-24T02:00:00Z" } as { pending: boolean; cut_at?: string } },
  invalidate: vi.fn(),
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});
vi.mock("@/components/rbac", () => ({ useCan: () => can.value }));
vi.mock("@/lib/query", () => ({
  useHasAppQueryProvider: () => true,
  useQueryClient: () => ({ invalidateQueries: invalidate }),
  useApiQuery: () => ({ data: notice.value }),
}));

describe("notice after a restore from a backup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    can.value = true;
    notice.value = { pending: true, cut_at: "2026-12-24T02:00:00Z" };
  });

  it("tells administrators what the restore undid and keeps it until they confirm", async () => {
    apiMock.acknowledgeRestoreNotice.mockResolvedValue({ pending: false });
    const user = userEvent.setup();
    render(<RestoreNoticeBanner />, { wrapper: MemoryRouter });
    expect(screen.getByRole("region", { name: "Restore from backup" })).toHaveTextContent("Whatever was revoked, removed or changed after that time is undone");
    expect(screen.getByRole("link", { name: "Open the checklist" })).toHaveAttribute("href", expect.stringContaining("/disaster-recovery/#after-a-restore"));
    expect(screen.getByRole("link", { name: "Take back lost certificates" })).toHaveAttribute("href", "/certificates#take-back");
    await user.click(screen.getByRole("button", { name: "I checked this" }));
    expect(apiMock.acknowledgeRestoreNotice).toHaveBeenCalledTimes(1);
    expect(invalidate).toHaveBeenCalled();
  });

  it("says so when the confirmation was not saved", async () => {
    apiMock.acknowledgeRestoreNotice.mockRejectedValue(new Error("network"));
    const user = userEvent.setup();
    render(<RestoreNoticeBanner />, { wrapper: MemoryRouter });
    await user.click(screen.getByRole("button", { name: "I checked this" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The confirmation was not saved");
  });

  it("is hidden once confirmed, and for people who cannot confirm", () => {
    notice.value = { pending: false };
    const { container, rerender } = render(<RestoreNoticeBanner />, { wrapper: MemoryRouter });
    expect(container).toBeEmptyDOMElement();
    notice.value = { pending: true, cut_at: "2026-12-24T02:00:00Z" };
    can.value = false;
    rerender(<RestoreNoticeBanner />);
    expect(container).toBeEmptyDOMElement();
  });
});
