import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RbacProvider } from "@/components/rbac";
import { ApiError, type SecretDeliveries } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { SecretDeliveriesPanel } from "@/pages/secrets/SecretDeliveriesPanel";

const { read } = vi.hoisted(() => ({ read: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: { secretDeliveries: read } }));

const name = "edge/pool";
function response(verified: number, written = 3): SecretDeliveries {
  return {
    name,
    current_version: 3,
    consumers: [
      {
        consumer: "edge-17/nginx",
        state: verified === 3 ? "verified" : written === 3 ? "injected" : "behind",
        injected_version: written,
        injected_at: "2026-12-17T13:10:00Z",
        verified_version: verified,
        ...(verified > 0 ? { verified_at: verified === 3 ? "2026-12-17T13:11:00Z" : "2026-12-16T18:20:00Z" } : {}),
      },
    ],
  };
}
function panel(permissions = ["secrets:read"], version = 3) {
  return (
    <AppQueryProvider>
      <RbacProvider permissions={permissions}>
        <SecretDeliveriesPanel name={name} version={version} />
      </RbacProvider>
    </AppQueryProvider>
  );
}

describe("application delivery evidence", () => {
  beforeEach(() => {
    read.mockReset();
  });
  it("separates a file write from a successful check and recovers without rotating", async () => {
    const user = userEvent.setup();
    read.mockResolvedValueOnce(response(2)).mockResolvedValueOnce(response(3));
    render(panel());
    const region = within(await screen.findByRole("region", { name: "Application delivery" }));
    expect(await region.findByText("Verification pending")).toBeInTheDocument();
    expect(region.getByText("edge-17/nginx")).toBeInTheDocument();
    expect(region.getByText("Written version 3")).toBeInTheDocument();
    expect(region.getByText("Last verified version 2")).toBeInTheDocument();
    expect(region.getByText("Last verified version 2").parentElement?.querySelector("time")).toHaveAttribute("datetime", "2026-12-16T18:20:00Z");
    await user.click(region.getByRole("button", { name: "Refresh delivery" }));
    expect(await region.findByText("Current version verified")).toBeInTheDocument();
    expect(region.getByText("Last verified version 3")).toBeInTheDocument();
    expect(region.queryByText("Verification pending")).not.toBeInTheDocument();
    expect(read).toHaveBeenCalledTimes(2);
  });
  it("distinguishes an older file and a consumer that never verified, even beside a successful one", async () => {
    const result = response(3);
    result.consumers.push({ ...response(0, 2).consumers[0], consumer: "worker-2" });
    read.mockResolvedValue(result);
    render(panel());
    const behind = await screen.findByText("Behind");
    expect(behind.closest("li")).toHaveTextContent("worker-2");
    expect(behind.closest("li")).toHaveTextContent("Written version 2");
    expect(behind.closest("li")).toHaveTextContent("No verification reported");
    expect(screen.getByText("Current version verified").closest("li")).toHaveTextContent("edge-17/nginx");
  });
  it("does not turn an empty result into proof of delivery", async () => {
    read.mockResolvedValue({ ...response(3), consumers: [] });
    render(panel());
    expect(await screen.findByText(/No consumer has reported/)).toBeInTheDocument();
    expect(screen.queryByText("Current version verified")).not.toBeInTheDocument();
  });
  it.each([403, 404, 503])("hides previously verified rows on HTTP %i and does not render the raw response", async (status) => {
    const user = userEvent.setup();
    read.mockResolvedValueOnce(response(3)).mockRejectedValueOnce(new ApiError(status, '{"detail":"private-details"}')).mockResolvedValueOnce(response(2));
    render(panel());
    await screen.findByText("Current version verified");
    await user.click(screen.getByRole("button", { name: "Refresh delivery" }));
    expect(await screen.findByText(status === 403 ? /do not have access/i : /Delivery reports are unavailable/)).toBeInTheDocument();
    expect(screen.queryByText("edge-17/nginx")).not.toBeInTheDocument();
    expect(screen.queryByText(/private-details/)).not.toBeInTheDocument();
    expect(read).toHaveBeenCalledTimes(2);
    if (status !== 403) {
      await user.click(screen.getByRole("button", { name: "Refresh delivery" }));
      expect(await screen.findByText("Verification pending")).toBeInTheDocument();
    }
  });
  it("ignores cached results after losing read permission and makes no unauthorized request", async () => {
    read.mockResolvedValue(response(3));
    const { rerender } = render(panel([]));
    expect(await screen.findByText(/do not have access/i)).toBeInTheDocument();
    expect(read).not.toHaveBeenCalled();
    rerender(panel());
    await screen.findByText("edge-17/nginx");
    rerender(panel([]));
    expect(screen.queryByText("edge-17/nginx")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Refresh delivery" })).not.toBeInTheDocument();
    expect(read).toHaveBeenCalledTimes(1);
  });
  it("does not carry success across a rotation or show reports for a different secret", async () => {
    read
      .mockResolvedValueOnce(response(3))
      .mockResolvedValueOnce(response(3))
      .mockResolvedValueOnce({ ...response(3), name: "other" });
    const { rerender } = render(panel());
    await screen.findByText("Current version verified");
    rerender(panel(undefined, 4));
    expect(await screen.findByText(/versions differ/i)).toBeInTheDocument();
    expect(screen.queryByText("Current version verified")).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "Refresh delivery" }));
    expect(await screen.findByText(/Delivery reports are unavailable/)).toBeInTheDocument();
    expect(screen.queryByText("edge-17/nginx")).not.toBeInTheDocument();
  });
  it("refuses a verified label when the versions contradict it", async () => {
    const result = response(2);
    result.consumers[0].state = "verified";
    read.mockResolvedValue(result);
    render(panel());
    expect(await screen.findByText(/Inconsistent report/)).toBeInTheDocument();
    expect(screen.queryByText("Current version verified")).not.toBeInTheDocument();
  });
});
