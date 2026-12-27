// SPDX-License-Identifier: BUSL-1.1

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiMock = vi.hoisted(() => ({ uncertainDeliveries: vi.fn(), releaseUncertainDelivery: vi.fn() }));
const rbac = vi.hoisted(() => ({ admin: true }));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});
vi.mock("@/components/rbac", () => ({ useCan: () => rbac.admin }));

import { UncertainDeliveriesPanel } from "@/pages/operations/UncertainDeliveriesPanel";

const row = {
  ref: 7,
  destination: "connector.deploy",
  purpose: "Deploy a certificate to a host.",
  state: "pending",
  attempts: 2,
  unresolved: 1,
  unresolved_markers: 1,
  unresolved_agent_attempts: 0,
  age_seconds: 4000,
  oldest_at: "2026-12-01T10:00:00Z",
  blocks_offboarding: true,
  blocks_restore: true,
  releasable: true,
};

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <UncertainDeliveriesPanel />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("UncertainDeliveriesPanel", () => {
  beforeEach(() => {
    rbac.admin = true;
    apiMock.uncertainDeliveries.mockReset();
    apiMock.releaseUncertainDelivery.mockReset();
  });

  it("renders nothing for a non-administrator", () => {
    rbac.admin = false;
    const { container } = renderPanel();
    expect(container).toBeEmptyDOMElement();
    expect(apiMock.uncertainDeliveries).not.toHaveBeenCalled();
  });

  it("opens an approval request first, then completes the release naming it", async () => {
    apiMock.uncertainDeliveries.mockResolvedValue({ items: [row] });
    apiMock.releaseUncertainDelivery
      .mockResolvedValueOnce({ state: "pending_approval", approval_request_id: "req-1", released_markers: 0 })
      .mockResolvedValueOnce({ state: "released", approval_request_id: "req-1", released_markers: 1 });
    const user = userEvent.setup();
    renderPanel();

    expect(await screen.findByText("Deploy a certificate to a host.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Release" }));
    const submit = screen.getByRole("button", { name: "Request release" });
    expect(submit).toBeDisabled();
    await user.type(screen.getByLabelText("Reason for the release"), "receiver confirmed idle");
    await user.click(screen.getByRole("checkbox"));
    await user.click(submit);

    await waitFor(() => expect(apiMock.releaseUncertainDelivery).toHaveBeenCalledTimes(1));
    expect(apiMock.releaseUncertainDelivery.mock.calls[0][1]).toMatchObject({
      reason: "receiver confirmed idle",
      acknowledge: "the remote system may have completed this work",
    });
    expect(apiMock.releaseUncertainDelivery.mock.calls[0][1].approval_request_id).toBeUndefined();

    await user.click(await screen.findByRole("button", { name: "Complete release" }));
    await waitFor(() => expect(apiMock.releaseUncertainDelivery).toHaveBeenCalledTimes(2));
    expect(apiMock.releaseUncertainDelivery.mock.calls[1][1].approval_request_id).toBe("req-1");
  });

  it("says that an approved release waits for its requester and completes it with one click", async () => {
    apiMock.uncertainDeliveries.mockResolvedValue({ items: [{ ...row, release: { approval_request_id: "req-9", approved: true } }] });
    apiMock.releaseUncertainDelivery.mockResolvedValue({ state: "released", approval_request_id: "req-9", released_markers: 1 });
    const user = userEvent.setup();
    renderPanel();

    expect(await screen.findByText("Approved. It waits for you to complete it.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Complete release" }));
    await waitFor(() => expect(apiMock.releaseUncertainDelivery).toHaveBeenCalledTimes(1));
    expect(apiMock.releaseUncertainDelivery.mock.calls[0][1]).toEqual({ approval_request_id: "req-9" });
  });

  it("shows why a live row cannot be released", async () => {
    apiMock.uncertainDeliveries.mockResolvedValue({ items: [{ ...row, releasable: false, not_releasable_because: "still in flight" }] });
    renderPanel();
    expect(await screen.findByText("still in flight")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Release" })).toBeNull();
  });
});
