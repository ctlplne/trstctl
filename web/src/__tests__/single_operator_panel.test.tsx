// SPDX-License-Identifier: BUSL-1.1

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiMock = vi.hoisted(() => ({ singleOperator: vi.fn(), putSingleOperator: vi.fn() }));
const rbac = vi.hoisted(() => ({ admin: true }));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});
vi.mock("@/components/rbac", () => ({ useCan: () => rbac.admin }));

import { OnlyOperatorOffer } from "@/components/SingleOperatorApproval";
import { SingleOperatorPanel } from "@/components/SingleOperatorPanel";

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <SingleOperatorPanel />
    </QueryClientProvider>,
  );
}

describe("SingleOperatorPanel", () => {
  beforeEach(() => {
    rbac.admin = true;
    apiMock.singleOperator.mockReset();
    apiMock.putSingleOperator.mockReset();
  });

  it("shows who set it and when, and lets an administrator turn it off", async () => {
    apiMock.singleOperator.mockResolvedValue({
      available: true,
      configured: true,
      enabled: true,
      guidance: "",
      set_by: "alice@customer.test",
      set_at: "2026-12-01T10:00:00Z",
    });
    apiMock.putSingleOperator.mockResolvedValue({
      available: true,
      configured: true,
      enabled: false,
      guidance: "",
      set_by: "alice@customer.test",
      set_at: "2026-12-06T10:00:00Z",
    });
    const user = userEvent.setup();
    renderPanel();

    expect(await screen.findByText(/On: the only operator may approve their own requests/)).toBeInTheDocument();
    expect(screen.getByText(/Set by alice@customer.test/)).toBeInTheDocument();
    expect(screen.getByText(/stops applying as soon as a second operator exists/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Turn off single-operator mode" }));
    await waitFor(() => expect(apiMock.putSingleOperator).toHaveBeenCalledWith({ enabled: false }, expect.any(String)));
    expect(await screen.findByText("Single-operator mode is off for this tenant.")).toBeInTheDocument();
  });

  it("turns it on from the never-changed state", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: false, enabled: false, guidance: "", set_by: "", set_at: "" });
    apiMock.putSingleOperator.mockResolvedValue({
      available: true,
      configured: true,
      enabled: true,
      guidance: "",
      set_by: "a",
      set_at: "2026-12-06T10:00:00Z",
    });
    const user = userEvent.setup();
    renderPanel();

    expect(await screen.findByText(/Never changed/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Turn on single-operator mode" }));
    await waitFor(() => expect(apiMock.putSingleOperator).toHaveBeenCalledWith({ enabled: true }, expect.any(String)));
  });

  it("says it is not available under regulated governance and cannot be turned on", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: false, configured: false, enabled: false, guidance: "", set_by: "", set_at: "" });
    renderPanel();

    expect(await screen.findByText(/Not available under regulated governance/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Turn on single-operator mode" })).toBeDisabled();
  });

  it("shows the state but no switch to someone who is not an administrator", async () => {
    rbac.admin = false;
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: false, enabled: false, guidance: "", set_by: "", set_at: "" });
    renderPanel();

    expect(await screen.findByText(/Off: a person cannot approve their own request/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /single-operator mode/ })).not.toBeInTheDocument();
    expect(screen.getByText("Only an administrator can change this setting.")).toBeInTheDocument();
  });

  it("surfaces the server's refusal", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: false, enabled: false, guidance: "", set_by: "", set_at: "" });
    apiMock.putSingleOperator.mockRejectedValue(new Error("single-operator mode is not available under regulated governance"));
    const user = userEvent.setup();
    renderPanel();
    await user.click(await screen.findByRole("button", { name: "Turn on single-operator mode" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("single-operator mode is not available under regulated governance");
  });
});

// A one-person installation whose own request waits for an approver who does not exist.
describe("OnlyOperatorOffer", () => {
  const off = { available: true, configured: false, enabled: false, only_operator: true, guidance: "", set_by: "", set_at: "" };
  const offer = (wanted = true) =>
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <OnlyOperatorOffer wanted={wanted} />
      </QueryClientProvider>,
    );

  beforeEach(() => {
    rbac.admin = true;
    apiMock.singleOperator.mockReset().mockResolvedValue(off);
    apiMock.putSingleOperator.mockReset().mockResolvedValue({ ...off, configured: true, enabled: true });
  });

  it("offers the mode to the only operator and disappears once it is on", async () => {
    const user = userEvent.setup();
    offer();
    expect(await screen.findByText(/nobody else can approve this/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Turn on single-operator mode" }));
    expect(apiMock.putSingleOperator).toHaveBeenCalledWith({ enabled: true }, expect.any(String));
    await waitFor(() => expect(screen.queryByRole("group", { name: "Approve on your own" })).not.toBeInTheDocument());
  });

  it("tells someone without the administrator permission who can turn it on", async () => {
    rbac.admin = false;
    offer();
    expect(await screen.findByText(/nobody else can approve this/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it.each([
    ["a second operator exists", { only_operator: false }],
    ["the mode is on", { enabled: true }],
    ["the deployment does not allow it", { available: false }],
    ["an older server does not say", { only_operator: undefined }],
  ])("says nothing when %s", async (_, change) => {
    apiMock.singleOperator.mockResolvedValue({ ...off, ...change });
    offer();
    await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    expect(screen.queryByRole("group")).not.toBeInTheDocument();
  });

  it("does not read the setting for somebody else's request", () => {
    offer(false);
    expect(apiMock.singleOperator).not.toHaveBeenCalled();
  });
});
