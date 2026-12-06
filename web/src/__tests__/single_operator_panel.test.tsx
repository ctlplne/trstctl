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
