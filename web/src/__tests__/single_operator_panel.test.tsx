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
    expect(screen.getByText(/stops applying as soon as a second person who can decide it exists/)).toBeInTheDocument();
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
    // One question first: nothing has changed yet.
    expect(apiMock.putSingleOperator).not.toHaveBeenCalled();
    await user.type(screen.getByRole("textbox", { name: "Reason (optional)" }), "one administrator");
    await user.click(screen.getByRole("button", { name: "Yes, turn it on" }));
    await waitFor(() => expect(apiMock.putSingleOperator).toHaveBeenCalledWith({ enabled: true, reason: "one administrator" }, expect.any(String)));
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
    await user.click(screen.getByRole("button", { name: "Yes, turn it on" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("single-operator mode is not available under regulated governance");
  });
});

const kinds = [
  {
    kind: "certificates",
    title: "certificate requests, signing and revocations",
    may_approve_alone: true,
    others_who_decide: [],
    operations: ["identity/issue"],
    you_can_decide: true,
  },
  {
    kind: "secrets",
    title: "changes and rotations of stored secrets",
    may_approve_alone: false,
    others_who_decide: ["dev@customer.test"],
    operations: ["secret/create"],
    you_can_decide: true,
  },
  {
    kind: "ssh_krl",
    title: "SSH revocation lists",
    may_approve_alone: false,
    others_who_decide: [],
    operations: ["ssh_krl_adoption/adopt"],
    you_can_decide: false,
  },
];

describe("SingleOperatorPanel kinds", () => {
  it("says for each kind of request whether you approve alone and who else can decide it", async () => {
    rbac.admin = true;
    apiMock.singleOperator
      .mockReset()
      .mockResolvedValue({ available: true, configured: true, enabled: true, guidance: "", set_by: "a", set_at: "2026-12-01T10:00:00Z", kinds });
    renderPanel();
    expect(await screen.findByText("Who can decide each kind of request")).toBeInTheDocument();
    expect(screen.getByText(/certificate requests, signing and revocations/).closest("li")).toHaveTextContent("You approve alone.");
    expect(screen.getByText(/changes and rotations of stored secrets/).closest("li")).toHaveTextContent(
      "dev@customer.test can also decide it, so one of you approves the other's.",
    );
    expect(screen.getByText(/SSH revocation lists/).closest("li")).toHaveTextContent("You cannot decide it.");
  });

  it("offers the mode for a kind that only the caller can decide, and not for one that somebody else can", async () => {
    const off = { available: true, configured: false, enabled: false, only_operator: true, guidance: "", set_by: "", set_at: "", kinds };
    apiMock.singleOperator.mockReset().mockResolvedValue(off);
    const offerFor = (kind: string) =>
      render(
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <OnlyOperatorOffer wanted pick={{ kind }} />
        </QueryClientProvider>,
      );
    const first = offerFor("secrets");
    await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    expect(screen.queryByRole("group")).not.toBeInTheDocument();
    first.unmount();
    offerFor("certificates");
    expect(await screen.findByText(/Nobody else can decide this kind of request/)).toBeInTheDocument();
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
    expect(await screen.findByText(/Nobody else can decide this kind of request/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Turn on single-operator mode" }));
    expect(apiMock.putSingleOperator).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Yes, turn it on" }));
    expect(apiMock.putSingleOperator).toHaveBeenCalledWith({ enabled: true }, expect.any(String));
    await waitFor(() => expect(screen.queryByRole("group", { name: "Approve on your own" })).not.toBeInTheDocument());
  });

  it("tells someone without the administrator permission who can turn it on", async () => {
    rbac.admin = false;
    offer();
    expect(await screen.findByText(/Nobody else can decide this kind of request/)).toBeInTheDocument();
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
