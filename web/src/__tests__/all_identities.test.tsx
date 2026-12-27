// SPDX-License-Identifier: BUSL-1.1

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as auth from "@/auth/AuthProvider";
import { AllIdentities } from "@/pages/AllIdentities";
import { AppQueryProvider } from "@/lib/query";
import { I18nProvider } from "@/i18n/I18nProvider";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    nhiInventory: vi.fn(),
    owners: vi.fn(),
    previewBrokerAgentWithdrawal: vi.fn(),
    withdrawBrokerAgent: vi.fn(),
    brokerAgents: vi.fn(),
    registerBrokerAgent: vi.fn(),
  },
}));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<object>()), api: apiMock }));

const row = (over: Record<string, unknown>) => ({
  tenant_id: "t",
  status: "active",
  metadata: {},
  created_at: "2026-12-01T00:00:00Z",
  may: [],
  last_used: "not_recorded",
  ends_by: "Revoke it.",
  ...over,
});

const signInWith = (...permissions: string[]) =>
  vi.spyOn(auth, "useAuth").mockReturnValue({ user: { tenant_id: "t", subject: "maria", permissions } } as never);

const page = (
  <MemoryRouter>
    <I18nProvider>
      <AppQueryProvider>
        <AllIdentities />
      </AppQueryProvider>
    </I18nProvider>
  </MemoryRouter>
);

describe("the list of every non-human identity", () => {
  beforeEach(() => {
    signInWith("nhi:read", "owners:write", "access:write", "certs:read", "certs:revoke");
  });

  it("offers a reader no change", async () => {
    signInWith("nhi:read", "certs:read");
    apiMock.owners.mockResolvedValue([]);
    apiMock.nhiInventory.mockResolvedValue({
      items_total: 3,
      items: ["broker_agent", "access_api_token", "workload_api"].map((source) => row({ id: source, kind: "agent", source, display_name: source })),
    });
    render(page);
    expect(await screen.findByRole("row", { name: /workload_api/ })).toBeInTheDocument();
    expect(within(screen.getByRole("table")).queryByRole("button")).not.toBeInTheDocument();
  });

  it("shows a missing owner, filters, and withdraws an agent after its preview", async () => {
    apiMock.owners.mockResolvedValue([{ id: "o1", name: "payments" }]);
    apiMock.nhiInventory.mockResolvedValue({
      items_total: 2,
      items: [
        row({
          id: "broker-agent/researcher",
          kind: "agent",
          source: "broker_agent",
          display_name: "researcher",
          ref: "researcher",
          may: ["tool:read"],
          last_used: "never",
        }),
        row({ id: "api-token/1", kind: "token", source: "access_api_token", display_name: "ci-job", owner_id: "o1" }),
      ],
    });
    apiMock.previewBrokerAgentWithdrawal.mockResolvedValue({ live_certificates: 2, requested_agent_ids: ["helper"], guidance: "Ends them." });
    apiMock.withdrawBrokerAgent.mockResolvedValue({});
    render(page);
    const researcher = await screen.findByRole("row", { name: /researcher/ });
    expect(within(researcher).getByText("Owner missing")).toBeInTheDocument();
    expect(within(researcher).getByText("Never")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "agent" } });
    expect(screen.queryByRole("row", { name: /ci-job/ })).not.toBeInTheDocument();

    fireEvent.click(within(researcher).getByRole("button", { name: "Manage agent: researcher" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("Certificates still valid: 2")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByLabelText("Also withdraw helper"));
    fireEvent.click(within(dialog).getByLabelText("I checked what still uses it."));
    fireEvent.click(within(dialog).getByRole("button", { name: "Apply" }));
    await waitFor(() =>
      expect(apiMock.withdrawBrokerAgent).toHaveBeenCalledWith(
        "researcher",
        { reason: "cessationOfOperation", also_agent_ids: ["helper"] },
        expect.any(String),
      ),
    );
  });

  it("keeps the limits it does not show when an agent's registration changes", async () => {
    apiMock.owners.mockResolvedValue([]);
    apiMock.nhiInventory.mockResolvedValue({
      items_total: 1,
      items: [row({ id: "broker-agent/researcher", kind: "agent", source: "broker_agent", display_name: "researcher", ref: "researcher" })],
    });
    apiMock.previewBrokerAgentWithdrawal.mockResolvedValue({ live_certificates: 0, requested_agent_ids: [], guidance: "" });
    apiMock.brokerAgents.mockResolvedValue({
      next_cursor: "",
      items: [
        {
          agent_id: "researcher",
          method: "k8s_sat",
          subject: "ns/a/sa/b",
          scopes: ["tool:read"],
          issuer: "https://cluster",
          max_ttl_seconds: 600,
          requesters: ["maria"],
          principals: ["agent-researcher"],
        },
      ],
    });
    apiMock.registerBrokerAgent.mockResolvedValue({});
    render(page);
    fireEvent.click(await screen.findByRole("button", { name: "Manage agent: researcher" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("What to do"), { target: { value: "register" } });
    await waitFor(() => expect(within(dialog).getByLabelText("Scopes")).toHaveValue("tool:read"));
    fireEvent.change(within(dialog).getByLabelText("Scopes"), { target: { value: "tool:read tool:write" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Apply" }));
    await waitFor(() =>
      expect(apiMock.registerBrokerAgent).toHaveBeenCalledWith(
        "researcher",
        {
          method: "k8s_sat",
          subject: "ns/a/sa/b",
          scopes: ["tool:read", "tool:write"],
          issuer: "https://cluster",
          max_ttl_seconds: 600,
          requesters: ["maria"],
          principals: ["agent-researcher"],
        },
        expect.any(String),
      ),
    );
  });

  it("shows the never used first among the unused", async () => {
    apiMock.owners.mockResolvedValue([]);
    apiMock.nhiInventory.mockResolvedValue({
      items_total: 3,
      items: [
        row({ id: "old", display_name: "old-key", last_used: "recorded", last_used_at: "2025-01-02T00:00:00Z" }),
        row({ id: "fresh", display_name: "fresh-key", last_used: "recorded", last_used_at: "2026-12-01T00:00:00Z" }),
        row({ id: "idle", display_name: "idle-key", last_used: "never" }),
      ],
    });
    render(page);
    await screen.findByRole("row", { name: /old-key/ });
    fireEvent.change(screen.getByLabelText("Unused since"), { target: { value: "2026-06-01" } });
    const names = within(screen.getByRole("table"))
      .getAllByRole("rowheader")
      .map((cell) => cell.textContent);
    expect(names).toHaveLength(2);
    expect(names[0]).toContain("idle-key");
    expect(names[1]).toContain("old-key");
  });
});
