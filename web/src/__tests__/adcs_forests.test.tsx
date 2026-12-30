// SPDX-License-Identifier: BUSL-1.1

import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RbacProvider } from "@/components/rbac";
import { MemoryRouter } from "react-router-dom";
import { api as catalog } from "@/lib/api";
import type { ADCSForest, ADCSProgram, ADCSRetirement } from "@/lib/api-types.gen";
import { I18nProvider } from "@/i18n/I18nProvider";
import { AdcsForests } from "../pages/AdcsForests";
import { adcsForestsApi } from "../lib/adcsForestsApi";

const session = vi.hoisted(() => ({ user: { subject: "bert", permissions: [] as string[] } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => session }));
vi.mock("../lib/adcsForestsApi", () => ({
  adcsForestsApi: {
    forests: vi.fn(),
    read: vi.fn(),
    schedule: vi.fn(),
    programs: vi.fn(),
    program: vi.fn(),
    save: vi.fn(),
    removeProgram: vi.fn(),
    preview: vi.fn(),
    retirement: vi.fn(),
    continue: vi.fn(),
    rollback: vi.fn(),
    retire: vi.fn(),
    accept: vi.fn(),
    evidence: vi.fn(),
    decide: vi.fn(),
    start: vi.fn(),
  },
}));
vi.mock("@/lib/api", () => ({
  api: {
    discoverySources: vi.fn(async () => ({ items: [] })),
    caAuthorities: vi.fn(async () => ({ items: [] })),
  },
}));
vi.mock("@/lib/useExternalCAChoices", () => ({
  useExternalCAChoices: () => ({ items: [] }),
}));

const api = vi.mocked(adcsForestsApi);
function pageTree(permissions: string[]) {
  session.user.permissions = permissions;
  return (
    <MemoryRouter>
      <QueryClientProvider client={new QueryClient()}>
        <I18nProvider>
          <RbacProvider permissions={permissions}>
            <AdcsForests />
          </RbacProvider>
        </I18nProvider>
      </QueryClientProvider>
    </MemoryRouter>
  );
}
const page = (permissions: string[] = ["*"]) => render(pageTree(permissions));

const unknown: ADCSForest = {
  id: "f1",
  name: "beta",
  dns_name: "b.example",
  source_id: "s1",
  ca_configs: ["ca.b.example\\Issuing CA"],
  reach: {
    known: false,
    since: "2026-12-20T10:00:00Z",
    why: "The forest's relay is not connected.",
  },
  reading: false,
};

const program: ADCSProgram = {
  id: "p1",
  name: "Acquisition",
  created_by: "operator",
  created_at: "2026-12-20T10:00:00Z",
  windows: [{ wave: 1, from: "2026-12-21T10:00:00Z", until: "2026-12-22T10:00:00Z" }],
  groups: [
    {
      id: "g1",
      name: "beta: Issuing CA",
      forest_id: "f1",
      ca_config: "ca.b.example\\Issuing CA",
      wave: 1,
      approver: "bert",
      forest: "beta",
      reach: unknown.reach,
      state: "waiting_approval",
      why: "bert has not approved this group.",
      digest: "sha256:abc",
      to_move: [{ key: "k", name: "web01", place: "host-b", state: "to_move" }],
      cannot_move: [],
      moved: [],
      unplaced: 2,
    },
  ],
};

function migration(newlySeen = 0) {
  api.forests.mockResolvedValue({ items: [unknown] });
  api.programs.mockResolvedValue({ items: [{ id: "p1", name: "Acquisition", created_by: "operator", created_at: program.created_at, groups: 1 }] });
  api.program.mockResolvedValue(program);
  api.preview.mockResolvedValue({ windows: program.windows, groups: [] });
  const retirement: ADCSRetirement = {
    authorities: [
      {
        ca_config: unknown.ca_configs[0],
        forest_id: "f1",
        forest: "beta",
        reach: unknown.reach,
        issued_since_retirement: 0,
        criteria: [],
        ready: false,
        remaining: [{ serial: "0002", common_name: "web02", not_after: "2027-01-20T10:00:00Z", places: [] }],
      },
      {
        ca_config: "retired",
        forest_id: "f1",
        forest: "beta",
        reach: { known: true },
        issued_since_retirement: newlySeen,
        criteria: [],
        ready: newlySeen === 0,
        ...(newlySeen ? { retired_at: "2026-11-18T10:00:00Z", retired_by: "operator" } : {}),
        remaining: [],
      },
    ],
  };
  api.retirement.mockResolvedValue(retirement);
  api.accept.mockResolvedValue(retirement);
}

describe("the forest migration page", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    session.user.subject = "bert";
  });

  it("lets a discovery reader inspect dependencies without starting reads, editing sources or opening certificate data", async () => {
    api.forests.mockResolvedValue({ items: [unknown] });
    api.programs.mockResolvedValue({ items: [] });
    page(["discovery:read"]);
    expect(await screen.findByRole("button", { name: "What depends on beta" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Certificates of beta" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Read beta now" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Start scheduled/ })).toBeNull();
    expect(screen.queryByText("Add a forest")).toBeNull();
  });

  it("separates a one-time read from scheduling the reviewed forest and relay", async () => {
    const dormant = { ...unknown, relay_id: "relay-beta", schedule_enabled: false, reach: { known: true } };
    api.forests.mockResolvedValue({ items: [dormant] });
    api.programs.mockResolvedValue({ items: [] });
    page(["discovery:read", "discovery:write"]);
    expect(await screen.findByText(/Scheduled reads are paused/)).toHaveTextContent("relay-beta");
    expect(screen.getByText(/Scheduled reads are paused/)).toHaveTextContent("s1");
    expect(api.read).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Read beta now" }));
    expect(api.read).toHaveBeenCalledExactlyOnceWith("f1");
    expect(api.schedule).not.toHaveBeenCalled();
    await userEvent.click(await screen.findByRole("button", { name: "Start scheduled reads for beta" }));
    expect(api.schedule).toHaveBeenCalledExactlyOnceWith("f1", true);
  });

  it("stops recurring directory reads without requesting a new read", async () => {
    api.forests.mockResolvedValue({ items: [{ ...unknown, schedule_enabled: true }] });
    api.programs.mockResolvedValue({ items: [] });
    page();
    await userEvent.click(await screen.findByRole("button", { name: "Stop scheduled reads for beta" }));
    expect(api.schedule).toHaveBeenCalledExactlyOnceWith("f1", false);
    expect(api.read).not.toHaveBeenCalled();
  });

  it("keeps approval with the named person even when another issuer opens the wave", async () => {
    session.user.subject = "operator";
    api.forests.mockResolvedValue({ items: [unknown] });
    api.programs.mockResolvedValue({ items: [{ id: "p1", name: "Acquisition", created_by: "operator", created_at: program.created_at, groups: 1 }] });
    api.program.mockResolvedValue(program);
    page(["discovery:read", "certs:read", "certs:issue"]);
    await userEvent.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    expect(await screen.findByText(/2 certificates of this authority were found at no site/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Approve beta: Issuing CA" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save signed evidence" })).toBeNull();
    expect(api.decide).not.toHaveBeenCalled();
  });

  it("does not request discovery summaries without discovery access", async () => {
    page(["certs:read", "audit:read", "certs:issue"]);
    expect(await screen.findByText(/discovery:read/)).toBeVisible();
    expect(api.forests).not.toHaveBeenCalled();
    expect(api.programs).not.toHaveBeenCalled();
  });

  it("keeps summaries and schedule access without fetching program details or issuers when certificate access is missing", async () => {
    migration();
    page(["discovery:read", "discovery:write", "certs:issue", "audit:read", "issuers:read"]);
    expect(await screen.findByText("Acquisition")).toBeVisible();
    expect(screen.getByText("Planned by operator.")).toBeVisible();
    expect(screen.getByText(/certs:read/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Read beta now" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open Acquisition" })).toBeNull();
    expect(screen.queryByRole("form", { name: "Plan a migration" })).toBeNull();
    expect(api.program).not.toHaveBeenCalled();
    expect(api.save).not.toHaveBeenCalled();
    expect(api.preview).not.toHaveBeenCalled();
    expect(api.retirement).not.toHaveBeenCalled();
    expect(api.evidence).not.toHaveBeenCalled();
    expect(catalog.caAuthorities).not.toHaveBeenCalled();
  });

  it("requires issuer list access for the plan form even when a reader can remove programs", async () => {
    migration();
    page(["discovery:read", "discovery:write", "certs:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    expect(await screen.findByRole("button", { name: "Remove Acquisition" })).toBeVisible();
    expect(screen.getByText(/issuers:read/)).toBeVisible();
    expect(screen.queryByRole("form", { name: "Plan a migration" })).toBeNull();
    expect(catalog.caAuthorities).not.toHaveBeenCalled();
  });

  it("allows an authorized planner to load issuer choices for the new program form", async () => {
    migration();
    page(["discovery:read", "discovery:write", "certs:read", "issuers:read"]);
    expect(await screen.findByRole("form", { name: "Plan a migration" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Save plan" })).toBeVisible();
    expect(catalog.caAuthorities).toHaveBeenCalledOnce();
  });

  it("allows a reader to preview and view retirement but not to act on a generic review right", async () => {
    migration();
    page(["discovery:read", "certs:read", "approvals:review"]);
    await userEvent.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    await userEvent.click(await screen.findByRole("button", { name: "Preview" }));
    expect(api.preview).toHaveBeenCalledExactlyOnceWith("p1");
    await userEvent.click(screen.getByRole("button", { name: "Retiring the old authorities" }));
    expect(await screen.findByText("web02")).toBeVisible();
    for (const right of [/discovery:write/, /audit:read/, /certs:issue/]) expect(screen.getByText(right)).toBeVisible();
    for (const name of ["Start wave 1", "Approve beta: Issuing CA", "Refuse beta: Issuing CA", "Leave it", "Save signed evidence", "Remove Acquisition"]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
    expect(screen.queryByRole("button", { name: /^Retire / })).toBeNull();
    expect(api.accept).not.toHaveBeenCalled();
    expect(api.decide).not.toHaveBeenCalled();
    expect(api.retire).not.toHaveBeenCalled();
    expect(api.evidence).not.toHaveBeenCalled();
  });

  it("asks the reader to check issuance times when a certificate first appears after retirement", async () => {
    migration(2);
    page(["discovery:read", "certs:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retiring the old authorities" }));
    expect(await screen.findByText("Check when the CA issued the certificates first seen since retirement (2).")).toBeVisible();
    expect(screen.queryByText(/were issued after this authority was retired/i)).toBeNull();
  });

  it("discards the old preview and skips its follow-up request if read access is removed", async () => {
    migration();
    let finish!: () => void;
    api.preview.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = () => resolve({ windows: program.windows, groups: [] });
        }),
    );
    const view = page(["discovery:read", "certs:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    await userEvent.click(await screen.findByRole("button", { name: "Preview" }));
    expect(api.preview).toHaveBeenCalledOnce();
    view.rerender(pageTree(["discovery:read"]));
    expect(await screen.findByText("Acquisition")).toBeVisible();
    await act(async () => finish());
    expect(screen.queryByText(/web01/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Preview" })).toBeNull();
    expect(api.program).toHaveBeenCalledOnce();
  });

  it.each([false, true])("allows only issuers to continue or roll back a move (issuer %s)", async (issuer) => {
    migration();
    const group = program.groups[0];
    const moving = { ...program, groups: [{ ...group, state: "needs_attention", moved: group.to_move, to_move: [] }] };
    api.program.mockResolvedValue(moving);
    api.continue.mockResolvedValue(moving);
    api.rollback.mockResolvedValue(moving);
    page(["discovery:read", "certs:read", ...(issuer ? ["certs:issue"] : [])]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    expect(await screen.findByText(/2 certificates of this authority/)).toBeVisible();
    const proceed = { name: "Continue beta: Issuing CA" };
    const rollback = { name: "Take back beta: Issuing CA" };
    if (!issuer) {
      expect(screen.queryByRole("button", proceed)).toBeNull();
      expect(screen.queryByRole("button", rollback)).toBeNull();
      expect(api.continue).not.toHaveBeenCalled();
      expect(api.rollback).not.toHaveBeenCalled();
      return;
    }
    await user.click(screen.getByRole("button", proceed));
    expect(api.continue).toHaveBeenCalledExactlyOnceWith("p1", "g1");
    await user.type(screen.getByLabelText("Reason for beta: Issuing CA"), "restore");
    await user.click(screen.getByRole("button", rollback));
    expect(api.rollback).toHaveBeenCalledExactlyOnceWith("p1", "g1", "restore");
  });

  it("restricts exceptions to the approver named for that authority", async () => {
    migration();
    session.user.subject = "another-issuer";
    page(["discovery:read", "certs:read", "certs:issue"]);
    await userEvent.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retiring the old authorities" }));
    expect(await screen.findByText("web02")).toBeVisible();
    expect(screen.getByText(/Only bert/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Leave it" })).toBeNull();
    expect(screen.getByRole("button", { name: "Start wave 1" })).toBeVisible();
    expect(screen.getByRole("button", { name: /^Retire / })).toBeVisible();
    expect(api.accept).not.toHaveBeenCalled();
  });

  it("lets the named certificate issuer accept an exception and request signed evidence with audit access", async () => {
    migration();
    api.evidence.mockRejectedValue(new Error("Evidence service unavailable"));
    page(["discovery:read", "certs:read", "certs:issue", "audit:read"]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    await user.click(await screen.findByRole("button", { name: "Save signed evidence" }));
    expect(api.evidence).toHaveBeenCalledExactlyOnceWith("p1");
    expect(await screen.findByText("Evidence service unavailable")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Retiring the old authorities" }));
    await user.type(await screen.findByLabelText("Why web02 stays at the old authority"), "migration pending");
    await user.click(screen.getByRole("button", { name: "Leave it" }));
    expect(api.accept).toHaveBeenCalledExactlyOnceWith("p1", "f1", unknown.ca_configs[0], "0002", "migration pending");
  });

  it("explains a role refusal from the server", async () => {
    api.forests.mockRejectedValue(new Error(JSON.stringify({ detail: "Your role cannot view discovery findings." })));
    api.programs.mockReturnValue(new Promise(() => {}));
    page();
    expect(await screen.findByText("Your role cannot view discovery findings.")).toBeVisible();
  });

  it("shows an unreachable forest as unknown since a time, with the reason and no count", async () => {
    api.forests.mockResolvedValue({ items: [unknown] });
    api.programs.mockResolvedValue({ items: [] });
    page();
    expect(await screen.findByText(/Unknown since/)).toHaveTextContent("The forest's relay is not connected.");
    expect(screen.getByText(/How many certificates it has is not known yet/)).toBeVisible();
  });

  it("approves exactly what the approver was shown", async () => {
    api.forests.mockResolvedValue({ items: [unknown] });
    api.programs.mockResolvedValue({
      items: [
        {
          id: "p1",
          name: "Acquisition",
          created_by: "operator",
          created_at: program.created_at,
          groups: 1,
        },
      ],
    });
    api.program.mockResolvedValue(program);
    api.decide.mockResolvedValue(program);
    page();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    expect(await screen.findByText(/2 certificates of this authority were found at no site/)).toBeVisible();
    await user.type(screen.getByLabelText("Reason for beta: Issuing CA"), "checked");
    await user.click(screen.getByRole("button", { name: "Approve beta: Issuing CA" }));
    expect(api.decide).toHaveBeenCalledWith("p1", "g1", true, "checked", "sha256:abc");
  });
});
