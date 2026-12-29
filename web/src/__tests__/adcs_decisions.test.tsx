import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ExternalCAHeldIssuesPanel } from "@/pages/cahierarchy/CAHierarchyHeldIssuesPart";
import { api, ApiError, type ExternalCA } from "@/lib/api";

const { perms, mocks } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>(["certs:read", "certs:issue"]) },
  mocks: { listADCSDecisions: vi.fn(), requestADCSDecisionApproval: vi.fn(), executeADCSDecision: vi.fn() },
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));

const authorities = [{ id: "corp-adcs", type: "adcs", name: "Corp AD CS", status: "available" }] as unknown as ExternalCA[];

const approval = {
  issuer_id: "corp-adcs",
  ca_config: "CORP-DC01\\Corp CA",
  request_id: 4101,
  decision: "approve" as const,
  reason: "reviewed with the owner",
  approval_request_id: "ap-1",
  approval_intent_digest: "sha256:aa",
  status: "pending",
  required_approvals: 1,
  approval_count: 0,
  expires_at: "2026-12-25T08:00:00Z",
};

function renderPanel() {
  return render(
    <MemoryRouter>
      <ExternalCAHeldIssuesPanel externalCAs={authorities} />
    </MemoryRouter>,
  );
}

describe("deciding a request a Windows CA holds", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    perms.allowed = new Set(["certs:read", "certs:issue"]);
    for (const mock of Object.values(mocks)) mock.mockReset();
    vi.spyOn(api, "externalCAHeldIssues").mockResolvedValue([] as never);
    vi.spyOn(api, "adcsPendingRequests").mockResolvedValue({
      issuer_id: "corp-adcs",
      ca_config: "CORP-DC01\\Corp CA",
      read_at: "2026-12-23T08:00:00Z",
      truncated: false,
      items: [{ request_id: 4101, template: "WebServer", common_name: "web.corp.example", requester: "CORP\\alice", held_issuance: false }],
    } as never);
    mocks.listADCSDecisions.mockResolvedValue({ items: [] });
  });

  it("says when the CA was sent no decision yet", async () => {
    renderPanel();
    expect(await screen.findByText("No decision has been sent to this CA yet.")).toBeInTheDocument();
  });

  it("lists what the CA answered, and why a decision failed", async () => {
    mocks.listADCSDecisions.mockResolvedValue({
      items: [
        {
          id: "d1",
          issuer_id: "corp-adcs",
          ca_config: "c",
          request_id: 4101,
          decision: "approve",
          reason: "ok",
          approval_request_id: "ap",
          requested_by: "alice",
          status: "decided",
          disposition: "Issued",
          serial: "6dfd",
          queued_at: "2026-12-23T08:00:00Z",
        },
        {
          id: "d2",
          issuer_id: "corp-adcs",
          ca_config: "c",
          request_id: 4102,
          decision: "deny",
          reason: "no",
          approval_request_id: "ap",
          requested_by: "alice",
          status: "failed",
          failure: "The CA no longer holds the request.",
          queued_at: "2026-12-23T08:00:00Z",
        },
      ],
    });
    renderPanel();
    const table = await screen.findByRole("table", { name: "Decisions on held requests" });
    expect(within(table).getByText("Issued, serial 6dfd")).toBeInTheDocument();
    expect(within(table).getByText("The CA no longer holds the request.")).toBeInTheDocument();
  });

  it("shows an error when the decisions cannot be loaded", async () => {
    mocks.listADCSDecisions.mockRejectedValue(new ApiError(500, JSON.stringify({ status: 500, detail: "store down" })));
    renderPanel();
    expect(await screen.findByText("The decisions could not be loaded.", { selector: "p" })).toBeInTheDocument();
  });

  it("asks for approval, waits for a second person, then runs what was approved", async () => {
    const user = userEvent.setup();
    mocks.requestADCSDecisionApproval.mockResolvedValue(approval);
    mocks.executeADCSDecision.mockRejectedValueOnce(new ApiError(409, JSON.stringify({ status: 409, detail: "not approved" }))).mockResolvedValueOnce({
      id: "d9",
      issuer_id: "corp-adcs",
      ca_config: "c",
      request_id: 4101,
      decision: "approve",
      reason: "r",
      approval_request_id: "ap-1",
      requested_by: "me",
      status: "queued",
      queued_at: "2026-12-23T09:00:00Z",
    });
    renderPanel();
    await user.click(await screen.findByRole("button", { name: "Decide CA request 4101" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason for the reviewer/ }), "reviewed with the owner");
    await user.click(within(dialog).getByRole("button", { name: "Ask for approval" }));
    await waitFor(() =>
      expect(mocks.requestADCSDecisionApproval).toHaveBeenCalledWith(
        "corp-adcs",
        4101,
        { decision: "approve", reason: "reviewed with the owner" },
        expect.any(String),
      ),
    );
    expect(await within(dialog).findByText(/Waiting for an approval: 0 of 1 so far./)).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "Open approval requests" })).toHaveAttribute("href", "/approvals");
    expect(within(dialog).getByText(/You are about to approve request 4101 at Corp AD CS/)).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Approve request 4101 at the CA" }));
    expect(await within(dialog).findByText(/This is not approved yet/)).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Approve request 4101 at the CA" }));
    await waitFor(() =>
      expect(mocks.executeADCSDecision).toHaveBeenLastCalledWith(
        "corp-adcs",
        4101,
        { approval_request_id: "ap-1", approval_intent_digest: "sha256:aa" },
        expect.any(String),
      ),
    );
    expect(await screen.findByText(/The decision on request 4101 is sent to the CA relay/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("names the refusal when the approval cannot be asked for", async () => {
    const user = userEvent.setup();
    mocks.requestADCSDecisionApproval.mockRejectedValue(new ApiError(409, JSON.stringify({ status: 409, detail: "this issuer has no AD CS relay" })));
    renderPanel();
    await user.click(await screen.findByRole("button", { name: "Decide CA request 4101" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason for the reviewer/ }), "why");
    await user.click(within(dialog).getByRole("button", { name: "Ask for approval" }));
    expect(await within(dialog).findByText(/this issuer has no AD CS relay/)).toBeInTheDocument();
  });

  it("offers no decision to a person without the permission", async () => {
    perms.allowed = new Set(["certs:read"]);
    renderPanel();
    expect(await screen.findByText("Needs permission to issue certificates")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Decide CA request 4101" })).not.toBeInTheDocument();
  });
});
