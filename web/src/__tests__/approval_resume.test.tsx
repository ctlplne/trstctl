import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { MDMCheckInDialog } from "@/components/MDMCheckInActions";
import type { MDMCheckInApproval, PendingApprovalRequest } from "@/lib/api-types.gen";
import { ADCSDecisionDialog } from "@/pages/cahierarchy/ADCSDecisionPanel";
import { SSHKRLAdoptionPanel } from "@/pages/ssh/SSHKRLAdoptionPanel";

// A request that waits for a second person survives a reload: a panel that
// renders fresh finds the person's own open request on the server and goes on.

const { mocks } = vi.hoisted(() => ({
  mocks: {
    executeADCSDecision: vi.fn(),
    requestADCSDecisionApproval: vi.fn(),
    executeMDMCheckIn: vi.fn(),
    requestMDMCheckInApproval: vi.fn(),
    adoptSSHKRL: vi.fn(),
    listSSHKRLAdoptions: vi.fn(),
  },
}));

vi.mock("@/components/rbac", () => ({ useCan: () => true }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: { subject: "me@example.test", tenant_id: "t1", permissions: [] } }) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));

const digest = "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81";

function open(patch: Partial<PendingApprovalRequest>): PendingApprovalRequest {
  return {
    id: "ap-1",
    action: "approve",
    approval_count: 1,
    created_at: "2026-12-23T08:00:00Z",
    evidence_refs: [],
    expires_at: "2099-01-01T00:00:00Z",
    intent_digest: "sha256:aa",
    reason: "reviewed with the owner",
    requester: "me@example.test",
    required_approvals: 1,
    resource_id: "r",
    resource_kind: "adcs_request",
    resource_name: "n",
    status: "approved",
    target_version: "1",
    ...patch,
  } as PendingApprovalRequest;
}

function serveQueue(items: PendingApprovalRequest[]) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const status = new URL(url, "http://x").searchParams.get("status");
      return new Response(JSON.stringify({ items: items.filter((item) => item.status === status) }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }),
  );
}

beforeEach(() => {
  for (const mock of Object.values(mocks)) mock.mockReset();
  window.sessionStorage.clear();
});
afterEach(() => vi.unstubAllGlobals());

function AdcsHost() {
  const [asked, setAsked] = useState<Parameters<typeof ADCSDecisionDialog>[0]["asked"]>(null);
  return (
    <MemoryRouter>
      <ADCSDecisionDialog
        target={{
          authorityID: "corp-adcs",
          authorityName: "Corp AD CS",
          caConfig: "CORP-DC01\\Corp CA",
          request: { request_id: 4101, held_issuance: false } as never,
        }}
        asked={asked}
        onAsked={setAsked}
        onClose={() => {}}
        onDone={() => {}}
      />
    </MemoryRouter>
  );
}

describe("a request that waits survives a reload", () => {
  it("finds the open Windows CA decision and runs it once approved", async () => {
    const user = userEvent.setup();
    serveQueue([
      open({ evidence_refs: ["adcs-request:corp-adcs:4101"], action: "deny" }),
      open({ id: "other", requester: "someone@example.test", evidence_refs: ["adcs-request:corp-adcs:4101"] }),
    ]);
    mocks.executeADCSDecision.mockResolvedValue({ id: "d1" });
    render(<AdcsHost />);
    expect(await screen.findByText("Approved. You can run it now.", { exact: false })).toBeInTheDocument();
    expect(screen.getByText(/It can be decided until/)).toBeInTheDocument();
    expect(screen.getByText(/This is your open request from earlier/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Deny request 4101 at the CA" }));
    await waitFor(() =>
      expect(mocks.executeADCSDecision).toHaveBeenCalledWith(
        "corp-adcs",
        4101,
        { approval_request_id: "ap-1", approval_intent_digest: "sha256:aa" },
        expect.any(String),
      ),
    );
    expect(mocks.requestADCSDecisionApproval).not.toHaveBeenCalled();
  });

  function MdmHost() {
    const [asked, setAsked] = useState<MDMCheckInApproval | null>(null);
    return (
      <MemoryRouter>
        <MDMCheckInDialog
          target={{ mdm: "intune", deviceId: "dev-7", deviceName: "laptop-7" }}
          asked={asked}
          onAsked={setAsked}
          onClose={() => {}}
          onDone={() => {}}
        />
      </MemoryRouter>
    );
  }

  it("finds the open MDM check-in and runs it once approved", async () => {
    const user = userEvent.setup();
    serveQueue([
      open({
        id: "ap-7",
        intent_digest: "sha256:bb",
        resource_kind: "mdm_device",
        action: "check_in",
        evidence_refs: ["mdm-device:intune:dev-7"],
        reason: "profile renewed",
      }),
    ]);
    mocks.executeMDMCheckIn.mockResolvedValue({ id: "c1" });
    render(<MdmHost />);
    await user.click(await screen.findByRole("button", { name: "Check in laptop-7 now" }));
    await waitFor(() =>
      expect(mocks.executeMDMCheckIn).toHaveBeenCalledWith(
        "intune",
        "dev-7",
        { approval_request_id: "ap-7", approval_intent_digest: "sha256:bb" },
        expect.any(String),
      ),
    );
    expect(mocks.requestMDMCheckInApproval).not.toHaveBeenCalled();
  });

  it("without the right to read the queue, prefills the reason and says asking again continues", async () => {
    window.sessionStorage.setItem("trstctl:mdm-check-in-reason:intune:dev-7", "profile renewed");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("{}", { status: 403 })),
    );
    render(<MdmHost />);
    expect(await screen.findByText(/Ask again with the same reason to continue a request that you already made/)).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: /Reason for the reviewer/ })).toHaveValue("profile renewed");
  });

  it("finds the open adoption request when the same file is chosen and sends it with the approval", async () => {
    const user = userEvent.setup();
    serveQueue([open({ id: "ap-9", resource_kind: "ssh_krl_adoption", action: "adopt", resource_id: `ssh-krl-adoption:${digest}`, evidence_refs: [digest] })]);
    mocks.listSSHKRLAdoptions.mockResolvedValue({ items: [], reset_keys_configured: true });
    mocks.adoptSSHKRL.mockResolvedValue({
      status: "adopted",
      carried: { serial_ranges: 0, key_ids: 0, keys: 0, key_hashes: 0, scoped_to_ca: 0 },
      krl: { krl_version: 3 },
      already_carried: false,
      sole_operator: false,
    });
    render(
      <MemoryRouter>
        <SSHKRLAdoptionPanel />
      </MemoryRouter>,
    );
    expect(await screen.findByText(new RegExp(`open request to adopt a list with SHA-256 ${digest}`))).toBeInTheDocument();
    const file = new File([new Uint8Array([1, 2, 3])], "old.krl");
    Object.defineProperty(file, "arrayBuffer", { value: async () => new Uint8Array([1, 2, 3]).buffer });
    await user.upload(screen.getByLabelText(/Revocation list file/), file);
    const again = await screen.findByRole("button", { name: "Send the list again" });
    expect(screen.getByText(/Approved\. You can run it now\./)).toBeInTheDocument();
    await user.click(again);
    await waitFor(() => expect(mocks.adoptSSHKRL).toHaveBeenCalledWith(expect.any(File), { approvalRequestID: "ap-9" }, expect.any(String)));
    expect(await screen.findByText("The list is adopted.")).toBeInTheDocument();
    expect(within(document.body).queryByRole("dialog")).not.toBeInTheDocument();
  });
});
