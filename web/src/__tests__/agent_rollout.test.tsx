import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor, act } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Agents } from "@/pages/Agents";
import { ToastProvider } from "@/components/ToastProvider";
import { MemoryRouter } from "react-router-dom";
import { AgentRollout } from "@/pages/AgentRollout";
import type { RolloutAgent, RolloutSnapshot } from "@/pages/agentRolloutReview";

const { apiMock, auth } = vi.hoisted(() => ({
  apiMock: {
    agents: vi.fn(),
    agentJobPosture: vi.fn(),
    agentUpgradeCampaign: vi.fn(),
    openAgentUpgradeCampaign: vi.fn(),
    pauseAgentUpgradeCampaign: vi.fn(),
    resumeAgentUpgradeCampaign: vi.fn(),
    cancelAgentUpgradeCampaign: vi.fn(),
    assignAgentUpgradeRing: vi.fn(),
    autoAssignAgentUpgradeRings: vi.fn(),
  },
  auth: { user: { tenant_id: "tenant", subject: "operator", permissions: ["agents:read"] }, loading: false, preview: false },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: apiMock }));
const fleet = { unassigned: 4, canary: 1, early: 1, broad: 1 };
const running: RolloutSnapshot = {
  id: "first",
  active: true,
  status: "running",
  current_ring: "early",
  halted_at_ring: "canary",
  dispatch_round: 3,
  dispatched_ring: "early",
  target_version: "v2",
  observe_only: false,
  soak_seconds: 25,
  functional_checks: { passed: 2, pending: 1, failed: 0 },
  review_revision: "a".repeat(64),
  rings: fleet,
  versions: { v1: 4 },
  guidance: "",
};
const paused: RolloutSnapshot = { ...running, status: "paused", review_revision: "b".repeat(64) };
const stopped: RolloutSnapshot = { active: false, rings: fleet, versions: {}, guidance: "" };
const member = { id: "member1", name: "gateway-1", status: "active", upgrade_ring: "" } as RolloutAgent;
const reload = vi.fn();
const view = (snapshot = running, agents = [member]) => <AgentRollout campaign={snapshot} agents={agents} reload={reload} />;
const buttons = (name: string) => screen.getByRole("button", { name });
const hidden = (name: string) => expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
const confirm = "Confirm rollout change";
const pause = "Review pause",
  resume = "Review resume",
  open = "Start a rollout";
describe("operator rollout controls", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    auth.user = { tenant_id: "tenant", subject: "operator", permissions: ["agents:read", "agents:write", "agents:relay.grant"] };
    auth.loading = false;
    auth.preview = false;
    apiMock.agentUpgradeCampaign.mockResolvedValue(running);
    apiMock.agents.mockResolvedValue([member]);
  });
  it("explains a rollout to a reader without mutation controls", () => {
    auth.user.permissions = ["agents:read"];
    render(view());
    expect(screen.getByText(/Signed builds/)).toBeInTheDocument();
    expect(screen.getByText(/2 passed.*1 pending.*0 failed/)).toBeInTheDocument();
    hidden(pause);
    hidden(resume);
    hidden(open);
  });
  it.each(["missing grant", "preview", "still loading", "missing tenant"])("hides guarded mutations for %s", (reason) => {
    if (reason === "missing grant") auth.user.permissions = ["agents:write", "agents:relay.grant"];
    if (reason === "preview") auth.preview = true;
    if (reason === "still loading") auth.loading = true;
    if (reason === "missing tenant") auth.user.tenant_id = "";
    render(view());
    hidden(pause);
    hidden(resume);
    hidden(open);
  });
  it("lists the machines that are behind in words, by state and a page at a time, with a link to each", async () => {
    const user = userEvent.setup();
    const machine = (i: number, state: "held" | "off") => ({
      agent_id: `agent-${state}-${i}`,
      name: `${state}-${i}`,
      ring: "broad",
      version: "v1",
      state,
      reason: "switched off or unreachable",
      self_healing: true,
    });
    const snapshot: RolloutSnapshot = {
      ...running,
      machines: { held: 1, off: 70, upgraded: 900 },
      holding: Array.from({ length: 71 }, (_, i) => machine(i, i === 0 ? "held" : "off")),
      holding_total: 71,
    };
    apiMock.agentUpgradeCampaign.mockResolvedValue({ ...snapshot, holding: [machine(50, "off")], holding_total: 71 });
    render(
      <MemoryRouter>
        <AgentRollout campaign={snapshot} agents={[member]} reload={reload} />
      </MemoryRouter>,
    );
    expect(screen.getByText("On the target release: 900")).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(51);
    expect(screen.getByRole("link", { name: "off-1" })).toHaveAttribute("href", "/agents?agent=agent-off-1");
    expect(screen.getAllByRole("cell", { name: "Broad group" })).toHaveLength(50);
    expect(screen.getByText("Showing 1 to 50 of 71")).toBeInTheDocument();
    await user.click(buttons("Next machines"));
    expect(apiMock.agentUpgradeCampaign).toHaveBeenLastCalledWith({ holding_state: "", holding_offset: 50, holding_limit: 50 });
    expect(await screen.findByText("Showing 51 to 51 of 71")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Show machines" }), "off");
    expect(apiMock.agentUpgradeCampaign).toHaveBeenLastCalledWith({ holding_state: "off", holding_offset: 0, holding_limit: 50 });
  });
  it("does not surface a control without a review revision", () => {
    render(view({ ...running, review_revision: undefined }));
    hidden(pause);
    expect(screen.getByText(/Refresh to retrieve/)).toBeInTheDocument();
  });
  it("a writer may pause only, and cancelling clears a reviewed action", async () => {
    const user = userEvent.setup();
    auth.user.permissions = ["agents:read", "agents:write"];
    const mounted = render(view());
    await user.click(buttons(pause));
    await user.click(buttons("Cancel"));
    hidden(confirm);
    expect(apiMock.pauseAgentUpgradeCampaign).not.toHaveBeenCalled();
    mounted.rerender(view(paused));
    hidden(resume);
    mounted.rerender(view(stopped));
    hidden(open);
    hidden("Assign a ring");
  });
  it.each(["operator", "tenant", "grant", "campaign", "state", "ring"])("invalidates the draft on a changed %s", async (reason) => {
    const user = userEvent.setup(),
      mounted = render(view());
    await user.click(buttons(pause));
    expect(buttons(confirm)).toBeInTheDocument();
    const next = { ...running };
    if (reason === "operator") auth.user.subject = "next";
    if (reason === "tenant") auth.user.tenant_id = "next";
    if (reason === "grant") auth.user.permissions = ["agents:read"];
    if (reason === "campaign") next.id = "other";
    if (reason === "ring") next.current_ring = "broad";
    if (reason === "state") next.status = "paused";
    mounted.rerender(view(next));
    hidden(confirm);
    expect(apiMock.pauseAgentUpgradeCampaign).not.toHaveBeenCalled();
  });
  it("rechecks the decision before writing and records no command on a changed ring", async () => {
    const user = userEvent.setup();
    apiMock.agentUpgradeCampaign.mockResolvedValue({ ...running, current_ring: "broad" });
    render(view());
    await user.click(buttons(pause));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("alert")).toHaveTextContent(/changed/);
    expect(apiMock.pauseAgentUpgradeCampaign).not.toHaveBeenCalled();
  });
  it("sends the exact revision, key and operator then checks the server again", async () => {
    const user = userEvent.setup();
    apiMock.pauseAgentUpgradeCampaign.mockResolvedValue(paused);
    apiMock.agentUpgradeCampaign.mockResolvedValueOnce(running).mockResolvedValueOnce(paused);
    render(view());
    await user.click(buttons(pause));
    await user.click(buttons(confirm));
    await waitFor(() => expect(reload).toHaveBeenCalledOnce());
    expect(apiMock.pauseAgentUpgradeCampaign).toHaveBeenCalledExactlyOnceWith(running.review_revision, expect.any(String), auth.user, expect.any(AbortSignal));
    expect(apiMock.agentUpgradeCampaign).toHaveBeenCalledTimes(2);
    expect(await screen.findByRole("status")).toHaveTextContent(/verified/);
  });
  it("checks a pending pause without claiming that the first group already ran", async () => {
    const user = userEvent.setup();
    const opening: RolloutSnapshot = { ...running, status: "pending", current_ring: "", dispatch_round: 0, dispatched_ring: "" };
    const beforeFirstRing: RolloutSnapshot = { ...opening, status: "paused", review_revision: "f".repeat(64) };
    apiMock.pauseAgentUpgradeCampaign.mockResolvedValue(beforeFirstRing);
    apiMock.agentUpgradeCampaign.mockResolvedValueOnce(opening).mockResolvedValueOnce(beforeFirstRing);
    render(view(opening));
    await user.click(buttons(pause));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("status")).toHaveTextContent(/verified/);
    expect(apiMock.agentUpgradeCampaign).toHaveBeenCalledTimes(2);
  });
  it("never marks a different campaign as resumed", async () => {
    const user = userEvent.setup();
    apiMock.resumeAgentUpgradeCampaign.mockResolvedValue(running);
    apiMock.agentUpgradeCampaign.mockResolvedValueOnce(paused).mockResolvedValueOnce({ ...running, id: "other" });
    render(view(paused));
    await user.click(buttons(resume));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/);
    expect(apiMock.resumeAgentUpgradeCampaign).toHaveBeenCalledOnce();
  });
  it("blocks duplicate clicks and aborts a pending write on role change", async () => {
    const user = userEvent.setup();
    let finish: (receipt: RolloutSnapshot) => void = () => undefined;
    apiMock.pauseAgentUpgradeCampaign.mockImplementation(() => new Promise((res) => (finish = res)));
    const mounted = render(view());
    await user.click(buttons(pause));
    await user.dblClick(buttons(confirm));
    await waitFor(() => expect(apiMock.pauseAgentUpgradeCampaign).toHaveBeenCalledOnce());
    const signal = apiMock.pauseAgentUpgradeCampaign.mock.calls[0][3] as AbortSignal;
    auth.user.permissions = ["agents:read"];
    mounted.rerender(view());
    expect(signal.aborted).toBe(true);
    await act(async () => finish(paused));
    expect(reload).not.toHaveBeenCalled();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
  it("requires a review of observation mode and verifies the exact target", async () => {
    const user = userEvent.setup();
    const observation = { ...running, status: "pending", target_version: "2.0.0", observe_only: true, soak_seconds: 0 };
    apiMock.agentUpgradeCampaign.mockResolvedValueOnce(stopped).mockResolvedValueOnce(observation);
    apiMock.openAgentUpgradeCampaign.mockResolvedValue(observation);
    render(view(stopped));
    await user.click(buttons(open));
    await user.type(screen.getByLabelText("Target agent version"), "2.0.0");
    await user.click(buttons("Review rollout"));
    expect(apiMock.openAgentUpgradeCampaign).not.toHaveBeenCalled();
    expect(screen.getByText(/No builds are dispatched/)).toBeInTheDocument();
    await user.click(buttons(confirm));
    await waitFor(() => expect(reload).toHaveBeenCalledOnce());
    expect(apiMock.openAgentUpgradeCampaign).toHaveBeenCalledExactlyOnceWith(
      { target_version: "2.0.0", soak_seconds: 0 },
      expect.any(String),
      auth.user,
      expect.any(AbortSignal),
    );
  });
  it("assignment requires the exact agent name, id and returned ring", async () => {
    const user = userEvent.setup();
    apiMock.agentUpgradeCampaign.mockResolvedValue(stopped);
    apiMock.assignAgentUpgradeRing.mockResolvedValue({ agent_id: member.id, ring: "early" });
    apiMock.agents.mockResolvedValueOnce([member]).mockResolvedValueOnce([{ ...member, upgrade_ring: "broad" }]);
    render(view(stopped));
    await user.click(buttons("Assign a ring"));
    await user.selectOptions(screen.getByLabelText("Agent identity"), member.id);
    await user.selectOptions(screen.getByLabelText("New rollout ring"), "early");
    await user.click(buttons("Review assignment"));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/);
    expect(apiMock.agents).toHaveBeenNthCalledWith(2, member.name);
  });
  it("a changed agent ring invalidates the draft before a command is sent", async () => {
    const user = userEvent.setup();
    apiMock.agentUpgradeCampaign.mockResolvedValue(stopped);
    apiMock.agents.mockResolvedValue([{ ...member, upgrade_ring: "early" }]);
    render(view(stopped));
    await user.click(buttons("Assign a ring"));
    await user.selectOptions(screen.getByLabelText("Agent identity"), member.id);
    await user.selectOptions(screen.getByLabelText("New rollout ring"), "early");
    await user.click(buttons("Review assignment"));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("alert")).toHaveTextContent(/changed/);
    expect(apiMock.assignAgentUpgradeRing).not.toHaveBeenCalled();
  });

  it.each([false, true])("campaign reads stay independent when access:read is %s", async (canReadQueue) => {
    const user = userEvent.setup();
    auth.user.permissions = ["agents:read", "agents:write", ...(canReadQueue ? ["access:read"] : [])];
    apiMock.agents.mockResolvedValue([]);
    apiMock.agentJobPosture.mockRejectedValue(new Error("job ledger unavailable"));
    render(
      <MemoryRouter>
        <ToastProvider>
          <Agents />
        </ToastProvider>
      </MemoryRouter>,
    );
    await user.click(await screen.findByText("Versions, queues, and diagnostics"));
    expect(await screen.findByRole("button", { name: pause })).toBeInTheDocument();
    expect(apiMock.agentJobPosture).toHaveBeenCalledTimes(canReadQueue ? 1 : 0);
    expect(screen.getByText(/Job queue evidence is unavailable/)).toBeInTheDocument();
    expect(screen.queryByText(/Receipts: 0/)).not.toBeInTheDocument();
  });
  it("checks all returned canaries and recounts before reporting automatic placement", async () => {
    const user = userEvent.setup();
    apiMock.agentUpgradeCampaign.mockResolvedValueOnce(stopped).mockResolvedValueOnce({ ...stopped, rings: { canary: 2, early: 2, broad: 3 } });
    apiMock.autoAssignAgentUpgradeRings.mockResolvedValue({
      assigned: 4,
      early_count: 1,
      broad_count: 2,
      canary: [{ agent_id: member.id, name: member.name }],
    });
    apiMock.agents.mockResolvedValue([{ ...member, upgrade_ring: "canary" }]);
    render(view(stopped));
    await user.click(buttons("Assign unassigned agents"));
    await user.click(buttons("Review assignment"));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("status")).toHaveTextContent(/verified/);
    expect(apiMock.agents).toHaveBeenCalledWith(member.name);
  });
  it("blocks dispatch until a build is complete, then sends exactly the reviewed artifact", async () => {
    const user = userEvent.setup(),
      build = { os: "linux", arch: "amd64", url: "https://example.test/agent", sha256: "a".repeat(64), signature: "b".repeat(86) + "==" };
    const newlyOpened = { ...running, status: "pending", soak_seconds: 0 };
    apiMock.agentUpgradeCampaign.mockResolvedValueOnce(stopped).mockResolvedValueOnce(newlyOpened);
    apiMock.openAgentUpgradeCampaign.mockResolvedValue(newlyOpened);
    render(view(stopped));
    await user.click(buttons(open));
    await user.type(screen.getByLabelText("Target agent version"), "v2");
    await user.selectOptions(screen.getByLabelText("Rollout mode"), "dispatch");
    await user.click(buttons("Review rollout"));
    hidden(confirm);
    for (const [label, value] of Object.entries({
      "Operating system": build.os,
      "Processor architecture": build.arch,
      "Build URL": build.url,
      "SHA-256 digest": build.sha256,
      "Publisher signature (base64)": build.signature,
    }))
      await user.type(screen.getByLabelText(label), value);
    await user.click(buttons("Review rollout"));
    expect(apiMock.openAgentUpgradeCampaign).not.toHaveBeenCalled();
    await user.click(buttons(confirm));
    expect(await screen.findByRole("status")).toHaveTextContent(/verified/);
    expect(apiMock.openAgentUpgradeCampaign).toHaveBeenCalledExactlyOnceWith(
      { target_version: "v2", soak_seconds: 0, artifacts: [build] },
      expect.any(String),
      auth.user,
      expect.any(AbortSignal),
    );
  });

  it.each(["halted", "paused"] as const)("lets an operator repair an empty ring during a %s rollout", async (status) => {
    const user = userEvent.setup();
    const snapshot = { ...paused, status };
    apiMock.agentUpgradeCampaign.mockResolvedValue(snapshot);
    apiMock.assignAgentUpgradeRing.mockResolvedValue({ agent_id: member.id, ring: "canary" });
    apiMock.agents.mockResolvedValueOnce([member]).mockResolvedValueOnce([{ ...member, upgrade_ring: "canary" }]);
    render(view(snapshot));
    hidden(open);
    await user.click(buttons("Assign a ring"));
    await user.selectOptions(screen.getByLabelText("Agent identity"), member.id);
    await user.click(buttons("Review assignment"));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("status")).toHaveTextContent(/verified/);
    expect(apiMock.resumeAgentUpgradeCampaign).not.toHaveBeenCalled();
  });
  it("explains an ambiguous outcome and never retries without a new review", async () => {
    const user = userEvent.setup();
    apiMock.pauseAgentUpgradeCampaign.mockRejectedValue(new Error("connection closed"));
    render(view());
    await user.click(buttons(pause));
    await user.click(buttons(confirm));
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/);
    hidden(confirm);
    hidden(pause);
    expect(apiMock.pauseAgentUpgradeCampaign).toHaveBeenCalledOnce();
  });
  it("offers to cancel a rollout only while no ring has been sent", () => {
    const unsent: RolloutSnapshot = { ...paused, dispatch_round: 0, dispatched_ring: "", current_ring: "" };
    render(view(unsent));
    expect(buttons("Review cancel of rollout")).toBeInTheDocument();
  });
  it("does not offer to cancel a rollout that has sent a ring", () => {
    render(view(paused));
    hidden("Review cancel of rollout");
  });
});
