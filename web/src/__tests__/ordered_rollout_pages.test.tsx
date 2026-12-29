import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { MemoryRouter, Route, Routes } from "react-router-dom";

import { IntlProvider } from "@/i18n/I18nProvider";
import { api, ApiError } from "@/lib/api";
import { orderedRolloutsApi } from "@/lib/orderedRolloutsApi";
import { AppQueryProvider } from "@/lib/query";
import { KeepSiteRenewed } from "@/pages/ordered/KeepSiteRenewed";
import { OrderedRolloutPage } from "@/pages/ordered/OrderedRolloutPage";
import { keepDraft } from "@/pages/ordered/rolloutDraft";

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: { tenant_id: "t", subject: "ada", permissions: ["*"] } }) }));

const agent = (id: string, name: string, roles: string[], kinds: string[]) => ({
  id,
  name,
  roles,
  presence: { online: true, state: "online" },
  reported_capabilities: kinds.map((kind) => ({ kind, enabled: true, connectors: [], missing_flags: [] })),
});
const all = ["rollout.offer", "rollout.step", "rollout.observe", "endpoint.renew"];
const targets = [
  {
    id: "fw",
    name: "edge firewall",
    connector: "paloalto",
    enabled: true,
    config: { endpoint: "https://fw.example.test", inspection_rule: "inbound-web", required_agent_id: "relay" },
  },
  {
    id: "web",
    name: "shop nginx",
    connector: "nginx",
    enabled: true,
    config: { executor: "agent", required_agent_id: "host", verify_address: "shop.example.test:443" },
  },
];

function mockInventory(relayKinds: string[] = all) {
  vi.spyOn(api, "owners").mockResolvedValue([]);
  vi.spyOn(api, "connectorTargets").mockResolvedValue({ items: targets } as never);
  vi.spyOn(api, "agents").mockResolvedValue([agent("relay", "edge-relay", ["network"], relayKinds), agent("host", "web-1", ["host"], all)] as never);
  vi.spyOn(api, "identities").mockResolvedValue([
    { id: "shop", kind: "x509_certificate", name: "shop.example.test", status: "deployed", attributes: { deployment_target_id: "web" } },
  ] as never);
  // The control plane refuses a page of more than 100.
  vi.spyOn(api, "certificatePage").mockImplementation(async (options) => {
    expect(options?.limit).toBeLessThanOrEqual(100);
    return {
      items: [{ id: "c1", status: "active", identity_ids: ["shop"], fingerprint: "aa", sans: ["shop.example.test"], not_after: "2027-03-01T00:00:00Z" }],
    } as never;
  });
  vi.spyOn(api, "discoveryFindings").mockImplementation(
    async (options) =>
      ({
        items:
          options?.kind === "tls_inspection_certificate"
            ? [
                {
                  ref: "panos://1/vsys1/inbound-web/by-hand",
                  fingerprint: "aa",
                  last_seen_at: "2026-12-28T00:00:00Z",
                  metadata: {
                    firewall: "fw-1",
                    serial: "1",
                    version: "11.1.4",
                    vsys: "vsys1",
                    rule: "inbound-web",
                    object: "by-hand",
                    servers: ["web-1"],
                    findings: [],
                  },
                },
              ]
            : [],
      }) as never,
  );
}

const at = (path: string) =>
  render(
    <IntlProvider>
      <AppQueryProvider>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/ordered-rollouts/new" element={<KeepSiteRenewed />} />
            <Route path="/ordered-rollouts/:id" element={<OrderedRolloutPage />} />
          </Routes>
        </MemoryRouter>
      </AppQueryProvider>
    </IntlProvider>,
  );

beforeEach(() => {
  vi.restoreAllMocks();
  keepDraft("", null);
});

describe("keep an inspected site renewed", () => {
  it("goes from the firewall to the request with the keyboard alone, and sends the order that was chosen", async () => {
    mockInventory();
    vi.spyOn(orderedRolloutsApi, "preview").mockResolvedValue({
      order: {},
      statement: ["A copy of the private key goes to edge firewall."],
      host_permissions: [{ destination_id: "fw", agent: "edge-relay", device: "fw.example.test:443" }],
    });
    const create = vi
      .spyOn(orderedRolloutsApi, "create")
      .mockRejectedValueOnce(new ApiError(403, JSON.stringify({ approval_request_id: "11111111-1111-4111-8111-111111111111", approval_status: "pending" })))
      .mockResolvedValue({ id: "r1" } as never);
    vi.spyOn(orderedRolloutsApi, "get").mockReturnValue(new Promise(() => {}));
    const user = userEvent.setup();
    const { container } = at("/ordered-rollouts/new");

    const tabTo = async (element: HTMLElement) => {
      for (let i = 0; i < 80 && document.activeElement !== element; i++) await user.tab();
      expect(element).toHaveFocus();
    };
    const press = async (name: RegExp | string) => {
      await tabTo(await screen.findByRole("button", { name }));
      await user.keyboard("{Enter}");
    };

    await tabTo(await screen.findByRole("checkbox", { name: /Use rule inbound-web/ }));
    await user.keyboard(" ");
    expect(screen.getByRole("cell", { name: "web-1" })).toBeInTheDocument();
    await press(/Next: Site/);
    expect(screen.getByRole("heading", { name: "Step 2 of 6: Site" })).toHaveFocus();
    await tabTo(screen.getByRole("radio", { name: /shop\.example\.test/ }));
    await user.keyboard(" ");
    expect(screen.getByText(/made at shop nginx by agent web-1/)).toBeInTheDocument();
    await press(/Next: Servers/);
    await press(/Next: Key copies/);
    expect(screen.getByText("sudo trstctl-agent key-copy pin")).toBeInTheDocument();
    await tabTo(screen.getByRole("textbox", { name: /Paste the receiver key of agent edge-relay/ }));
    await user.keyboard(`sha256:${"b".repeat(64)}`);
    expect(
      await screen.findByText(
        `sudo /usr/lib/trstctl-agent/allow-service key-copy edge-relay shop.example.test sha256:${"b".repeat(64)} --device fw.example.test:443`,
      ),
    ).toBeInTheDocument();
    await press(/Next: Check and timing/);
    await press(/Next: Review and request/);
    expect(await screen.findByText("A copy of the private key goes to edge firewall.")).toBeInTheDocument();
    expect(await axe(container)).toMatchObject({ violations: [] });
    await press("Request this order");
    expect(await screen.findByRole("link", { name: "Open the approval request" })).toBeInTheDocument();
    await press("Send again after approval");
    await waitFor(() => expect(create).toHaveBeenCalledTimes(2));
    expect(create.mock.calls[1][1]).toBe(create.mock.calls[0][1]);
    expect(create.mock.calls[1][0]).toMatchObject({
      identity_id: "shop",
      stages: [
        { mode: "beside", destinations: [{ target_id: "fw", copy_key: true }] },
        { mode: "serve", destinations: [{ target_id: "web" }] },
      ],
      overlap_hours: 24,
      observe: { agent_id: "host", address: "shop.example.test:443", server_name: "shop.example.test" },
    });
  });

  it("says that an agent is too old and does not let the order be requested", async () => {
    mockInventory(["connector.deploy"]);
    const user = userEvent.setup();
    at("/ordered-rollouts/new");
    await user.click(await screen.findByRole("checkbox", { name: /Use rule inbound-web/ }));
    expect(screen.getByText(/edge-relay is too old/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "6. Review and request" }));
    expect(screen.getByRole("button", { name: "Request this order" })).toBeDisabled();
  });
});

describe("the page of an ordered rollout", () => {
  const rollout = {
    id: "r1",
    identity_id: "shop",
    name: "shop behind the firewall",
    status: "active",
    revision: 1,
    open_run_id: "run",
    order: {
      id: "r1",
      identity_id: "shop",
      key_home: "web",
      overlap: 86_400_000_000_000,
      compromise_overlap: 300_000_000_000,
      stages: [
        { mode: "beside", destinations: [{ target_id: "fw", target_name: "edge firewall", agent_id: "relay", copy: true }] },
        { mode: "serve", destinations: [{ target_id: "web", target_name: "shop nginx", agent_id: "host" }] },
      ],
    },
  };
  const run = {
    id: "run",
    rollout_id: "r1",
    identity_id: "shop",
    sequence: 7,
    step: "add",
    status: "stopped",
    why: "edge firewall (add): the commit failed",
    next: "correct it and retry, or take the run back",
    started_at: "2026-12-28T00:00:00Z",
    changed_at: "2026-12-28T00:01:00Z",
    destinations: [{ target_id: "fw", name: "edge firewall", mode: "beside", phase: "add", state: "stopped" }],
    units: [{ destination_id: "fw", unit_id: "0071", name: "fw-1", state: "failed", why: "The commit failed." }],
    key_copies: [],
    old_fingerprint: "aa",
    traffic: "Traffic keeps working.",
    waiting: [
      {
        destination_id: "fw",
        name: "edge firewall",
        agent: "edge-relay",
        since: "2026-12-28T00:00:00Z",
        why: "agent edge-relay has not taken the job",
        look_at: "is it running",
      },
    ],
  };

  it("starts a stopped run with whether traffic works and tells what an act does before it does it", async () => {
    mockInventory();
    vi.spyOn(orderedRolloutsApi, "get").mockResolvedValue(rollout as never);
    vi.spyOn(orderedRolloutsApi, "runs").mockResolvedValue({ items: [run] } as never);
    const act = vi.spyOn(orderedRolloutsApi, "act").mockResolvedValue(run as never);
    const user = userEvent.setup();
    const { container } = at("/ordered-rollouts/r1");

    const first = await screen.findByText("Traffic keeps working.");
    expect(first.compareDocumentPosition(screen.getByRole("heading", { name: "The order" }))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(screen.getByText("Look at this: is it running")).toBeInTheDocument();
    expect(await axe(container)).toMatchObject({ violations: [] });
    await user.click(screen.getByRole("button", { name: "Take back" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Automatic renewal of this certificate waits/)).toBeInTheDocument();
    expect(act).not.toHaveBeenCalled();
    await user.type(within(dialog).getByRole("textbox"), "wrong rule");
    await user.click(within(dialog).getByRole("button", { name: "Take back" }));
    await waitFor(() => expect(act).toHaveBeenCalledWith("run", "take-back", { sequence: 7, reason: "wrong rule" }, expect.any(String)));
  });
});
