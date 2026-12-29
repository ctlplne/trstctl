import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";
import type { Agent } from "@/lib/api";
import { formatSpan } from "@/i18n/format";
import { AttentionLines, ChannelProblemLines, OfflineHostLines, WarningsReminder, offlineHostsWithSites } from "@/pages/dashboard/HomeReminders";

const { apiMock } = vi.hoisted(() => ({ apiMock: { agents: vi.fn(), notificationChannels: vi.fn(), homeAttention: vi.fn() } }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { tenant_id: "t1", subject: "u1", permissions: ["*"] }, preview: false }),
}));

const hoursAgo = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();
const agent = (name: string, state: string, sites: number, extra: Partial<Agent> = {}) =>
  ({
    id: `id-${name}`,
    name,
    status: "active",
    last_seen_at: hoursAgo(3),
    presence: { state, online: state === "online", evaluated_at: new Date().toISOString() },
    sites_served: { count: sites, ...(sites ? { first_ends_at: "2030-01-05T00:00:00Z" } : {}) },
    ...extra,
  }) as unknown as Agent;

function show(node: React.ReactNode) {
  return render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <AppQueryProvider>{node}</AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
}

describe("what Home says about hosts", () => {
  beforeEach(() => {
    cleanup();
    window.localStorage.clear();
    apiMock.agents.mockReset();
    apiMock.notificationChannels.mockReset();
    apiMock.homeAttention.mockReset();
  });

  it("names only an offline host agent that serves sites", () => {
    const rows = [
      agent("web-1", "online", 5),
      agent("web-2", "stale", 14),
      agent("web-3", "stale", 0),
      agent("web-4", "offboarded", 9, { status: "offboarded" }),
      agent("web-5", "unreported", 9),
    ];
    expect(offlineHostsWithSites(rows).map((row) => row.name)).toEqual(["web-2"]);
    expect(formatSpan(3 * 3_600_000)).toBe("3 hours");
    expect(formatSpan(40 * 60_000)).toBe("40 minutes");
  });

  it("says how long, how many sites and when the first ends, and links to exactly those sites", async () => {
    apiMock.agents.mockResolvedValue([agent("web-2", "stale", 14), agent("web-3", "stale", 0)]);
    show(<OfflineHostLines />);
    const line = await screen.findByText(/web-2 has been offline for 3 hours\. It serves 14 sites, and the first ends on/);
    expect(line).toHaveTextContent("Jan 5, 2030");
    expect(screen.getByRole("link", { name: "Show these sites" })).toHaveAttribute("href", "/identities?agent=web-2");
    expect(screen.queryByText(/web-3/)).toBeNull();
  });

  it("reminds once until a channel exists or the reminder is dismissed", async () => {
    apiMock.notificationChannels.mockResolvedValue({ items: [{ id: "slack", label: "Slack", configured: false, enabled: false }] });
    const page = show(<WarningsReminder />);
    expect(await screen.findByText(/Warnings have nowhere to go yet/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "Not now" }));
    expect(screen.queryByText(/Warnings have nowhere to go yet/)).toBeNull();
    page.unmount();
    show(<WarningsReminder />);
    await waitFor(() => expect(apiMock.notificationChannels).toHaveBeenCalledTimes(1));
    expect(screen.queryByText(/Warnings have nowhere to go yet/)).toBeNull();
  });

  it("stays silent once a channel is set up", async () => {
    apiMock.notificationChannels.mockResolvedValue({ items: [{ id: "slack", label: "Slack", configured: true, enabled: true }] });
    show(<WarningsReminder />);
    await waitFor(() => expect(apiMock.notificationChannels).toHaveBeenCalled());
    expect(screen.queryByText(/Warnings have nowhere to go yet/)).toBeNull();
  });

  it("names a channel that delivers nothing, with its host and port and the way to its page, and goes quiet after a delivery", async () => {
    const problem = { class: "notification_mail_unreachable", target: "smtp.example.test:25", since: "2030-01-05T10:00:00Z", failures: 4, waiting: 3 };
    apiMock.notificationChannels.mockResolvedValueOnce({
      items: [
        { id: "email", label: "Email", configured: true, enabled: true, delivery_problem: problem },
        { id: "slack", label: "Slack", configured: true, enabled: true },
      ],
    });
    const page = show(<ChannelProblemLines />);
    const line = await screen.findByText(/Email has not delivered since Jan 5, 2030\. 3 notices wait\./);
    expect(line).toHaveTextContent("Host and port: smtp.example.test:25.");
    expect(screen.queryByText(/Slack has not delivered/)).toBeNull();
    expect(screen.getByRole("link", { name: "Fix the channel" })).toHaveAttribute("href", "/notifications?channel=email");
    page.unmount();
    apiMock.notificationChannels.mockResolvedValueOnce({ items: [{ id: "email", label: "Email", configured: true, enabled: true }] });
    show(<ChannelProblemLines />);
    await waitFor(() => expect(apiMock.notificationChannels).toHaveBeenCalledTimes(2));
    expect(screen.queryByText(/has not delivered since/)).toBeNull();
  });

  it("puts what ended first, then failed and held renewals, and last the owner records, each leading to its own list", async () => {
    apiMock.homeAttention.mockResolvedValue({
      ended_served: { count: 2, first_ends_at: "2030-01-05T00:00:00Z" },
      renewals_failed: 3,
      renewals_held: 1,
      revoked_served: 1,
      owners_lapsed: 2,
      lapsed_sites: 5,
      ownership_lapse_stops_renewal: true,
    });
    show(
      <>
        <AttentionLines lines={["ended", "renewals"]} />
        <AttentionLines lines={["revoked"]} />
        <AttentionLines lines={["owners"]} />
      </>,
    );
    await screen.findByText(/2 sites serve a certificate that has ended\. The first ended on Jan 5, 2030\./);
    const lines = screen.getAllByRole("listitem").map((item) => item.textContent ?? "");
    expect(lines.map((line) => line.split(".")[0])).toEqual([
      "2 sites serve a certificate that has ended",
      "3 renewals failed",
      "1 renewal is on hold",
      "1 site still serves a revoked certificate",
      "2 owner records were not confirmed in time",
    ]);
    expect(lines[4]).toContain("They stand for 5 sites, which are not renewed until someone confirms the record.");
    const hrefs = screen.getAllByRole("link", { name: "Show these sites" }).map((link) => link.getAttribute("href"));
    expect(hrefs).toEqual([
      "/identities?attention=ended",
      "/identities?attention=failed",
      "/identities?attention=held",
      "/identities?attention=revoked",
      "/identities?attention=lapsed",
    ]);
  });

  it("says what a host answered when it refused an installation, first or renewed", async () => {
    apiMock.homeAttention.mockResolvedValue({
      ownership_lapse_stops_renewal: false,
      installations_refused: [
        { identity_id: "a", name: "web1", destination: "web1-nginx", renewal: false, detail: "server.key is not replaced", at: "2026-12-27T05:00:00Z" },
        { identity_id: "b", name: "db1", destination: "db1-postgresql", renewal: true, detail: "the reload failed", at: "2026-12-27T05:00:00Z" },
      ],
    });
    show(<AttentionLines lines={["renewals"]} />);
    expect(await screen.findByText("web1 is not installed yet on web1-nginx. The host said: server.key is not replaced")).toBeInTheDocument();
    expect(screen.getByText("The renewed certificate of db1 is not installed on db1-postgresql. The host said: the reload failed")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "See what to do" })[0]).toHaveAttribute("href", "/identities?identity=a");
  });

  it("says which host's agent has to be replaced, and by when", async () => {
    apiMock.homeAttention.mockResolvedValue({
      agents_to_replace: [{ identity_id: "id-1", name: "shop.example.test", agent_name: "web-1", agent_release: "v0.7.5", ends_at: "2030-01-05T00:00:00Z" }],
      ownership_lapse_stops_renewal: false,
    });
    show(<AttentionLines lines={["renewals"]} />);
    await screen.findByText(/shop\.example\.test: renewal fails until you replace agent web-1 \(release v0\.7\.5\)\. The certificate ends Jan 5, 2030\./);
    expect(screen.getByRole("link")).toHaveAttribute("href", "/identities?identity=id-1");
  });

  it("names the hosts whose old agent loses the server, and the day", async () => {
    apiMock.homeAttention.mockResolvedValue({
      old_agents: { count: 7, names: ["db-1", "web-1"], ends_at: "2030-03-14T00:00:00Z" },
      ownership_lapse_stops_renewal: false,
    });
    show(<AttentionLines lines={["renewals"]} />);
    await screen.findByText(
      "7 host agents of release 0.7.5 or earlier lose the connection to trstctl on Mar 14, 2030: db-1, web-1 and 5 more. Replace the agent program there before that day.",
    );
    expect(screen.getByRole("link")).toHaveAttribute("href", "/agents");
  });

  it("leaves out a line whose part the reader may not see, and says which of the two happens to lapsed owners", async () => {
    apiMock.homeAttention.mockResolvedValue({
      ended_served: { count: 0 },
      renewals_failed: 0,
      renewals_held: 0,
      revoked_served: 0,
      ownership_lapse_stops_renewal: false,
    });
    const page = show(<AttentionLines lines={["ended", "renewals", "revoked", "owners"]} />);
    await waitFor(() => expect(apiMock.homeAttention).toHaveBeenCalled());
    expect(screen.queryByRole("listitem")).toBeNull();
    page.unmount();
    apiMock.homeAttention.mockResolvedValue({ owners_lapsed: 1, lapsed_sites: 2, ownership_lapse_stops_renewal: false });
    show(<AttentionLines lines={["owners"]} />);
    expect(await screen.findByText(/It stands for 2 sites, which still renew\. A person is asked every week to confirm\./)).toBeInTheDocument();
  });

  it("warns of a certificate rule that ends soon, with the identities that follow it", async () => {
    apiMock.homeAttention.mockResolvedValue({
      ownership_lapse_stops_renewal: false,
      rules_ending: [{ name: "legacy-2048", ends_at: "2030-01-05T00:00:00Z", identities: 3 }],
    });
    show(<AttentionLines lines={["rules"]} />);
    expect(await screen.findByText(/Rule legacy-2048 ends on Jan 5, 2030, within 14 days\. 3 identities follow it/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Show the rules" })).toHaveAttribute("href", "/profiles");
  });
});
