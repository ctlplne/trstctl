import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";
import type { Agent } from "@/lib/api";
import { formatSpan } from "@/i18n/format";
import { OfflineHostLines, WarningsReminder, offlineHostsWithSites } from "@/pages/dashboard/HomeReminders";

const { apiMock } = vi.hoisted(() => ({ apiMock: { agents: vi.fn(), notificationChannels: vi.fn() } }));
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
});
