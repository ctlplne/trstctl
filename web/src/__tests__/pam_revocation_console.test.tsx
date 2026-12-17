import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Link } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";
import { ApiError } from "@/lib/api";
import { AdminAccess } from "@/pages/AdminAccess";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    accessRoles: vi.fn(),
    members: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    pamSession: vi.fn(),
    revokePAMSession: vi.fn(),
  },
}));

const actor = vi.hoisted(() => ({ subject: "incident-operator", permissions: ["access:write"] }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: actor }) }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const session = {
  id: "44444444-4444-4444-8444-444444444444",
  target_type: "postgres",
  target_id: "incident-db",
  role: "readonly",
  status: "active",
  subject: "workload",
  requested_by: "operator",
  started_at: "2026-10-08T10:00:00Z",
  expires_at: "2026-10-08T10:10:00Z",
};

beforeEach(() => {
  actor.permissions = ["access:write"];
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.accessRoles.mockResolvedValue({ items: [] });
  apiMock.members.mockResolvedValue({ items: [] });
  apiMock.apiTokens.mockResolvedValue({ items: [] });
  apiMock.pamSessions.mockResolvedValue({ items: [session] });
  apiMock.pamSession.mockResolvedValue(session);
});

it("requests a reasoned PAM revocation and distinguishes pending from confirmed removal", async () => {
  const user = userEvent.setup();
  apiMock.revokePAMSession.mockResolvedValue({
    ...session,
    status: "revoking",
    revocation_reason: "incident containment",
    revocation_requested_by: "incident-operator",
  });
  render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter>
            <AdminAccess />
          </MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
  await screen.findByRole("heading", { level: 1, name: "People and roles" });
  await user.click(screen.getByText("Sessions and access keys", { exact: true }));
  await user.click(await screen.findByRole("button", { name: "Details" }));
  const dialog = screen.getByRole("dialog", { name: /Privileged session/ });
  const button = within(dialog).getByRole("button", { name: "Revoke this session" });
  expect(button).toBeDisabled();
  await user.type(within(dialog).getByRole("textbox", { name: "Revocation reason" }), "incident containment");
  await user.click(button);
  await waitFor(() => expect(apiMock.revokePAMSession).toHaveBeenCalledWith(session.id, "incident containment", `pam-revoke-${session.id}`));
  expect(await within(dialog).findByText(/Waiting for target confirmation/)).toBeInTheDocument();
  expect(within(dialog).queryByText(/Target removal confirmed/)).not.toBeInTheDocument();
  apiMock.pamSession.mockResolvedValue({
    ...session,
    status: "revoked",
    ended_at: "2026-10-08T10:01:00Z",
    revocation_reason: "incident containment",
    revocation_requested_by: "incident-operator",
  });
  await user.click(within(dialog).getByRole("button", { name: "Refresh session status" }));
  expect(await within(dialog).findByText(/Target removal confirmed/)).toBeInTheDocument();
});

it("shows a failed provider removal and submits a new audited retry", async () => {
  const user = userEvent.setup();
  const failed = {
    ...session,
    status: "revocation_failed",
    revocation_requested_at: "2026-10-08T10:01:00Z",
    revocation_reason: "incident",
    revocation_failure: "PostgreSQL provider removal failed; repair the target and retry revocation",
    revocation_failed_at: "2026-10-08T10:02:00Z",
  };
  apiMock.pamSessions.mockResolvedValue({ items: [failed] });
  apiMock.pamSession.mockResolvedValue(failed);
  apiMock.revokePAMSession.mockResolvedValue({
    ...failed,
    status: "revoking",
    revocation_requested_at: "2026-10-08T10:03:00Z",
    revocation_reason: "provider repaired",
    revocation_failure: undefined,
    revocation_failed_at: undefined,
  });
  render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter>
            <AdminAccess />
          </MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
  await screen.findByRole("heading", { level: 1, name: "People and roles" });
  await user.click(screen.getByText("Sessions and access keys", { exact: true }));
  await user.click(await screen.findByRole("button", { name: "Details" }));
  const dialog = screen.getByRole("dialog", { name: /Privileged session/ });
  expect(within(dialog).getByText(/Access may remain usable until its native deadline/)).toBeInTheDocument();
  const button = within(dialog).getByRole("button", { name: "Retry target removal" });
  expect(button).toBeDisabled();
  await user.type(within(dialog).getByRole("textbox", { name: "Revocation reason" }), "provider repaired");
  await user.click(button);
  await waitFor(() => expect(apiMock.revokePAMSession).toHaveBeenCalledOnce());
  const [id, reason, key] = apiMock.revokePAMSession.mock.calls[0];
  expect(id).toBe(session.id);
  expect(reason).toBe("provider repaired");
  expect(key).toMatch(new RegExp(`^pam-revoke-${session.id}-[a-f0-9-]{36}$`));
  expect(await within(dialog).findByText(/Waiting for target confirmation/)).toBeInTheDocument();
});

it("opens the requested section within people and roles, including repeated navigation", async () => {
  const user = userEvent.setup();
  render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter initialEntries={["/admin/access?task=pam"]}>
            <Link to="/admin/access?task=checkout">Find checkout</Link>
            <Link to="/admin/access?task=break-glass">Find emergency accounts</Link>
            <AdminAccess />
          </MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
  const sessions = await screen.findByRole("heading", { name: "Privileged sessions" });
  await waitFor(() => expect(sessions).toHaveFocus());
  await user.click(screen.getByRole("link", { name: "Find checkout" }));
  const checkout = await screen.findByRole("heading", { name: "Vaulted account check-outs" });
  await waitFor(() => expect(checkout).toHaveFocus());
  await user.click(screen.getByText("Sessions and access keys", { exact: true }));
  await user.click(screen.getByRole("link", { name: "Find checkout" }));
  await waitFor(() => expect(checkout).toHaveFocus());
  await user.click(screen.getByRole("link", { name: "Find emergency accounts" }));
  await waitFor(() => expect(screen.getByRole("heading", { name: "Break-glass accounts" })).toHaveFocus());
  expect(apiMock.pamSessions).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

async function showSessions() {
  const user = userEvent.setup();
  render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter>
            <AdminAccess />
          </MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
  await user.click(await screen.findByText("Sessions and access keys", { exact: true }));
  await screen.findByRole("heading", { name: "Privileged sessions" });
  return user;
}

it.each([["access:read"], [""]])("with grant %s, a viewer can inspect evidence without privileged actions", async (grant) => {
  actor.permissions = grant ? [grant] : [];
  const user = await showSessions();
  expect(screen.queryByRole("button", { name: "Request privileged session" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Create access key" })).not.toBeInTheDocument();
  expect(screen.getByText(/ask an administrator for access:sessions.open/i)).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Details" }));
  expect(screen.queryByRole("button", { name: "Revoke this session" })).not.toBeInTheDocument();
});

it.each([
  ["incident-operator", true],
  ["someone-else", false],
])("offers self-revocation by requester for %s, independent of workload subject", async (owner, own) => {
  actor.permissions = ["access:read", "access:sessions.open"];
  const record = { ...session, subject: own ? "workload" : "incident-operator", requested_by: owner };
  apiMock.pamSessions.mockResolvedValue({ items: [record] });
  apiMock.pamSession.mockResolvedValue(record);
  const user = await showSessions();
  expect(screen.getByRole("button", { name: "Request privileged session" })).toBeEnabled();
  expect(screen.queryByRole("button", { name: "Create access key" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Details" }));
  expect(!!screen.queryByRole("button", { name: "Revoke this session" })).toBe(own);
});

it("separates SSH list publication from host enforcement in both list and details", async () => {
  actor.permissions = ["access:write", "certs:read"];
  const ssh = { ...session, target_type: "ssh", target_id: "branch-one", status: "revoked" };
  apiMock.pamSessions.mockResolvedValue({ items: [ssh] });
  apiMock.pamSession.mockResolvedValue(ssh);
  const user = await showSessions();
  expect(screen.getByRole("button", { name: "Request privileged session" })).toBeEnabled();
  expect(screen.getByText(/Host enforcement unverified/i)).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Details" }));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByText(/existing connections/i)).toBeVisible();
  expect(dialog.getByText(/revocation list includes this certificate/i)).toBeVisible();
  expect(dialog.queryByText(/Target removal confirmed/)).not.toBeInTheDocument();
  expect(dialog.getByRole("link", { name: /host reports/i })).toHaveAttribute("href", "/ssh#ssh-krl-fleet-heading");
});

it("gives actionable setup only for a disabled broker and retries without exposing server details", async () => {
  apiMock.pamSessions.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ code: "pam_broker_disabled", detail: "internal.private" })));
  const user = await showSessions();
  expect(screen.getByText(/TRSTCTL_CONFIG_FILE/)).toBeVisible();
  expect(screen.getByText(/TRSTCTL_CONFIG_FILE/).closest("code")).toHaveTextContent("TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config");
  expect(screen.getByText(/Once the check passes, restart/)).toBeVisible();
  expect(screen.getByText(/This deployment has no privileged-access broker enabled/)).toBeVisible();
  expect(screen.getByText(/trstctl --check-config/)).toBeVisible();
  expect(screen.queryByText(/internal.private/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Reload privileged sessions" }));
  expect(await screen.findByRole("button", { name: "Request privileged session" })).toBeEnabled();
  expect(screen.queryByText(/TRSTCTL_CONFIG_FILE/)).not.toBeInTheDocument();
});

it.each([
  new ApiError(503, "upstream.private"),
  new ApiError(503, '{"detail":"PAM broker is not enabled"}'),
  new ApiError(403, '{"code":"pam_broker_disabled"}'),
])("keeps permission and upstream errors separate from configuration", async (error) => {
  apiMock.pamSessions.mockRejectedValueOnce(error);
  await showSessions();
  expect(screen.getByRole("button", { name: "Reload privileged sessions" })).toBeEnabled();
  expect(screen.queryByText(/upstream.private|broker enabled|TRSTCTL_CONFIG_FILE/)).not.toBeInTheDocument();
});
