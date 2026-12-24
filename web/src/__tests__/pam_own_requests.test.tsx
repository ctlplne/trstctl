import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AdminAccess } from "@/pages/AdminAccess";

// A person finds a request they made after its dialog closed or the page
// reloaded, activates it from the list, and withdraws one that waits. When the
// answer to a request is lost, the page looks for the request before it offers
// another try.

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    pamTargets: vi.fn(),
    pamOwnRequests: vi.fn(),
    withdrawPAMRequest: vi.fn(),
    requestPAMSession: vi.fn(),
    pamRequestProgress: vi.fn(),
    openPAMSession: vi.fn(),
  },
}));
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { subject: "bob", tenant_id: "tenant-a", permissions: ["access:read", "access:sessions.open"] } }),
}));
vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const base = {
  request_id: "11111111-1111-4111-8111-111111111111",
  approval_request_id: "22222222-2222-4222-8222-222222222222",
  intent_digest: "digest-1",
  status: "approved",
  target_type: "postgres",
  target_id: "orders-db",
  role: "readonly",
  reason: "INC-4712 look at orders",
  ttl_seconds: 300,
  personal: true,
  approval_count: 1,
  required_approvals: 1,
  created_at: "2026-12-21T10:00:00Z",
  expires_at: "2999-01-01T00:00:00Z",
};

function mount() {
  return render(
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
}

async function openSessions(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("heading", { level: 1, name: "People and roles" });
  await user.click(screen.getByText("Sessions and access keys", { exact: true }));
}

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.accessRoles.mockResolvedValue({ items: [{ name: "operator", permissions: ["access:read"] }] });
  apiMock.members.mockResolvedValue({ items: [] });
  apiMock.oidcMappingStatus.mockResolvedValue({ configured: false, mappings: [] });
  apiMock.apiTokens.mockResolvedValue({ items: [] });
  apiMock.pamSessions.mockResolvedValue({ items: [] });
  apiMock.pamTargets.mockResolvedValue({ items: [{ id: "orders-db", target_type: "postgres", enabled: true, allow_personal_sessions: true }] });
  apiMock.pamOwnRequests.mockResolvedValue({ items: [base] });
  apiMock.pamRequestProgress.mockResolvedValue(base);
});

it("lists the person's own requests and activates an approved one from the list", async () => {
  const user = userEvent.setup();
  apiMock.openPAMSession.mockResolvedValue({
    id: "88888888-8888-4888-8888-888888888888",
    target_type: "postgres",
    target_id: "orders-db",
    role: "readonly",
    status: "active",
    subject: "bob",
    requested_by: "bob",
    started_at: "2026-12-21T10:05:00Z",
    expires_at: "2026-12-21T10:10:00Z",
    delivery: "direct",
    postgres: { username: "tmp", dsn: "postgres://tmp@db/orders" },
  });
  mount();
  await openSessions(user);
  const table = await screen.findByRole("region", { name: "Your access requests" });
  expect(within(table).getByText("orders-db")).toBeInTheDocument();
  expect(within(table).getByText("readonly")).toBeInTheDocument();
  expect(within(table).getByText("INC-4712 look at orders")).toBeInTheDocument();
  expect(within(table).getByText("Approved, not activated")).toBeInTheDocument();
  await user.click(within(table).getByRole("button", { name: "Activate orders-db" }));
  const dialog = await screen.findByRole("dialog", { name: "Request privileged session" });
  await user.click(await within(dialog).findByRole("button", { name: "Activate approved session" }));
  await waitFor(() => expect(apiMock.openPAMSession).toHaveBeenCalledTimes(1));
  expect(apiMock.openPAMSession.mock.calls[0][0]).toMatchObject({
    request_id: base.request_id,
    method: "browser_session",
    target_id: "orders-db",
    role: "readonly",
    reason: "INC-4712 look at orders",
    ttl_seconds: 300,
    approval_request_id: base.approval_request_id,
    intent_digest: "digest-1",
  });
});

it("loads the next page of the person's own requests", async () => {
  const user = userEvent.setup();
  apiMock.pamOwnRequests.mockImplementation(async (options?: { cursor?: string }) =>
    options?.cursor
      ? { items: [{ ...base, approval_request_id: "99999999-9999-4999-8999-999999999999", target_id: "billing-db", status: "pending", reason: "second page" }] }
      : { items: [base], next_cursor: "page-2" },
  );
  mount();
  await openSessions(user);
  const table = await screen.findByRole("region", { name: "Your access requests" });
  expect(within(table).queryByText("billing-db")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Load more" }));
  expect(await within(table).findByText("billing-db")).toBeInTheDocument();
  expect(within(table).getByText("orders-db")).toBeInTheDocument();
});

it("asks for the SSH public key before it activates a direct SSH request", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [{ id: "web-1", target_type: "ssh", enabled: true, allow_personal_sessions: true }] });
  apiMock.pamOwnRequests.mockResolvedValue({ items: [{ ...base, target_type: "ssh", target_id: "web-1", role: "user", ssh_principal: "deploy" }] });
  mount();
  await openSessions(user);
  await user.click(await screen.findByRole("button", { name: "Activate web-1" }));
  const choices = await screen.findByRole("dialog", { name: "Activate web-1" });
  const next = within(choices).getByRole("button", { name: "Continue" });
  expect(next).toBeDisabled();
  await user.type(within(choices).getByRole("textbox", { name: "SSH public key" }), "ssh-ed25519 AAAAC3 bob@laptop");
  await user.click(next);
  expect(apiMock.openPAMSession).not.toHaveBeenCalled();
  const dialog = await screen.findByRole("dialog", { name: "Request privileged session" });
  apiMock.openPAMSession.mockRejectedValue(new Error("stop"));
  await user.click(await within(dialog).findByRole("button", { name: "Activate approved session" }));
  await waitFor(() => expect(apiMock.openPAMSession).toHaveBeenCalled());
  expect(apiMock.openPAMSession.mock.calls[0][0]).toMatchObject({ ssh_principal: "deploy", ssh_public_key: "ssh-ed25519 AAAAC3 bob@laptop" });
});

it("withdraws a request that still waits", async () => {
  const user = userEvent.setup();
  apiMock.pamOwnRequests.mockResolvedValueOnce({ items: [{ ...base, status: "pending", approval_count: 0 }] }).mockResolvedValue({
    items: [
      { ...base, status: "withdrawn", approval_count: 0 },
      { ...base, request_id: "11111111-2222-4333-8444-555555555555", status: "superseded", approval_count: 0 },
    ],
  });
  apiMock.withdrawPAMRequest.mockResolvedValue({ ...base, status: "withdrawn" });
  mount();
  await openSessions(user);
  const table = await screen.findByRole("region", { name: "Your access requests" });
  expect(within(table).getByText("Waiting for approval (0 of 1)")).toBeInTheDocument();
  expect(within(table).queryByRole("button", { name: /^Activate/ })).not.toBeInTheDocument();
  await user.click(within(table).getByRole("button", { name: "Withdraw orders-db" }));
  await waitFor(() => expect(apiMock.withdrawPAMRequest).toHaveBeenCalledWith(base.approval_request_id, expect.any(String)));
  expect(await screen.findByText("The request is withdrawn.")).toBeInTheDocument();
  expect(await screen.findByText("Withdrawn")).toBeInTheDocument();
  expect(screen.getByText("Replaced by a newer request")).toBeInTheDocument();
});

it("looks for the request after a lost answer instead of offering a second request", async () => {
  const user = userEvent.setup();
  apiMock.pamOwnRequests.mockResolvedValue({ items: [] });
  apiMock.requestPAMSession.mockRejectedValue(new TypeError("Failed to fetch"));
  mount();
  await openSessions(user);
  await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
  const dialog = screen.getByRole("dialog", { name: "Request privileged session" });
  await user.selectOptions(within(dialog).getByRole("combobox", { name: "Target type" }), "webconsole");
  await user.type(within(dialog).getByRole("textbox", { name: "Target ID" }), "orders-db");
  await user.type(within(dialog).getByRole("textbox", { name: "Role" }), "readonly");
  await user.type(within(dialog).getByRole("textbox", { name: "Method" }), "oidc");
  await user.type(within(dialog).getByRole("textbox", { name: "Payload (base64)" }), "Z2VudWluZQ==");
  apiMock.pamOwnRequests.mockImplementation(async () => ({
    items: [{ ...base, request_id: apiMock.requestPAMSession.mock.calls[0][0].request_id, status: "pending", approval_count: 0 }],
  }));
  await user.click(within(dialog).getByRole("button", { name: "Request review" }));
  expect(await within(dialog).findByRole("button", { name: "Activate approved session" })).toBeInTheDocument();
  expect(within(dialog).queryByRole("button", { name: "Retry unchanged" })).not.toBeInTheDocument();
  expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(1);
});
