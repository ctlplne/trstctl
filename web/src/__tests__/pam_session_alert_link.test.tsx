import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { PrivilegedAccess } from "@/pages/AdminAccess";

// A275: a session risk alert links the session's recording as
// /admin/access?session=<id>. The page opens that session's detail, with its
// recording; closing it drops the link; a session this person cannot read
// says so instead.

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    authMethods: vi.fn(),
    me: vi.fn(),
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    pamSession: vi.fn(),
    pamCommandActions: vi.fn(),
    pamRecording: vi.fn(),
  },
}));
vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const control = vi.hoisted(() => ({ terminatePAMSession: vi.fn(), holdPAMRecording: vi.fn(), releasePAMRecording: vi.fn() }));
vi.mock("@/lib/pamControlApi", () => control);

const sessionID = "a2750000-0000-4000-8000-000000000001";

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.authMethods.mockResolvedValue({ local: true });
  apiMock.me.mockResolvedValue({ subject: "alice", tenant_id: "tenant-a", permissions: ["access:read"] });
  apiMock.accessRoles.mockResolvedValue({ items: [{ name: "operator", permissions: ["access:read", "access:write"] }] });
  apiMock.members.mockResolvedValue({ items: [] });
  apiMock.oidcMappingStatus.mockResolvedValue({ configured: false, mappings: [] });
  apiMock.apiTokens.mockResolvedValue({ items: [] });
  apiMock.pamSessions.mockResolvedValue({ items: [] });
  apiMock.pamCommandActions.mockResolvedValue({ items: [] });
  apiMock.pamRecording.mockRejectedValue(new Error("no recording"));
  apiMock.pamSession.mockResolvedValue({
    id: sessionID,
    target_type: "postgres",
    target_id: "orders-db",
    role: "readonly",
    status: "active",
    subject: "alice",
    requested_by: "alice",
    started_at: "2026-11-07T20:00:00Z",
    expires_at: "2026-11-07T20:15:00Z",
    delivery: "gateway",
  });
});

function Where() {
  const location = useLocation();
  return <output aria-label="location">{location.pathname + location.search}</output>;
}

function mount(entry: string) {
  return render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter initialEntries={[entry]}>
            <AuthProvider>
              <PrivilegedAccess />
            </AuthProvider>
            <Where />
          </MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
}

it("does not read a linked session or recording when the caller could not be authenticated", async () => {
  apiMock.me.mockRejectedValueOnce(new Error("session unavailable"));
  mount(`/admin/access?session=${sessionID}`);
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(apiMock.me).toHaveBeenCalledTimes(1);
  expect(apiMock.pamSession).not.toHaveBeenCalled();
  expect(apiMock.pamRecording).not.toHaveBeenCalled();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("opens the session an alert links and drops the link when closed (A275)", async () => {
  const user = userEvent.setup();
  mount(`/admin/access?session=${sessionID}`);
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByRole("heading", { level: 2 })).toHaveTextContent(sessionID);
  expect(apiMock.pamSession).toHaveBeenCalledWith(sessionID);
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.getByRole("status", { name: "location" })).toHaveTextContent(/^\/admin\/access$/);
});

it.each([
  ["deadline", "Approved time elapsed"],
  ["recalled", "Connection recalled"],
])("shows the gateway's own %s time separately from the broker", async (ended, label) => {
  apiMock.pamSession.mockResolvedValue({
    id: sessionID,
    target_type: "kubernetes",
    target_id: "cluster",
    role: "operator",
    status: "revoked",
    subject: "alice",
    requested_by: "alice",
    started_at: "2026-11-07T20:00:00Z",
    expires_at: "2026-11-07T20:15:00Z",
    delivery: "gateway",
    ended_at: "2026-11-07T20:14:01Z",
    gateway_end: { ended, ended_at: "2026-11-07T20:13:52Z" },
  });
  mount(`/admin/access?session=${sessionID}`);
  const dialog = within(await screen.findByRole("dialog"));
  expect(dialog.getByText("Gateway connection ended")).toBeInTheDocument();
  expect(dialog.getByText(label)).toBeInTheDocument();
  expect(dialog.getByText("2026-11-07T20:13:52Z")).toBeInTheDocument();
  expect(dialog.queryByText(/Check the gateway session evidence/)).not.toBeInTheDocument();
});

it("says when the linked session cannot be opened (A275)", async () => {
  apiMock.pamSession.mockRejectedValue(new Error("not found"));
  mount(`/admin/access?session=${sessionID}`);
  expect(await screen.findByText("The linked session could not be opened")).toBeInTheDocument();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("says a session's pooled gateway was lost and how long it may still serve (A278)", async () => {
  apiMock.pamSession.mockResolvedValue({
    id: sessionID,
    target_type: "postgres",
    target_id: "orders-db",
    role: "readonly",
    status: "revoked",
    subject: "alice",
    requested_by: "alice",
    started_at: "2026-11-07T20:00:00Z",
    expires_at: "2026-11-07T20:15:00Z",
    delivery: "gateway",
    revocation_requested_by: "trstctl:gateway-health",
    revocation_reason: "gateway lost: 9f0c stopped reporting",
    gateway_lost: true,
    uncertain_until: "2026-11-07T20:15:00Z",
  });
  mount(`/admin/access?session=${sessionID}`);
  const dialog = await screen.findByRole("dialog");
  expect(await within(dialog).findByText("Gateway lost")).toBeInTheDocument();
  expect(
    within(dialog).getByText(/This session's gateway stopped reporting, so the session was revoked\. It may still serve connections until/),
  ).toBeInTheDocument();
  expect(within(dialog).queryByText("May still serve until")).not.toBeInTheDocument();
});

it("shows a gateway session's recording and what still waits for storage (A278)", async () => {
  apiMock.pamRecording.mockResolvedValue({
    session_id: sessionID,
    status: "recording",
    chunks: 12,
    bytes: 4096,
    started_at: "2026-11-07T20:00:00Z",
    last_chunk_at: "2026-11-07T20:05:00Z",
    final_received: false,
    chain_head: "00",
    legal_hold: false,
    pending_chunks: 3,
  });
  mount(`/admin/access?session=${sessionID}`);
  const dialog = await screen.findByRole("dialog");
  expect(await within(dialog).findByText("Recording: 12 chunks stored, 3 waiting for storage")).toBeInTheDocument();
  expect(apiMock.pamRecording).toHaveBeenCalledWith(sessionID);
});

it("says when a gateway session's recording is sealed (A278)", async () => {
  apiMock.pamRecording.mockResolvedValue({
    session_id: sessionID,
    status: "sealed",
    chunks: 15,
    bytes: 4096,
    started_at: "2026-11-07T20:00:00Z",
    last_chunk_at: "2026-11-07T20:05:00Z",
    final_received: true,
    chain_head: "00",
    legal_hold: false,
    pending_chunks: 0,
  });
  mount(`/admin/access?session=${sessionID}`);
  const dialog = await screen.findByRole("dialog");
  expect(await within(dialog).findByText("Sealed: 15 chunks")).toBeInTheDocument();
});

it("warns that a sealed recording is incomplete when its final chunk is missing (CR-971)", async () => {
  apiMock.pamRecording.mockResolvedValue({
    session_id: sessionID,
    status: "sealed",
    chunks: 15,
    bytes: 4096,
    started_at: "2026-11-07T20:00:00Z",
    last_chunk_at: "2026-11-07T20:05:00Z",
    final_received: false,
    chain_head: "00",
    legal_hold: false,
    pending_chunks: 0,
  });
  mount(`/admin/access?session=${sessionID}`);
  const dialog = await screen.findByRole("dialog");
  expect(await within(dialog).findByRole("alert", { name: /recording is incomplete/i })).toBeInTheDocument();
  expect(within(dialog).queryByText("Sealed: 15 chunks")).not.toBeInTheDocument();
});

it("ends another person's gateway session for a holder of the right to terminate who may not revoke", async () => {
  const user = userEvent.setup();
  apiMock.me.mockResolvedValue({ subject: "sam", tenant_id: "tenant-a", permissions: ["access:read", "access:terminate"] });
  control.terminatePAMSession.mockResolvedValue({ id: sessionID, status: "revoking", delivery: "gateway" });
  mount(`/admin/access?session=${sessionID}`);
  const dialog = within(await screen.findByRole("dialog"));
  await user.type(await dialog.findByRole("textbox", { name: "Revocation reason" }), "left the laptop");
  await user.click(dialog.getByRole("button", { name: "End this session" }));
  expect(control.terminatePAMSession).toHaveBeenCalledWith(sessionID, "left the laptop", expect.any(String));
});

it("keeps a recording past its deletion date, and says who can when the reader may not", async () => {
  const user = userEvent.setup();
  apiMock.pamRecording.mockResolvedValue({ session_id: sessionID, status: "sealed", chunks: 3, final_received: true, legal_hold: false, pending_chunks: 0 });
  control.holdPAMRecording.mockResolvedValue({});
  apiMock.me.mockResolvedValue({ subject: "sam", tenant_id: "tenant-a", permissions: ["access:read", "recordings:read"] });
  const first = mount(`/admin/access?session=${sessionID}`);
  expect(await screen.findByText(/Someone who may export recordings can keep this one/)).toBeInTheDocument();
  first.unmount();

  apiMock.me.mockResolvedValue({ subject: "sam", tenant_id: "tenant-a", permissions: ["access:read", "recordings:export"] });
  mount(`/admin/access?session=${sessionID}`);
  const keep = await screen.findByRole("button", { name: "Keep this recording" });
  expect(keep).toBeDisabled();
  expect(keep).toHaveAccessibleDescription("Give a reason to keep the recording.");
  await user.type(screen.getByRole("textbox", { name: "Why keep this recording" }), "case 12");
  await user.click(keep);
  expect(control.holdPAMRecording).toHaveBeenCalledWith(sessionID, "case 12");
});
