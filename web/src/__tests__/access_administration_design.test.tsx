import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { axe } from "vitest-axe";
import { ThemeProvider } from "@/components/ThemeProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { AdminAccess, PrivilegedAccess } from "@/pages/AdminAccess";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    pamSession: vi.fn(),
    pamTargets: vi.fn(),
    upsertMember: vi.fn(),
    offboardMember: vi.fn(),
    createAPIToken: vi.fn(),
    owners: vi.fn(() => Promise.resolve([])),
    revokeAPIToken: vi.fn(),
    requestPAMSession: vi.fn(),
    pamRequestProgress: vi.fn(),
    openPAMSession: vi.fn(),
    listPAMSessionPods: vi.fn(),
  },
}));

const { authFixture } = vi.hoisted(() => ({
  authFixture: { subject: "", readSessions: false, grants: undefined as string[] | undefined, invite: false, provider: false },
}));
vi.mock("@/auth/AuthProvider", async (original) => {
  const actual = await original<typeof import("@/auth/AuthProvider")>();
  return {
    ...actual,
    useAuth: () => {
      const state = actual.useAuth();
      return authFixture.subject
        ? {
            ...state,
            loading: false,
            oidcAvailable: authFixture.provider,
            user: {
              subject: authFixture.subject,
              tenant_id: "tenant-a",
              can_invite_administrator: authFixture.invite,
              permissions: authFixture.grants ?? (authFixture.readSessions ? ["access:write", "access:read"] : ["access:write"]),
            },
          }
        : // Exercise a resolved session with no supplied grants. A signed-out
          // session cannot request a roster and is covered with the real provider.
          { ...state, loading: false, user: { subject: "unresolved-grants", tenant_id: "tenant-a", permissions: undefined } };
    },
  };
});

vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/components/access/BrowserTerminal", () => ({
  BrowserTerminal: ({ sessionID }: { sessionID: string }) => <p>terminal on {sessionID}</p>,
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const { ssoPeopleMock } = vi.hoisted(() => ({ ssoPeopleMock: vi.fn() }));
vi.mock("@/lib/ssoPeopleApi", async (original) => ({ ...(await original<typeof import("@/lib/ssoPeopleApi")>()), listSSOPeople: ssoPeopleMock }));

function useMemberEditorFixture() {
  authFixture.subject = "member-editor";
  authFixture.grants = ["access:read", "access:write", "access:role.assign", "audit:read"];
}

function renderPage(view: "people" | "privileged" = "people") {
  return render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter>{view === "people" ? <AdminAccess /> : <PrivilegedAccess />}</MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
}

const member = {
  tenant_id: "tenant-a",
  subject: "operator@example.test",
  display_name: "Example operator",
  email: "operator@example.test",
  roles: ["operator"],
  source: "manual",
  status: "active",
  created_at: "2026-08-20T10:00:00Z",
  updated_at: "2026-08-20T10:00:00Z",
};

describe("DESIGN-ROUTE-040 People and roles", () => {
  beforeEach(() => {
    authFixture.subject = "";
    authFixture.readSessions = false;
    authFixture.grants = undefined;
    for (const mock of Object.values(apiMock)) mock.mockReset();
    ssoPeopleMock.mockReset().mockResolvedValue({ items: [] });
    apiMock.accessRoles.mockResolvedValue({
      items: [
        { name: "operator", permissions: ["access:read", "access:write", "access:role.assign"] },
        { name: "auditor", permissions: ["audit:read"] },
      ],
    });
    apiMock.members.mockResolvedValue({ items: [member] });
    apiMock.pamTargets.mockResolvedValue({ items: [] });
    apiMock.oidcMappingStatus.mockResolvedValue({
      enabled: true,
      tenant_claim: "tenant",
      groups_claim: "groups",
      tenant_mappings: [{ group: "platform-operators", tenant_id: "tenant-a", roles: ["operator"] }],
    });
    apiMock.apiTokens.mockResolvedValue({
      items: [
        {
          id: "token-1",
          tenant_id: "tenant-a",
          subject: member.subject,
          scopes: ["access:read"],
          created_at: "2026-08-20T10:00:00Z",
        },
      ],
    });
    apiMock.pamSessions.mockResolvedValue({ items: [] });
    apiMock.pamRequestProgress.mockResolvedValue({
      request_id: "22222222-2222-4222-8222-222222222222",
      approval_request_id: "33333333-3333-4333-8333-333333333333",
      intent_digest: "reviewed-command",
      status: "approved",
      approval_count: 2,
      required_approvals: 2,
      expires_at: "2026-10-08T10:05:00Z",
    });
    apiMock.upsertMember.mockResolvedValue(member);
    apiMock.offboardMember.mockResolvedValue({
      member: { ...member, status: "offboarded" },
      revoked_token_count: 1,
      ended: { pam_sessions: 2, ssh_certificates: 1, approval_requests: 0, emergency_responders: 0, secret_projects: 1 },
    });
    apiMock.createAPIToken.mockResolvedValue({
      id: "token-2",
      tenant_id: "tenant-a",
      subject: member.subject,
      scopes: ["access:read"],
      token: "reveal-once-value",
      created_at: "2026-08-20T11:00:00Z",
    });
  });

  it("counts people who signed in through a provider and says where each comes from", async () => {
    const person = (subject: string, access_removed = false) => ({
      subject,
      access_removed,
      roles: ["admin"],
      method: "oidc",
      last_signed_in_at: "2026-12-23T10:00:00Z",
    });
    ssoPeopleMock.mockResolvedValue({ items: [person("a"), person("b"), person("gone", true)] });
    apiMock.members.mockResolvedValue({ items: [member] });
    renderPage();
    expect(await screen.findByText("1 with a member record, 2 signed in through an identity provider")).toBeInTheDocument();
    expect(screen.queryByText("No people have been added yet.")).not.toBeInTheDocument();
  });

  it("answers first with one Add person action and no eager administrative form or optional read", async () => {
    useMemberEditorFixture();
    renderPage();

    expect(await screen.findByRole("heading", { level: 1, name: "People and roles" })).toBeInTheDocument();
    expect(screen.getByText("Who can use the control plane and what each role permits.", { exact: true })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Add person" })).toHaveLength(1);
    expect(document.querySelectorAll("form")).toHaveLength(0);
    expect(document.querySelectorAll("input, select, textarea")).toHaveLength(0);
    expect(screen.queryByRole("heading", { name: "Mint API token" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Offboard member" })).not.toBeInTheDocument();

    await waitFor(() => expect(apiMock.accessRoles).toHaveBeenCalledTimes(1));
    expect(apiMock.members).toHaveBeenCalledWith({ includeOffboarded: true, limit: 50 });
    expect(apiMock.oidcMappingStatus).not.toHaveBeenCalled();
    expect(apiMock.apiTokens).not.toHaveBeenCalled();
    expect(apiMock.pamSessions).not.toHaveBeenCalled();
  });

  it("keeps every expert disclosure visually hidden until its summary is opened", async () => {
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });

    for (const title of ["SSO groups and role bindings", "Access keys", "Certification history"]) {
      const details = screen.getByText(title, { exact: true }).closest("details");
      expect(details).not.toHaveAttribute("open");
      expect(details?.querySelector(":scope > div")).toHaveClass("hidden", "group-open:grid");
    }
  });

  it("does not render private backend details from denied or unavailable access reads", async () => {
    const user = userEvent.setup();
    apiMock.oidcMappingStatus.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "tenant t2 has a confidential admin group" })));
    apiMock.apiTokens.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "token prefix qa-secret-prefix exists" })));
    apiMock.pamSessions.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "broker internal host pam.private.local" })));
    const people = renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });

    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    expect(await screen.findByText("SSO group mappings are unavailable", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText(/tenant t2|confidential admin group/i)).not.toBeInTheDocument();

    await user.click(screen.getByText("Access keys", { exact: true }));
    expect(await screen.findByText("Access-key metadata is unavailable", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText(/qa-secret-prefix/i)).not.toBeInTheDocument();
    people.unmount();

    renderPage("privileged");
    expect(await screen.findByText("Privileged access sessions are unavailable", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText(/qa-secret-prefix|pam\.private\.local/i)).not.toBeInTheDocument();
  });

  it("loads exact SSO, role, session, key, and certification evidence only when requested", async () => {
    const user = userEvent.setup();
    const view = renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });

    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    await waitFor(() => expect(apiMock.oidcMappingStatus).toHaveBeenCalledTimes(1));
    expect(screen.getByText("platform-operators")).toBeInTheDocument();
    expect(screen.getByText("access:role.assign")).toBeInTheDocument();

    await user.click(screen.getByText("Access keys", { exact: true }));
    await waitFor(() => expect(apiMock.apiTokens).toHaveBeenCalledWith({ includeRevoked: true, limit: 50 }));
    expect(apiMock.pamSessions).not.toHaveBeenCalled();
    expect(screen.getByText("token-1")).toBeInTheDocument();

    await user.click(screen.getByText("Certification history", { exact: true }));
    expect(screen.getByRole("link", { name: "Open access reviews" })).toHaveAttribute("href", "/policy");
    expect(screen.getByRole("link", { name: "Open change history" })).toHaveAttribute("href", "/audit");
    expect(await axe(view.container)).toHaveNoViolations();
  });

  it("stops a browser selection from silently becoming a direct database login when the target changes", async () => {
    authFixture.subject = member.subject;
    authFixture.readSessions = true;
    const user = userEvent.setup();
    apiMock.pamTargets.mockResolvedValue({
      items: [
        { id: "gateway", target_type: "postgres", enabled: true, gateway_agent_id: "gw", gateway_address: "gw.example:443" },
        { id: "direct", target_type: "postgres", enabled: true },
        { id: "direct", target_type: "ssh", enabled: true, gateway_agent_id: "gw", gateway_address: "gw.example:443" },
      ],
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const form = within(screen.getByRole("dialog", { name: "Request privileged session" }));
    const target = form.getByRole("textbox", { name: "Target ID" });
    const browser = () => form.queryByRole("checkbox", { name: /Open in the browser/ });
    const submit = form.getByRole("button", { name: "Request review" });
    await user.type(target, "gateway");
    await user.click(await form.findByRole("checkbox", { name: /Open in the browser/ }));
    await user.clear(target);
    await user.type(target, "direct");
    expect(await form.findByText(/Clear Open in the browser/)).toBeVisible();
    expect(browser()).toBeChecked();
    expect(submit).toBeDisabled();
    await user.click(submit);
    expect(apiMock.requestPAMSession).not.toHaveBeenCalled();
    await user.click(form.getByRole("checkbox", { name: /Open in the browser/ }));
    expect(browser()).not.toBeInTheDocument();
    expect(await form.findByText("Direct connection with a PostgreSQL client")).toBeVisible();
    expect(submit).toBeEnabled();
    await user.clear(target);
    await user.type(target, "gateway");
    expect(browser()).not.toBeChecked();
    expect(form.queryByText("Direct connection with a PostgreSQL client")).not.toBeInTheDocument();
  });

  it("offers a personal request only for enabled targets and discards any earlier workload proof", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    apiMock.pamTargets.mockResolvedValue({
      items: [
        { id: "reporting", target_type: "postgres", enabled: true, allow_personal_sessions: true, allowed_roles: ["readonly"] },
        { id: "old", target_type: "postgres", enabled: false, allow_personal_sessions: true },
        { id: "other", target_type: "postgres", enabled: true },
      ],
    });
    apiMock.requestPAMSession.mockResolvedValue({
      status: "pending",
      target_id: "reporting",
      target_type: "postgres",
      role: "readonly",
      required_approvals: 2,
      approval_request_id: "pending",
      intent_digest: "digest",
      request_id: "receipt",
    });
    apiMock.pamRequestProgress.mockResolvedValue({
      status: "pending",
      approval_request_id: "pending",
      intent_digest: "digest",
      approval_count: 0,
      required_approvals: 2,
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const dialog = within(screen.getByRole("dialog", { name: "Request privileged session" }));
    await user.type(dialog.getByLabelText("Payload (base64)"), "YWJj");
    expect(dialog.getByRole("button", { name: "Use workload proof", pressed: true })).toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Use my sign-in", pressed: false }));
    expect(dialog.getByRole("button", { name: "Use my sign-in", pressed: true })).toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Use workload proof", pressed: false }));
    expect(dialog.getByLabelText("Payload (base64)")).toHaveValue("");
    await user.click(dialog.getByRole("button", { name: "Use my sign-in", pressed: false }));
    expect(dialog.queryByLabelText("Method")).not.toBeInTheDocument();
    expect(dialog.queryByLabelText("Payload (base64)")).not.toBeInTheDocument();
    await dialog.findByRole("option", { name: "reporting" });
    expect(dialog.queryByRole("option", { name: "other" })).not.toBeInTheDocument();
    expect(dialog.queryByRole("option", { name: "old" })).not.toBeInTheDocument();
    await user.selectOptions(dialog.getByLabelText("Target ID"), "reporting");
    // One allowed role is no choice, so the form does not ask for it.
    expect(dialog.queryByLabelText("Role")).not.toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Request review" }));
    expect(apiMock.requestPAMSession).not.toHaveBeenCalled();
    await user.type(dialog.getByLabelText("Reason"), "Read weekly totals");
    await user.click(dialog.getByRole("button", { name: "Request review" }));
    await waitFor(() =>
      expect(apiMock.requestPAMSession).toHaveBeenCalledWith(
        {
          request_id: expect.any(String),
          target_type: "postgres",
          target_id: "reporting",
          role: "readonly",
          reason: "Read weekly totals",
          method: "browser_session",
          payload_base64: "",
        },
        expect.any(String),
      ),
    );
    expect(apiMock.openPAMSession).not.toHaveBeenCalled();
  });

  it("drops a one-time credential that arrives after its request dialog has closed", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    apiMock.requestPAMSession.mockResolvedValue({
      request_id: "22222222-2222-4222-8222-222222222222",
      approval_request_id: "33333333-3333-4333-8333-333333333333",
      intent_digest: "reviewed-command",
      status: "approved",
      approval_count: 2,
      required_approvals: 2,
      target_type: "postgres",
      target_id: "late-database",
      role: "readonly",
    });
    let finish!: () => void;
    apiMock.openPAMSession.mockImplementation(
      () =>
        new Promise((resolve) => {
          finish = () =>
            resolve({
              id: "44444444-4444-4444-8444-444444444444",
              target_type: "postgres",
              target_id: "late-database",
              role: "readonly",
              status: "active",
              subject: "operator",
              requested_by: "operator",
              started_at: "2026-10-08T10:00:00Z",
              expires_at: "2026-10-08T10:10:00Z",
              postgres: { username: "temporary", dsn: "example-only" },
            });
        }),
    );
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    const start = await screen.findByRole("button", { name: "Request privileged session" });
    await user.click(start);
    const form = within(screen.getByRole("dialog", { name: "Request privileged session" }));
    for (const [name, value] of [
      ["Target ID", "late-database"],
      ["Role", "readonly"],
      ["Method", "oidc"],
      ["Payload (base64)", "Z2VudWluZQ=="],
    ]) {
      await user.type(form.getByRole("textbox", { name }), value);
    }
    await user.click(form.getByRole("button", { name: "Request review" }));
    await user.click(await form.findByRole("button", { name: "Activate approved session" }));
    await waitFor(() => expect(apiMock.openPAMSession).toHaveBeenCalledTimes(1));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await user.click(start);
    finish();
    expect(await screen.findByText("late-database")).toBeInTheDocument();
    const reopened = within(screen.getByRole("dialog", { name: "Request privileged session" }));
    expect(reopened.queryByRole("button", { name: "Reveal one-time credential" })).not.toBeInTheDocument();
    expect(reopened.getByRole("textbox", { name: "Target ID" })).toHaveValue("");
    expect(apiMock.openPAMSession).toHaveBeenCalledTimes(1);
  });

  it("requests review before creating access and clears the one-time database credential on close", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    let reviewCount = 0;
    apiMock.pamRequestProgress.mockImplementation(async () => ({
      request_id: "22222222-2222-4222-8222-222222222222",
      approval_request_id: "33333333-3333-4333-8333-333333333333",
      intent_digest: "reviewed-command",
      status: reviewCount === 2 ? "approved" : "pending",
      approval_count: reviewCount,
      required_approvals: 2,
      expires_at: "2026-10-08T10:05:00Z",
    }));
    apiMock.requestPAMSession.mockResolvedValue({
      request_id: "22222222-2222-4222-8222-222222222222",
      approval_request_id: "33333333-3333-4333-8333-333333333333",
      intent_digest: "reviewed-command",
      status: "pending",
      approval_count: 0,
      required_approvals: 2,
      target_type: "postgres",
      target_id: "incident-db",
      role: "readonly",
    });
    apiMock.openPAMSession.mockResolvedValue({
      id: "44444444-4444-4444-8444-444444444444",
      target_type: "postgres",
      target_id: "incident-db",
      role: "readonly",
      status: "active",
      subject: "operator",
      requested_by: "operator",
      started_at: "2026-10-08T10:00:00Z",
      expires_at: "2026-10-08T10:10:00Z",
      postgres: { username: "trstctl_pam_readonly", dsn: "postgres://one-time-secret@localhost/lab" },
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const dialog = screen.getByRole("dialog", { name: "Request privileged session" });
    await user.type(within(dialog).getByRole("textbox", { name: "Target ID" }), "incident-db");
    await user.type(within(dialog).getByRole("textbox", { name: "Role" }), "readonly");
    await user.type(within(dialog).getByRole("textbox", { name: "Method" }), "oidc");
    await user.type(within(dialog).getByRole("textbox", { name: "Payload (base64)" }), "Z2VudWluZQ==");
    await user.click(within(dialog).getByRole("button", { name: "Request review" }));
    await waitFor(() => expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(1));
    expect(apiMock.openPAMSession).not.toHaveBeenCalled();
    expect(within(dialog).queryByText(/one-time-secret/)).not.toBeInTheDocument();
    await waitFor(() => expect(apiMock.pamRequestProgress).toHaveBeenCalledTimes(1));
    expect(within(dialog).getByText("0/2")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Activate approved session" })).toBeDisabled();
    reviewCount = 1;
    await user.click(within(dialog).getByRole("button", { name: "Refresh approval status" }));
    expect(await within(dialog).findByText("1/2")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Activate approved session" })).toBeDisabled();
    reviewCount = 2;
    await user.click(within(dialog).getByRole("button", { name: "Refresh approval status" }));
    expect(await within(dialog).findByText("2/2")).toBeInTheDocument();
    expect(within(dialog).getByText("Review complete. Activate this session before the request expires.")).toBeInTheDocument();
    expect(within(dialog).queryByText(/Ask 2 different custodian/)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Activate approved session" }));
    expect(await within(dialog).findByText("Session opened")).toBeInTheDocument();
    expect(within(dialog).queryByText(/one-time-secret/)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Reveal one-time credential" }));
    expect(within(dialog).getByText("postgres://one-time-secret@localhost/lab")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Hide credential" }));
    expect(within(dialog).queryByText(/one-time-secret/)).not.toBeInTheDocument();
    const activation = apiMock.openPAMSession.mock.calls[0][0];
    expect(activation.approval_request_id).toBe("33333333-3333-4333-8333-333333333333");
    expect(activation.intent_digest).toBe("reviewed-command");
    expect(activation.request_id).toBe(apiMock.requestPAMSession.mock.calls[0][0].request_id);
    expect(apiMock.requestPAMSession.mock.calls[0][1]).toBe(`pam-request-${activation.request_id}`);
    expect(apiMock.openPAMSession.mock.calls[0][1]).toBe(`pam-activate-${activation.request_id}`);
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(screen.queryByText(/one-time-secret/)).not.toBeInTheDocument();
  });

  it.each(["workload", "personal"])("opens an SSH gateway for the CLI without a requester key using %s proof", async (identity) => {
    authFixture.subject = "reporter";
    authFixture.readSessions = true;
    const user = userEvent.setup();
    apiMock.pamTargets.mockResolvedValue({
      items: [
        { id: "direct", target_type: "ssh", enabled: true, allow_personal_sessions: true },
        {
          id: "bastion",
          target_type: "ssh",
          enabled: true,
          allow_personal_sessions: identity === "personal",
          gateway_agent_id: "gw",
          gateway_address: "gw.example:7443",
        },
      ],
    });
    const review = { approval_request_id: "ssh-review", intent_digest: "reviewed-ssh", required_approvals: 2 };
    apiMock.requestPAMSession.mockResolvedValue({ ...review, request_id: "ssh-request", status: "pending", approval_count: 0 });
    apiMock.pamRequestProgress.mockResolvedValue({ ...review, status: "approved", approval_count: 2 });
    apiMock.openPAMSession.mockResolvedValue({
      id: "77777777-7777-4777-8777-777777777777",
      target_type: "ssh",
      target_id: "bastion",
      role: "user",
      status: "active",
      subject: "reporter",
      requested_by: "reporter",
      started_at: "2026-11-05T10:00:00Z",
      expires_at: "2026-11-05T10:10:00Z",
      delivery: "gateway",
      gateway: { agent_id: "gw", address: "gw.example:7443", spiffe_id: "spiffe://t/agent/gw", ticket: "one-time-fixture" },
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const form = within(screen.getByRole("dialog", { name: "Request privileged session" }));
    if (identity === "personal") await user.click(form.getByRole("button", { name: "Use my sign-in" }));
    await user.selectOptions(form.getByLabelText("Target type"), "ssh");
    const target = form.getByLabelText("Target ID");
    if (identity === "personal") {
      await form.findByRole("option", { name: "bastion" });
      await user.selectOptions(target, "bastion");
      expect(form.queryByLabelText("Role")).not.toBeInTheDocument();
    } else {
      await user.type(target, "direct");
      await user.type(form.getByLabelText("SSH public key"), "old-public-key");
      await user.clear(target);
      await user.type(target, "bastion");
      await user.type(form.getByLabelText("Role"), "user");
      await user.type(form.getByLabelText("Method"), "oidc");
      await user.type(form.getByLabelText("Payload (base64)"), "YWJj");
    }
    expect(await form.findByText(/gateway creates the SSH key/i)).toBeVisible();
    expect(form.queryByLabelText("SSH public key")).not.toBeInTheDocument();
    expect(form.getByRole("checkbox", { name: /Open in the browser/ })).not.toBeChecked();
    await user.type(form.getByLabelText("Account on the server"), "reporter");
    await user.type(form.getByLabelText("Reason"), "Check a report");
    await user.click(form.getByRole("button", { name: "Request review" }));
    const activate = await form.findByRole("button", { name: "Activate approved session" });
    await waitFor(() => expect(activate).toBeEnabled());
    const request = apiMock.requestPAMSession.mock.calls[0][0];
    expect(request).toMatchObject({ target_type: "ssh", target_id: "bastion", ssh_principal: "reporter", role: "user" });
    expect(request.method).toBe(identity === "personal" ? "browser_session" : "oidc");
    expect(request).not.toHaveProperty("ssh_public_key");
    await user.click(activate);
    expect(await form.findByText("Session opened")).toBeVisible();
    expect(apiMock.openPAMSession.mock.calls[0][0]).toEqual({ ...request, approval_request_id: "ssh-review", intent_digest: "reviewed-ssh" });
    expect(form.queryByText("one-time-fixture")).not.toBeInTheDocument();
    expect(form.getByRole("button", { name: "Reveal one-time credential" })).toBeEnabled();
    expect(form.queryByRole("button", { name: "Open terminal" })).not.toBeInTheDocument();
  });

  it("requires a direct SSH key after leaving a gateway, ignoring other protocols and disabled gateways", async () => {
    authFixture.subject = "reporter";
    authFixture.readSessions = true;
    const user = userEvent.setup();
    const gateway = { gateway_agent_id: "gw", gateway_address: "gw.example:7443" };
    const review = { approval_request_id: "direct-review", intent_digest: "direct", status: "pending", approval_count: 0, required_approvals: 2 };
    apiMock.requestPAMSession.mockResolvedValue({ ...review, request_id: "local-request" });
    apiMock.pamRequestProgress.mockResolvedValue(review);
    apiMock.pamTargets.mockResolvedValue({
      items: [
        { id: "via", target_type: "ssh", enabled: true, ...gateway },
        { id: "local", target_type: "postgres", enabled: true, ...gateway },
        { id: "local", target_type: "ssh", enabled: true },
        { id: "old", target_type: "ssh", enabled: false, ...gateway },
      ],
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const form = within(screen.getByRole("dialog", { name: "Request privileged session" }));
    await user.selectOptions(form.getByLabelText("Target type"), "ssh");
    const target = form.getByLabelText("Target ID");
    await user.type(target, "old");
    await user.type(form.getByLabelText("SSH public key"), "previous-key");
    await user.clear(target);
    await user.type(target, "via");
    expect(await form.findByText(/gateway creates the SSH key/i)).toBeVisible();
    await user.clear(target);
    await user.type(target, "local");
    expect(form.getByLabelText("SSH public key")).toHaveValue("");
    await user.type(form.getByLabelText("Role"), "user");
    await user.type(form.getByLabelText("Method"), "oidc");
    await user.type(form.getByLabelText("Payload (base64)"), "YWJj");
    await user.click(form.getByRole("button", { name: "Request review" }));
    expect(await form.findByText("Enter the SSH public key to certify.")).toBeVisible();
    expect(apiMock.requestPAMSession).not.toHaveBeenCalled();
    await user.type(form.getByRole("textbox", { name: /SSH public key/ }), "direct-public-key");
    await user.click(form.getByRole("button", { name: "Request review" }));
    await waitFor(() => expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(1));
    expect(apiMock.requestPAMSession.mock.calls[0][0]).toMatchObject({ target_id: "local", target_type: "ssh", ssh_public_key: "direct-public-key" });
  });

  it("opens an SSH session for the browser with no key and offers its terminal (A259)", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    apiMock.pamRequestProgress.mockResolvedValue({
      request_id: "55555555-5555-4555-8555-555555555555",
      approval_request_id: "66666666-6666-4666-8666-666666666666",
      intent_digest: "reviewed-ssh",
      status: "approved",
      approval_count: 2,
      required_approvals: 2,
      expires_at: "2026-11-05T10:05:00Z",
    });
    apiMock.requestPAMSession.mockResolvedValue({
      request_id: "55555555-5555-4555-8555-555555555555",
      approval_request_id: "66666666-6666-4666-8666-666666666666",
      intent_digest: "reviewed-ssh",
      status: "pending",
      approval_count: 0,
      required_approvals: 2,
      target_type: "ssh",
      target_id: "bastion",
      role: "user",
    });
    apiMock.openPAMSession.mockResolvedValue({
      id: "77777777-7777-4777-8777-777777777777",
      target_type: "ssh",
      target_id: "bastion",
      role: "user",
      status: "active",
      subject: "operator",
      requested_by: "operator",
      started_at: "2026-11-05T10:00:00Z",
      expires_at: "2026-11-05T10:10:00Z",
      delivery: "gateway",
      gateway: { agent_id: "gw", address: "gw.internal:7443", spiffe_id: "spiffe://t/agent/gw" },
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const dialog = screen.getByRole("dialog", { name: "Request privileged session" });
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Target type" }), "ssh");
    await user.click(within(dialog).getByRole("checkbox", { name: /Open in the browser/ }));
    expect(within(dialog).queryByRole("textbox", { name: "SSH public key" })).not.toBeInTheDocument();
    await user.type(within(dialog).getByRole("textbox", { name: "Target ID" }), "bastion");
    await user.type(within(dialog).getByRole("textbox", { name: "Role" }), "user");
    await user.type(within(dialog).getByRole("textbox", { name: "Method" }), "oidc");
    await user.type(within(dialog).getByRole("textbox", { name: "Payload (base64)" }), "Z2VudWluZQ==");
    await user.click(within(dialog).getByRole("button", { name: "Request review" }));
    await waitFor(() => expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(1));
    expect(apiMock.requestPAMSession.mock.calls[0][0]).not.toHaveProperty("ssh_public_key");
    await user.click(await within(dialog).findByRole("button", { name: "Activate approved session" }));
    expect(await within(dialog).findByText("Session opened")).toBeInTheDocument();
    expect(apiMock.openPAMSession.mock.calls[0][0].browser).toBe(true);
    await user.click(within(dialog).getByRole("button", { name: "Open terminal" }));
    expect(within(dialog).getByText("terminal on 77777777-7777-4777-8777-777777777777")).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Reveal one-time credential" })).not.toBeInTheDocument();
    expect(apiMock.pamSession).not.toHaveBeenCalled();
  });

  it.each([
    ["kubernetes", 600],
    ["aws", 900],
    ["aws-console", 900],
  ] as const)("explains the minimum for %s before sending a privileged access request", async (kind, seconds) => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const dialog = screen.getByRole("dialog", { name: "Request privileged session" });
    const type = within(dialog).getByRole("combobox", { name: "Target type" });
    await user.selectOptions(type, kind);
    const ttl = within(dialog).getByRole("spinbutton", { name: /TTL seconds/ });
    expect(ttl).toHaveAttribute("min", String(seconds));
    expect(within(dialog).getByText(new RegExp("At least " + seconds + " seconds"))).toBeInTheDocument();
    await user.type(within(dialog).getByRole("textbox", { name: "Target ID" }), "lab");
    await user.type(within(dialog).getByRole("textbox", { name: "Role" }), "reader");
    await user.type(within(dialog).getByRole("textbox", { name: "Method" }), "oidc");
    await user.type(within(dialog).getByRole("textbox", { name: "Payload (base64)" }), "Z2VudWluZQ==");
    await user.type(ttl, String(seconds - 1));
    expect(ttl).toBeInvalid();
    await user.click(within(dialog).getByRole("button", { name: "Request review" }));
    expect(apiMock.requestPAMSession).not.toHaveBeenCalled();
    await user.clear(ttl);
    await user.type(ttl, String(seconds));
    expect(ttl).toBeValid();
    await user.selectOptions(type, "postgres");
    expect(ttl).toHaveAttribute("min", "1");
    expect(within(dialog).queryByText(new RegExp("At least " + seconds + " seconds"))).not.toBeInTheDocument();
  });

  it("opens a Kubernetes session for the browser and its terminal in a listed pod (A259, A259-L4)", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    const review = {
      request_id: "88888888-8888-4888-8888-888888888888",
      approval_request_id: "99999999-9999-4999-8999-999999999999",
      intent_digest: "reviewed-kubernetes",
      approval_count: 2,
      required_approvals: 2,
    };
    authFixture.readSessions = true;
    const current = {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      status: "active",
      target_type: "kubernetes",
      target_id: "k8s",
      role: "operator",
      requested_by: "operator",
      subject: "operator",
      delivery: "gateway",
      expires_at: "2026-11-05T10:10:00Z",
    };
    apiMock.pamSession.mockResolvedValue(current);
    apiMock.listPAMSessionPods.mockResolvedValue({ namespace: "team-a", pods: [{ name: "web-0", phase: "Running", containers: ["app"] }] });
    apiMock.pamRequestProgress.mockResolvedValue({ ...review, status: "approved", expires_at: "2026-11-05T10:05:00Z" });
    apiMock.requestPAMSession.mockResolvedValue({
      ...review,
      status: "pending",
      approval_count: 0,
      target_type: "kubernetes",
      target_id: "k8s",
      role: "operator",
    });
    apiMock.openPAMSession.mockResolvedValue({
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      target_type: "kubernetes",
      target_id: "k8s",
      role: "operator",
      status: "active",
      subject: "operator",
      requested_by: "operator",
      started_at: "2026-11-05T10:00:00Z",
      expires_at: "2026-11-05T10:10:00Z",
      delivery: "gateway",
      gateway: { agent_id: "gw", address: "gw.internal:7443", spiffe_id: "spiffe://t/agent/gw" },
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const dialog = screen.getByRole("dialog", { name: "Request privileged session" });
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Target type" }), "kubernetes");
    await user.click(within(dialog).getByRole("checkbox", { name: /Open in the browser/ }));
    await user.type(within(dialog).getByRole("textbox", { name: "Target ID" }), "k8s");
    await user.type(within(dialog).getByRole("textbox", { name: "Role" }), "operator");
    await user.type(within(dialog).getByRole("textbox", { name: "Method" }), "oidc");
    await user.type(within(dialog).getByRole("textbox", { name: "Payload (base64)" }), "Z2VudWluZQ==");
    await user.click(within(dialog).getByRole("button", { name: "Request review" }));
    await waitFor(() => expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(1));
    expect(apiMock.requestPAMSession.mock.calls[0][0]).toMatchObject({ target_type: "kubernetes", target_id: "k8s", role: "operator" });
    await user.click(await within(dialog).findByRole("button", { name: "Activate approved session" }));
    expect(await within(dialog).findByText("Session opened")).toBeInTheDocument();
    expect(apiMock.openPAMSession.mock.calls[0][0].browser).toBe(true);
    expect(await within(dialog).findByRole("combobox", { name: "Pod" })).toHaveValue("web-0");
    expect(within(dialog).getByRole("textbox", { name: "Namespace" })).toHaveValue("team-a");
    await user.click(within(dialog).getByRole("button", { name: "Open terminal" }));
    expect(within(dialog).getByText("terminal on aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Reveal one-time credential" })).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/Copy this credential now/)).not.toBeInTheDocument();
    expect(apiMock.pamSession).toHaveBeenCalledWith(current.id);
    const refresh = within(dialog).getByRole("button", { name: "Refresh session status" });
    apiMock.pamSession.mockResolvedValue({ ...current, status: "revoking", revocation_requested_at: "2026-11-05T10:03:00Z" });
    await user.click(refresh);
    expect(await within(dialog).findByText(/Revocation requested. Waiting for target confirmation/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/terminal on/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText("Session opened")).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Open terminal" })).not.toBeInTheDocument();
    apiMock.pamSession.mockResolvedValue({ ...current, status: "revoked", gateway_end: { ended: "recalled", ended_at: "2026-11-05T10:03:01Z" } });
    await user.click(refresh);
    expect(await within(dialog).findByText(/The gateway confirmed that it ended this connection/)).toBeInTheDocument();
    expect(apiMock.listPAMSessionPods).toHaveBeenCalledTimes(1);
  });

  it("opens a Redis session for the browser and its database console takes a command (A259-L5)", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    const review = {
      request_id: "77777777-7777-4777-8777-777777777777",
      approval_request_id: "66666666-6666-4666-8666-666666666666",
      intent_digest: "reviewed-redis",
      approval_count: 2,
      required_approvals: 2,
    };
    apiMock.pamRequestProgress.mockResolvedValue({ ...review, status: "approved", expires_at: "2026-11-05T10:05:00Z" });
    apiMock.requestPAMSession.mockResolvedValue({
      ...review,
      status: "pending",
      approval_count: 0,
      target_type: "redis",
      target_id: "cache",
      role: "redis-writer",
    });
    apiMock.openPAMSession.mockResolvedValue({
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      target_type: "redis",
      target_id: "cache",
      role: "redis-writer",
      status: "active",
      subject: "operator",
      requested_by: "operator",
      started_at: "2026-11-05T10:00:00Z",
      expires_at: "2026-11-05T10:10:00Z",
      delivery: "gateway",
      gateway: { agent_id: "gw", address: "gw.internal:7443", spiffe_id: "spiffe://t/agent/gw" },
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Request privileged session" }));
    const dialog = screen.getByRole("dialog", { name: "Request privileged session" });
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Target type" }), "redis");
    await user.click(within(dialog).getByRole("checkbox", { name: /Open in the browser/ }));
    await user.type(within(dialog).getByRole("textbox", { name: "Target ID" }), "cache");
    await user.type(within(dialog).getByRole("textbox", { name: "Role" }), "redis-writer");
    await user.type(within(dialog).getByRole("textbox", { name: "Method" }), "oidc");
    await user.type(within(dialog).getByRole("textbox", { name: "Payload (base64)" }), "Z2VudWluZQ==");
    await user.click(within(dialog).getByRole("button", { name: "Request review" }));
    await waitFor(() => expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(1));
    await user.click(await within(dialog).findByRole("button", { name: "Activate approved session" }));
    expect(await within(dialog).findByText("Session opened")).toBeInTheDocument();
    expect(apiMock.openPAMSession.mock.calls[0][0].browser).toBe(true);
    await user.click(within(dialog).getByRole("button", { name: "Open database console" }));
    expect(within(dialog).getByRole("textbox", { name: "Command" })).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox", { name: "SQL" })).not.toBeInTheDocument();
  });

  it("labels missing historical PAM attestation evidence without inventing a verification time", async () => {
    const user = userEvent.setup();
    apiMock.pamSessions.mockResolvedValue({
      items: [
        {
          id: "44444444-4444-4444-8444-444444444444",
          target_type: "postgres",
          target_id: "incident-db",
          role: "readonly",
          status: "expired",
          subject: "legacy-workload",
          requested_by: "operator",
          started_at: "2026-10-08T10:00:00Z",
          expires_at: "2026-10-08T10:10:00Z",
        },
      ],
    });
    renderPage("privileged");
    await screen.findByRole("heading", { level: 1, name: "Privileged access" });
    await user.click(await screen.findByRole("button", { name: "Details" }));
    const dialog = screen.getByRole("dialog", { name: /Privileged session/ });
    expect(within(dialog).getByText("Verified attestation details were not retained for this earlier session.")).toBeInTheDocument();
    expect(within(dialog).queryByText(/0001-01-01/)).not.toBeInTheDocument();
  });

  // M1-L2: the roster shows each person's last recorded browser sign-in and
  // its network, and says when none is recorded.
  it("shows each person's last browser sign-in in the roster (M1-L2)", async () => {
    apiMock.members.mockResolvedValue({
      items: [
        { ...member, last_sign_in_at: "2026-11-14T09:30:00Z", last_sign_in_network: "203.0.113.0/24" },
        { ...member, subject: "auditor@example.test", display_name: "Audit Person", email: "auditor@example.test" },
      ],
    });
    renderPage();
    const header = await screen.findByRole("columnheader", { name: "Last sign-in" });
    const table = header.closest("table") as HTMLTableElement;
    expect(within(table).getByText("from 203.0.113.0/24")).toBeInTheDocument();
    expect(within(table).getByText("None recorded")).toBeInTheDocument();
  });

  // M1-L4: a sign-in seeded from the session store says where it came from.
  it("says a seeded sign-in came from the session store (M1-L4)", async () => {
    apiMock.members.mockResolvedValue({ items: [{ ...member, last_sign_in_at: "2026-11-01T08:00:00Z", last_sign_in_seeded: true }] });
    renderPage();
    const header = await screen.findByRole("columnheader", { name: "Last sign-in" });
    const table = header.closest("table") as HTMLTableElement;
    expect(within(table).getByText("From the session store, before usage began")).toBeInTheDocument();
    expect(within(table).queryByText(/^from /)).not.toBeInTheDocument();
  });

  it.each([
    ["unresolved", undefined],
    ["viewer", ["access:read"]],
    ["writer without assignment", ["access:write", "access:read"]],
    ["assigner without write", ["access:role.assign", "access:read"]],
  ] as const)("keeps roster details readable without offering membership mutations to %s", async (_name, grants) => {
    if (grants) {
      authFixture.subject = "inspector";
      authFixture.grants = [...grants];
    }
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("SSO groups and role bindings", { exact: true }));
    const roster = await screen.findByRole("region", { name: "People and role bindings table" });
    expect(await within(roster).findByText(member.display_name)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add person" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Offboard person" })).toBeNull();
    expect(within(roster).queryByRole("button", { name: /Edit roles for/ })).toBeNull();
    expect(screen.queryByText(/choose Edit roles to update/i)).toBeNull();
    expect(screen.getByText(/Membership changes require/)).toBeVisible();
    expect(apiMock.upsertMember).not.toHaveBeenCalled();
    expect(apiMock.offboardMember).not.toHaveBeenCalled();
  });

  it("discards elevated roles on cancel and between editing an existing person and adding another", async () => {
    useMemberEditorFixture();
    authFixture.grants = ["*"];
    apiMock.accessRoles.mockResolvedValue({
      items: [
        { name: "admin", permissions: ["*"] },
        { name: "operator", permissions: ["access:read"] },
      ],
    });
    apiMock.members.mockResolvedValue({ items: [{ ...member, roles: ["admin"] }] });
    const user = userEvent.setup();
    renderPage();
    const add = await screen.findByRole("button", { name: "Add person" });
    await user.click(add);
    const dialog = screen.getByRole("dialog", { name: "Add person" });
    await user.click(within(dialog).getByRole("checkbox", { name: "admin" }));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(add);
    expect(screen.getByRole("checkbox", { name: "admin" })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: "operator" })).toBeChecked();
    await user.keyboard("{Escape}");
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Edit roles for " + member.subject }));
    expect(screen.getByRole("checkbox", { name: "admin" })).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(add);
    expect(screen.getByRole("checkbox", { name: "admin" })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: "operator" })).toBeChecked();
    expect(screen.getByRole("textbox", { name: "Subject" })).toHaveValue("");
    expect(apiMock.upsertMember).not.toHaveBeenCalled();
  });

  it("asks how the person signs in when there is an identity provider, and goes straight to the invitation when there is none", async () => {
    useMemberEditorFixture();
    authFixture.grants = ["*"];
    authFixture.invite = true;
    apiMock.accessRoles.mockResolvedValue({ items: [{ name: "operator", permissions: ["access:read"] }] });
    apiMock.members.mockResolvedValue({ items: [] });
    const user = userEvent.setup();
    authFixture.provider = false;
    const first = renderPage();
    await user.click(await screen.findByRole("button", { name: "Add person" }));
    expect(await screen.findByLabelText("New local user name")).toBeInTheDocument();
    expect(screen.queryByText("How does this person sign in?")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Invite a local user" })).not.toBeInTheDocument();
    first.unmount();

    authFixture.provider = true;
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Add person" }));
    expect(await screen.findByText("How does this person sign in?")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /With a passphrase kept here/ }));
    await user.type(await screen.findByLabelText("New local user name"), "sam");
    // The link is shown once: a stray Escape does not take it away, the form's own button does.
    const answer = { invitation_id: "i-1", code: "one-time", username: "sam", role: "viewer" };
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(answer), { status: 201, headers: { "Content-Type": "application/json" } })));
    await user.selectOptions(screen.getByLabelText(/^Initial role/), "viewer");
    await user.click(screen.getByRole("button", { name: "Create invitation link" }));
    expect(await screen.findByText("Private invitation link")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.getByText("Private invitation link")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByText("Private invitation link")).not.toBeInTheDocument();
    vi.unstubAllGlobals();
    authFixture.invite = false;
    authFixture.provider = false;
  });

  it("never selects the first listed role as a fallback when operator is absent", async () => {
    useMemberEditorFixture();
    authFixture.grants = ["*"];
    apiMock.accessRoles.mockResolvedValue({ items: [{ name: "admin", permissions: ["*"] }] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Add person" }));
    const dialog = screen.getByRole("dialog", { name: "Add person" });
    expect(within(dialog).getByRole("checkbox", { name: "admin" })).not.toBeChecked();
    await user.type(within(dialog).getByRole("textbox", { name: "Subject" }), "person");
    expect(within(dialog).getByRole("button", { name: "Add person" })).toBeDisabled();
  });

  it("keeps the caller out of the removal list and clears the target, reason and consent after cancellation", async () => {
    useMemberEditorFixture();
    apiMock.members.mockResolvedValue({ items: [member, { ...member, subject: authFixture.subject, display_name: "Current user" }] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("SSO groups and role bindings", { exact: true }));
    const action = await screen.findByRole("button", { name: "Offboard person" });
    await user.click(action);
    const dialog = screen.getByRole("alertdialog");
    expect(within(dialog).queryByRole("option", { name: "Current user" })).toBeNull();
    await user.selectOptions(within(dialog).getByRole("combobox"), member.subject);
    await user.type(within(dialog).getByRole("textbox"), "Old draft");
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(action);
    const next = within(screen.getByRole("alertdialog"));
    expect(next.getByRole("combobox")).toHaveValue("");
    expect(next.getByRole("textbox")).toHaveValue("");
    expect(next.getByRole("checkbox")).not.toBeChecked();
    expect(apiMock.offboardMember).not.toHaveBeenCalled();
  });

  it("distinguishes a new refusal from an outage and rechecks the same account when access data is refreshed", async () => {
    useMemberEditorFixture();
    const session = { subject: authFixture.subject, tenant_id: "tenant-a", permissions: ["access:read"] };
    apiMock.upsertMember.mockRejectedValueOnce(new ApiError(403, JSON.stringify({ detail: "private-name" })));
    apiMock.me.mockResolvedValueOnce(session).mockResolvedValueOnce({ ...session, permissions: ["*"] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Add person" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.type(dialog.getByRole("textbox", { name: "Subject" }), "person");
    await user.click(dialog.getByRole("button", { name: "Add person" }));
    expect(await dialog.findByText(/Permission denied/)).toBeVisible();
    expect(screen.queryByText(/private-name|People and roles are unavailable/)).toBeNull();
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Refresh access data" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Add person" })).toBeNull());
    await user.click(screen.getByRole("button", { name: "Refresh access data" }));
    expect(await screen.findByRole("button", { name: "Add person" })).toBeEnabled();
    expect(apiMock.me).toHaveBeenCalledTimes(2);
    expect(apiMock.upsertMember).toHaveBeenCalledTimes(1);
  });

  it("checks authority over existing and proposed roles, including inherited grants", async () => {
    useMemberEditorFixture();
    apiMock.members.mockResolvedValue({
      items: [
        member,
        { ...member, subject: "root", roles: ["admin"] },
        { ...member, subject: "unknown", roles: ["missing"] },
        { ...member, subject: "directory", roles: [] },
      ],
    });
    apiMock.accessRoles.mockResolvedValue({
      items: [
        { name: "admin", permissions: ["*"] },
        { name: "issuer", permissions: ["certs:issue"] },
        { name: "operator", permissions: ["access:sessions.open"] },
      ],
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("SSO groups and role bindings", { exact: true }));
    expect(await screen.findByRole("button", { name: "Edit roles for " + member.subject })).toBeVisible();
    expect(screen.queryByRole("button", { name: /Edit roles for (root|unknown|directory)/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Offboard person" }));
    const removal = within(screen.getByRole("alertdialog"));
    expect(removal.getAllByRole("option").map((option) => (option as HTMLOptionElement).value)).toEqual(["", member.subject]);
    await user.click(removal.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Add person" }));
    const form = within(screen.getByRole("dialog"));
    expect(form.queryByRole("checkbox", { name: "admin" })).toBeNull();
    expect(form.queryByRole("checkbox", { name: "issuer" })).toBeNull();
    expect(form.getByRole("checkbox", { name: "operator" })).toBeChecked();
    await user.type(form.getByRole("textbox", { name: "Subject" }), "root");
    expect(form.getByRole("button", { name: "Add person" })).toBeDisabled();
    expect(apiMock.upsertMember).not.toHaveBeenCalled();
  });

  it("cannot borrow a different account's rights on refresh", async () => {
    useMemberEditorFixture();
    apiMock.me.mockResolvedValueOnce({ subject: "replacement", tenant_id: "tenant-a", permissions: ["*"] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Refresh access data" }));
    expect(await screen.findByText(/membership permissions could not be verified/i)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add person" })).toBeNull();
  });

  it("adds a person in a focused dialog and reads the roster back", async () => {
    useMemberEditorFixture();
    const user = userEvent.setup();
    renderPage();
    const trigger = await screen.findByRole("button", { name: "Add person" });
    await user.click(trigger);

    const dialog = screen.getByRole("dialog", { name: "Add person" });
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    await user.type(within(dialog).getByRole("textbox", { name: "Subject" }), member.subject);
    await user.type(within(dialog).getByRole("textbox", { name: "Display name" }), member.display_name);
    await user.type(within(dialog).getByRole("textbox", { name: "Email" }), member.email);
    expect(within(dialog).getByRole("checkbox", { name: "operator" })).toBeChecked();
    expect(within(dialog).getByRole("checkbox", { name: "auditor" })).not.toBeChecked();
    await user.click(within(dialog).getByRole("checkbox", { name: "auditor" }));
    await user.click(within(dialog).getByRole("button", { name: "Add person" }));

    await waitFor(() =>
      expect(apiMock.upsertMember).toHaveBeenCalledWith(
        member.subject,
        {
          display_name: member.display_name,
          email: member.email,
          roles: ["operator", "auditor"],
          source: "manual",
        },
        expect.any(String),
      ),
    );
    await waitFor(() => expect(apiMock.members).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole("dialog", { name: "Add person" })).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });

  it("preserves the local sign-in source and exact roles when saving only a contact email", async () => {
    useMemberEditorFixture();
    const user = userEvent.setup();
    const local = { ...member, subject: "local-operator", source: "local", email: "", roles: ["operator", "auditor"] };
    apiMock.members.mockResolvedValue({ items: [local] });
    renderPage();
    expect(screen.getByText(/choose Edit roles to update their contact email/i)).toBeVisible();
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    const roster = await screen.findByRole("region", { name: "People and role bindings table" });
    await user.click(within(roster).getByRole("button", { name: `Edit roles for ${local.subject}` }));
    const dialog = screen.getByRole("dialog", { name: "Edit person's roles" });
    const email = "primary@responder.test";
    await user.type(within(dialog).getByRole("textbox", { name: "Email" }), email);
    await user.click(within(dialog).getByRole("button", { name: "Save roles" }));
    await waitFor(() => expect(apiMock.upsertMember).toHaveBeenCalledTimes(1));
    expect(apiMock.upsertMember).toHaveBeenCalledWith(
      local.subject,
      {
        display_name: local.display_name,
        email,
        roles: local.roles,
        source: "local",
      },
      expect.any(String),
    );
  });

  const nextMember = { ...member, subject: "worker-51", email: "second@test.invalid" };
  async function openMore() {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("SSO groups and role bindings"));
    await screen.findByRole("button", { name: "Load more people" });
    return user;
  }

  it("searches the loaded roster by name, exact subject or email and explains when more pages remain", async () => {
    useMemberEditorFixture();
    apiMock.members.mockResolvedValueOnce({ items: [member], next_cursor: "cursor-a" }).mockResolvedValueOnce({ items: [nextMember] });
    const user = await openMore();
    const search = screen.getByLabelText("Search loaded people");
    await user.type(search, "WORKER-51");
    expect(screen.getByText(/no matches in the loaded people/i)).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(apiMock.members).toHaveBeenLastCalledWith({ includeOffboarded: true, limit: 50, cursor: "cursor-a" });
    expect(await screen.findByRole("button", { name: "Edit roles for worker-51" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Load more people" })).toBeNull();
    await user.clear(search);
    await user.type(search, "SECOND@test");
    expect(screen.queryByRole("button", { name: "Edit roles for " + member.subject })).toBeNull();
    await user.clear(search);
    await user.type(search, "example operator");
    expect(screen.getAllByRole("button", { name: /Edit roles for/ })).toHaveLength(2);
    await user.click(screen.getByRole("button", { name: "Offboard person" }));
    const removal = within(await screen.findByRole("alertdialog"));
    expect(removal.getByRole("option", { name: /worker-51/ })).toHaveValue("worker-51");
    expect(removal.getByRole("option", { name: /operator@example.test/ })).toHaveValue(member.subject);
    expect(apiMock.offboardMember).not.toHaveBeenCalled();
  });

  it("keeps a viewer read-only when the requested person first appears on a later page", async () => {
    authFixture.subject = "observer";
    authFixture.grants = ["access:read"];
    apiMock.members.mockResolvedValueOnce({ items: [member], next_cursor: "cursor-a" }).mockResolvedValueOnce({ items: [nextMember] });
    const user = await openMore();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(await screen.findByText("worker-51")).toBeVisible();
    expect(screen.queryByRole("button", { name: /Edit roles for/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Offboard person" })).toBeNull();
  });

  it.each([
    ["duplicate subject", { items: [member, nextMember], next_cursor: "b" }],
    ["wrong tenant", { items: [{ ...nextMember, tenant_id: "another" }] }],
    ["loop", { items: [nextMember], next_cursor: "a" }],
    ["empty continuation", { items: [], next_cursor: "b" }],
    ["duplicate within page", { items: [nextMember, nextMember] }],
  ])("stops on %s without exposing or counting the suspect page", async (_name, page) => {
    useMemberEditorFixture();
    apiMock.members.mockResolvedValueOnce({ items: [member], next_cursor: "a" }).mockResolvedValueOnce(page);
    const user = await openMore();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(await screen.findByText(/roster could not be verified/i)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Load more people" })).toBeNull();
    expect(screen.getByText(member.subject)).toBeVisible();
    expect(screen.queryByText("worker-51")).toBeNull();
  });

  it("rejects a continuation returning to an earlier cursor even with new subjects", async () => {
    useMemberEditorFixture();
    apiMock.members
      .mockResolvedValueOnce({ items: [member], next_cursor: "a" })
      .mockResolvedValueOnce({ items: [nextMember], next_cursor: "b" })
      .mockResolvedValueOnce({ items: [{ ...member, subject: "worker-52" }], next_cursor: "a" });
    const user = await openMore();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(await screen.findByText("worker-51")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(await screen.findByText(/roster could not be verified/i)).toBeVisible();
    expect(screen.queryByText("worker-52")).toBeNull();
  });

  it("preserves the first page on a temporary error and retries the same cursor once requested", async () => {
    useMemberEditorFixture();
    apiMock.members
      .mockResolvedValueOnce({ items: [member], next_cursor: "a" })
      .mockRejectedValueOnce(new Error("private detail"))
      .mockResolvedValueOnce({ items: [nextMember] });
    const user = await openMore();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(await screen.findByText(/could not load more people/i)).toBeVisible();
    expect(screen.queryByText("private detail")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    expect(await screen.findByText("worker-51")).toBeVisible();
    expect(apiMock.members.mock.calls[1]).toEqual(apiMock.members.mock.calls[2]);
  });

  it("discards a delayed next page after a role change refreshes the roster", async () => {
    useMemberEditorFixture();
    let resolve!: (v: unknown) => void;
    const page = new Promise((r) => {
      resolve = r;
    });
    apiMock.members
      .mockResolvedValueOnce({ items: [member], next_cursor: "a" })
      .mockReturnValueOnce(page)
      .mockResolvedValueOnce({ items: [{ ...member, roles: ["auditor"] }] });
    const user = await openMore();
    await user.click(screen.getByRole("button", { name: "Load more people" }));
    await user.click(screen.getByRole("button", { name: "Edit roles for " + member.subject }));
    const dialog = within(await screen.findByRole("dialog", { name: "Edit person's roles" }));
    await user.click(dialog.getByRole("checkbox", { name: "auditor" }));
    await user.click(dialog.getByRole("checkbox", { name: "operator" }));
    await user.click(dialog.getByRole("button", { name: "Save roles" }));
    await waitFor(() => expect(apiMock.members).toHaveBeenCalledTimes(3));
    await act(async () => {
      resolve({ items: [nextMember], next_cursor: "b" });
      await page;
    });
    expect(screen.queryByText("worker-51")).toBeNull();
    expect(screen.queryByRole("button", { name: "Load more people" })).toBeNull();
    expect(within(screen.getByRole("region", { name: "People and role bindings table" })).getByText("auditor")).toBeVisible();
  });

  it("edits an existing person's exact roles from the roster", async () => {
    useMemberEditorFixture();
    const user = userEvent.setup();
    apiMock.members.mockResolvedValue({ items: [{ ...member, roles: ["operator", "auditor"] }] });
    renderPage();
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    const roster = await screen.findByRole("region", { name: "People and role bindings table" });
    await user.click(within(roster).getByRole("button", { name: `Edit roles for ${member.subject}` }));
    const dialog = screen.getByRole("dialog", { name: "Edit person's roles" });
    expect(within(dialog).getByRole("textbox", { name: "Subject" })).toHaveValue(member.subject);
    expect(within(dialog).getByRole("textbox", { name: "Subject" })).toBeDisabled();
    expect(within(dialog).getByRole("checkbox", { name: "operator" })).toBeChecked();
    expect(within(dialog).getByRole("checkbox", { name: "auditor" })).toBeChecked();
    await user.click(within(dialog).getByRole("checkbox", { name: "operator" }));
    await user.click(within(dialog).getByRole("button", { name: "Save roles" }));
    await waitFor(() =>
      expect(apiMock.upsertMember).toHaveBeenCalledWith(
        member.subject,
        {
          display_name: member.display_name,
          email: member.email,
          roles: ["auditor"],
          source: "manual",
        },
        expect.any(String),
      ),
    );
    await waitFor(() => expect(apiMock.members).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole("dialog", { name: "Edit person's roles" })).not.toBeInTheDocument();
  });

  it("shows a member's live access keys while editing roles", async () => {
    useMemberEditorFixture();
    const user = userEvent.setup();
    apiMock.apiTokens
      .mockResolvedValueOnce({
        items: [{ id: "member-key-1", subject: member.subject, scopes: ["certs:read"], expires_at: "2026-12-01T00:00:00Z" }],
        next_cursor: "next-key",
      })
      .mockResolvedValueOnce({ items: [{ id: "member-key-2", subject: member.subject, scopes: ["access:read"] }] });
    renderPage();
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    const roster = await screen.findByRole("region", { name: "People and role bindings table" });
    await user.click(within(roster).getByRole("button", { name: `Edit roles for ${member.subject}` }));
    const dialog = screen.getByRole("dialog", { name: "Edit person's roles" });
    await waitFor(() => expect(apiMock.apiTokens).toHaveBeenCalledWith({ subject: member.subject, limit: 50 }));
    expect(await within(dialog).findByText("member-key-1")).toBeInTheDocument();
    expect(within(dialog).getByText("certs:read")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Load more access keys" }));
    await waitFor(() => expect(apiMock.apiTokens).toHaveBeenCalledWith({ subject: member.subject, limit: 50, cursor: "next-key" }));
    expect(await within(dialog).findByText("member-key-2")).toBeInTheDocument();
  });

  it("uses the full foreground token for small Add person labels and role guidance", async () => {
    useMemberEditorFixture();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Add person" }));

    const dialog = screen.getByRole("dialog", { name: "Add person" });
    for (const label of ["Subject", "Display name", "Email"]) {
      const labelText = within(dialog).getByText(label, { exact: true });
      expect(labelText).toHaveClass("text-foreground");
      expect(labelText).not.toHaveClass("text-muted-foreground");
    }
    const fieldset = dialog.querySelector("fieldset");
    expect(fieldset).not.toBeNull();
    expect(fieldset?.querySelector("legend")).toHaveClass("text-foreground");
    expect(fieldset?.querySelector(":scope > p")).toHaveClass("text-foreground");
  });

  it("requires an explicit confirmation before offboarding and durably reloads membership", async () => {
    useMemberEditorFixture();
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    await user.click(screen.getByRole("button", { name: "Offboard person" }));

    const dialog = screen.getByRole("alertdialog", { name: "Offboard a person?" });
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Person" }), member.subject);
    await user.type(within(dialog).getByRole("textbox", { name: "Reason" }), "Role ended");
    const confirm = within(dialog).getByRole("checkbox", { name: /ends the person's access at once/i });
    const offboard = within(dialog).getByRole("button", { name: "Offboard person" });
    expect(offboard).toBeDisabled();
    expect(apiMock.offboardMember).not.toHaveBeenCalled();

    await user.click(confirm);
    await user.click(offboard);
    await waitFor(() => expect(apiMock.offboardMember).toHaveBeenCalledWith(member.subject, { reason: "Role ended" }, expect.any(String)));
    await waitFor(() => expect(apiMock.members).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole("alertdialog", { name: "Offboard a person?" })).not.toBeInTheDocument();
    expect(
      screen.getByText(
        /Ended: 1 access key, 2 privileged sessions, 1 SSH certificate, 0 requests, 0 emergency responder entries, 1 secrets project membership/,
      ),
    ).toBeVisible();
  });

  it("reviews one exact access key even when two have the same subject and scopes", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    const meta = { tenant_id: "tenant-a", subject: member.subject, scopes: ["access:read"], created_at: "2026-08-20T10:00:00Z", minted_by: member.subject };
    const first = { ...meta, id: "key-a" };
    const last = { ...meta, id: "key-b" };
    apiMock.apiTokens
      .mockResolvedValueOnce({ items: [first], next_cursor: "remaining-keys" })
      .mockResolvedValueOnce({ items: [last] })
      .mockResolvedValue({ items: [first, { ...last, revoked_at: "2026-08-21T10:00:00Z" }] });
    apiMock.revokeAPIToken.mockResolvedValue(undefined);
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Load more access keys" }));
    expect(apiMock.apiTokens).toHaveBeenCalledWith({ includeRevoked: true, limit: 50, cursor: "remaining-keys" });
    const row = (id: string) => within(screen.getByText(id).closest("tr") as HTMLTableRowElement);
    const revoke = () => row("key-b").getByRole("button", { name: "Revoke" });
    await user.click(revoke());
    const review = within(screen.getByRole("alertdialog", { name: "Revoke this access key?" }));
    expect(review.getByText("key-b")).toBeInTheDocument();
    expect(review.queryByText("key-a")).not.toBeInTheDocument();
    expect(review.getByText(member.subject)).toBeInTheDocument();
    expect(review.getByText("access:read")).toBeInTheDocument();
    await user.click(review.getByRole("button", { name: "Cancel" }));
    expect(apiMock.revokeAPIToken).not.toHaveBeenCalled();
    expect(revoke()).toHaveFocus();
    await user.click(revoke());
    await user.click(screen.getByRole("button", { name: "Confirm revocation" }));
    await waitFor(() => expect(row("key-b").getByText(/^revoked$/i)).toBeInTheDocument());
    expect(apiMock.revokeAPIToken).toHaveBeenCalledExactlyOnceWith("key-b");
    expect(row("key-b").queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    expect(row("key-a").getByRole("button", { name: "Revoke" })).toBeEnabled();
  });

  it("asks to replace the access keys that end soon", async () => {
    const meta = { tenant_id: "tenant-a", subject: "nightly-pipeline", scopes: ["access:read"], created_at: "2026-08-20T10:00:00Z", minted_by: "" };
    const end = "2999-01-01T00:00:00Z";
    apiMock.apiTokens.mockResolvedValue({
      items: [
        { ...meta, id: "key-ends", expires_at: end, ends_soon: true },
        { ...meta, id: "key-lasts", expires_at: end, ends_soon: false },
        { ...meta, id: "key-gone", expires_at: end, ends_soon: true, revoked_at: "2026-08-21T10:00:00Z" },
      ],
    });
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    const row = async (id: string) => within((await screen.findByText(id)).closest("tr") as HTMLTableRowElement);
    expect((await row("key-ends")).getByText("Ends soon: replace it")).toBeInTheDocument();
    expect((await row("key-lasts")).queryByText("Ends soon: replace it")).toBeNull();
    expect((await row("key-gone")).queryByText("Ends soon: replace it")).toBeNull();
  });

  it("keeps denied key revocation separate from success and withholds server details", async () => {
    authFixture.subject = member.subject;
    apiMock.revokeAPIToken.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "unsafe test token detail" })));
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    await user.click(await screen.findByRole("button", { name: /^Revoke$/ }));
    await user.click(screen.getByRole("button", { name: "Confirm revocation" }));
    expect(await screen.findByText(/You do not have permission to revoke this key/i)).toBeInTheDocument();
    expect(screen.queryByText(/unsafe test token detail/)).not.toBeInTheDocument();
    expect(apiMock.revokeAPIToken).toHaveBeenCalledExactlyOnceWith("token-1");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(within(screen.getByText("token-1").closest("tr") as HTMLTableRowElement).getByText(/^active$/i)).toBeInTheDocument();
  });

  it("does not offer key revocation to a reader", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    const row = within((await screen.findByText("token-1")).closest("tr") as HTMLTableRowElement);
    expect(row.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    expect(apiMock.revokeAPIToken).not.toHaveBeenCalled();
  });

  it("checks the same ID when a revocation response is lost and avoids resubmission", async () => {
    authFixture.subject = member.subject;
    apiMock.revokeAPIToken.mockRejectedValue(new Error("private network error detail"));
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    await user.click(await screen.findByRole("button", { name: /^Revoke$/ }));
    await user.dblClick(screen.getByRole("button", { name: "Confirm revocation" }));
    expect(await screen.findByText(/Revocation could not be confirmed/)).toBeInTheDocument();
    expect(screen.queryByText(/private network error detail/)).not.toBeInTheDocument();
    expect(apiMock.revokeAPIToken).toHaveBeenCalledExactlyOnceWith("token-1");
    expect(apiMock.apiTokens).toHaveBeenCalledTimes(2);
    const row = within(screen.getByText("token-1").closest("tr") as HTMLTableRowElement);
    expect(row.getByText("Awaiting confirmation")).toBeInTheDocument();
    expect(row.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
  });

  it("offers the scopes that exist with their meaning, and refuses one that does not", async () => {
    authFixture.subject = member.subject;
    authFixture.grants = ["access:write", "access:read", "certs:read"];
    apiMock.accessRoles.mockResolvedValue({
      items: [
        { name: "viewer", permissions: ["access:read", "certs:read"] },
        { name: "operator", permissions: ["access:read", "access:write", "certs:read", "certs:issue"] },
      ],
    });
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Create access key" }));
    const dialog = within(screen.getByRole("dialog", { name: "Create access key" }));
    // Only what this person holds is offered, each with what it lets the holder do.
    expect(dialog.getByText("See certificates")).toBeInTheDocument();
    expect(dialog.queryByText("Approve and issue certificates")).not.toBeInTheDocument();
    await user.type(dialog.getByRole("textbox", { name: "Search scopes" }), "certificates");
    expect(dialog.getAllByRole("checkbox", { name: /certificates/i })).toHaveLength(1);
    await user.click(dialog.getByRole("checkbox", { name: /certificates/i }));
    expect(dialog.getByRole("textbox", { name: /^Scopes/ })).toHaveValue("access:read, certs:read");
    await user.type(dialog.getByRole("textbox", { name: /^Scopes/ }), ", approvals:read");
    expect(dialog.getByRole("alert")).toHaveTextContent("approvals:read is not a scope that exists");
    expect(dialog.getByRole("button", { name: "Create access key" })).toBeDisabled();
  });

  it("makes a key for an assistant under the assistant's own name, with read scopes", async () => {
    authFixture.subject = member.subject;
    authFixture.grants = ["access:write", "access:read", "certs:read"];
    apiMock.accessRoles.mockResolvedValue({ items: [{ name: "viewer", permissions: ["access:read", "certs:read"] }] });
    apiMock.createAPIToken.mockClear();
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Create access key" }));
    const dialog = within(screen.getByRole("dialog", { name: "Create access key" }));
    await user.click(dialog.getByRole("checkbox", { name: "This key is for an AI assistant" }));
    await user.type(dialog.getByRole("textbox", { name: /^Assistant name/ }), "chat");
    expect(dialog.getByRole("textbox", { name: /^Scopes/ })).toHaveValue("certs:read, access:read");
    expect(dialog.queryByRole("alert")).not.toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Create access key" }));
    await waitFor(() => expect(apiMock.createAPIToken).toHaveBeenCalledTimes(1));
    const [request] = apiMock.createAPIToken.mock.calls[0];
    expect(request).toMatchObject({ assistant: true, subject: "chat" });
    expect(request.scopes).toEqual(["certs:read", "access:read"]);
    expect(request.scopes.every((scope: string) => scope.endsWith(":read"))).toBe(true);
  });

  it("keeps reveal-once access-key creation behind the sessions detail layer", async () => {
    authFixture.subject = member.subject;
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("heading", { level: 1, name: "People and roles" });
    await user.click(screen.getByText("Access keys", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Create access key" }));

    const dialog = screen.getByRole("dialog", { name: "Create access key" });
    expect(within(dialog).getByRole("textbox", { name: "Subject" })).toHaveValue(member.subject);
    await user.click(within(dialog).getByRole("button", { name: "Create access key" }));
    await waitFor(() => expect(apiMock.createAPIToken).toHaveBeenCalledWith({ subject: member.subject, scopes: ["access:read"] }, expect.any(String)));
    expect(await within(dialog).findByText("Copy this key now. It will not be shown again.")).toBeInTheDocument();
    expect(within(dialog).getByText("token-2")).toBeInTheDocument();
    expect(within(dialog).queryByText("reveal-once-value")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Show" }));
    expect(within(dialog).getByText("reveal-once-value")).toBeInTheDocument();
  });
});
