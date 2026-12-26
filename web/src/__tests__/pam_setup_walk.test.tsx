import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AdminAccess } from "@/pages/AdminAccess";
import { REAUTH_MESSAGE } from "@/components/ReauthenticationNotice";
import { ReauthenticationRequiredError } from "@/lib/apiTransport";
import type { PAMAccessTemplate, PAMFolder, PAMSession, PAMTarget } from "@/lib/api";

// Privileged access from the console alone: a template made in the target form,
// the target, what is still missing, a change to it, a request, its approval,
// the session, ending it and the record. The approval itself happens on the
// Approvals page; here the server reports it.

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    apiTokens: vi.fn(),
    singleOperator: vi.fn(),
    pamSessions: vi.fn(),
    pamSession: vi.fn(),
    revokePAMSession: vi.fn(),
    pamTargets: vi.fn(),
    registerPAMTarget: vi.fn(),
    updatePAMTarget: vi.fn(),
    pamTemplates: vi.fn(),
    createPAMTemplate: vi.fn(),
    updatePAMTemplate: vi.fn(),
    deletePAMTemplate: vi.fn(),
    pamFolders: vi.fn(),
    savePAMFolder: vi.fn(),
    requestPAMSession: vi.fn(),
    pamRequestProgress: vi.fn(),
    openPAMSession: vi.fn(),
  },
}));
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({
    user: { subject: "person", tenant_id: "tenant-a", permissions: ["access:read", "access:write", "access:targets.write", "access:sessions.open"] },
  }),
}));
vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

let templates: PAMAccessTemplate[];
let folders: PAMFolder[];
let targets: PAMTarget[];
let sessions: PAMSession[];

const session: PAMSession = {
  id: "88888888-8888-4888-8888-888888888888",
  target_type: "postgres",
  target_id: "orders",
  role: "readonly",
  status: "active",
  subject: "person",
  requested_by: "person",
  reason: "On-call database access: Check a stuck order",
  started_at: "2026-11-07T18:30:00Z",
  expires_at: "2999-11-07T18:45:00Z",
};

function governance(alone: boolean) {
  return {
    available: true,
    configured: alone,
    enabled: alone,
    guidance: "",
    set_at: "",
    set_by: "",
    kinds: [
      {
        kind: "privileged_access",
        title: "Privileged access",
        may_approve_alone: alone,
        others_who_decide: alone ? [] : ["colleague"],
        you_can_decide: true,
        operations: [],
      },
    ],
  };
}

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  templates = [];
  folders = [];
  targets = [];
  sessions = [];
  apiMock.accessRoles.mockResolvedValue({ items: [] });
  apiMock.members.mockResolvedValue({ items: [] });
  apiMock.oidcMappingStatus.mockResolvedValue({ configured: false, mappings: [] });
  apiMock.apiTokens.mockResolvedValue({ items: [] });
  apiMock.pamSessions.mockImplementation(async () => ({ items: sessions }));
  apiMock.pamTargets.mockImplementation(async () => ({ items: targets }));
  apiMock.pamTemplates.mockImplementation(async () => ({ items: templates }));
  apiMock.pamFolders.mockImplementation(async () => ({ items: folders }));
  apiMock.createPAMTemplate.mockImplementation(async (input) => {
    const saved = { ...input, id: "11111111-2222-4333-8444-555555555555", revision: 1, saved_at: "2026-11-07T18:00:00Z" };
    templates = [saved];
    return saved;
  });
  apiMock.savePAMFolder.mockImplementation(async (name, input) => {
    const saved = { name, ...input, revision: 1, targets: 0 };
    folders = [saved];
    return saved;
  });
  apiMock.registerPAMTarget.mockImplementation(async (input) => {
    const saved = { ...input, source: "tenant", enabled: true, revision: 1 };
    targets = [saved];
    return saved;
  });
  apiMock.updatePAMTarget.mockImplementation(async (targetType, id, input) => {
    const saved = { ...input, id, target_type: targetType, source: "tenant", enabled: true, revision: input.revision + 1 };
    targets = [saved];
    return saved;
  });
  const pending = {
    request_id: "66666666-6666-4666-8666-666666666666",
    approval_request_id: "77777777-7777-4777-8777-777777777777",
    intent_digest: "reviewed",
    status: "approved",
    approval_count: 1,
    required_approvals: 1,
    expires_at: "2999-01-01T00:00:00Z",
    target_type: "postgres",
    target_id: "orders",
    role: "readonly",
  };
  apiMock.requestPAMSession.mockResolvedValue({ ...pending, status: "pending", approval_count: 0 });
  apiMock.pamRequestProgress.mockResolvedValue(pending);
  apiMock.openPAMSession.mockImplementation(async () => {
    sessions = [session];
    return { ...session, postgres: { username: "trstctl_1", dsn: "postgres://trstctl_1:shown-once@db.example.test/orders" } };
  });
  apiMock.pamSession.mockImplementation(async () => sessions[0]);
  apiMock.revokePAMSession.mockImplementation(async (_id, reason) => {
    sessions = [{ ...session, status: "revoked", ended_at: "2026-11-07T18:40:00Z", revocation_reason: reason, revocation_requested_by: "person" }];
    return sessions[0];
  });
});

async function openPage() {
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
  await screen.findByRole("heading", { level: 1, name: "People and roles" });
  await user.click(screen.getByText("Sessions and access keys", { exact: true }));
  return user;
}

describe.each([
  ["with a second person to approve", false],
  ["with one operator alone", true],
])("privileged access %s", (_name, alone) => {
  it("goes from a new template to the record of the ended session", async () => {
    apiMock.singleOperator.mockResolvedValue(governance(alone));
    const user = await openPage();

    await user.click(await screen.findByRole("button", { name: "Register target" }));
    const form = screen.getByRole("dialog", { name: "Register target" });
    await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "orders");
    await user.type(within(form).getByRole("combobox", { name: "PostgreSQL provider ID" }), "tenant-pg");

    await user.click(within(form).getByRole("button", { name: "Make a template" }));
    const template = screen.getByRole("dialog", { name: "Make a template" });
    await user.type(within(template).getByRole("textbox", { name: "Template name" }), "on-call");
    await user.type(within(template).getByRole("textbox", { name: "Reason on record" }), "On-call database access");
    await user.click(within(template).getByRole("button", { name: "Save template" }));
    await waitFor(() =>
      expect(apiMock.createPAMTemplate).toHaveBeenCalledWith(
        {
          name: "on-call",
          reason: "On-call database access",
          required_approvals: 1,
          max_ttl_seconds: 1800,
          require_recording: false,
          reauthenticate_within_seconds: 0,
        },
        expect.any(String),
      ),
    );
    expect(apiMock.savePAMFolder).toHaveBeenCalledWith("on-call", expect.objectContaining({ template_id: templates[0]?.id, revision: 0 }), expect.any(String));
    expect(await within(form).findByText(/^Template on-call: 1 approvals, up to 30 minutes/)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Register target" }));

    // The dialog closes, the target is on the page and the list says what is left.
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Register target" })).not.toBeInTheDocument());
    expect(await screen.findByText("Target orders registered.")).toBeInTheDocument();
    const missing = await screen.findByRole("list", { name: "Still missing before a request can work" });
    expect(within(missing).getByText(/personal sessions are off/)).toBeInTheDocument();
    expect(within(missing).queryByText(/No one else can approve/)).not.toBeInTheDocument();
    expect(within(missing).queryByText(/no access template/)).not.toBeInTheDocument();

    await user.click(within(missing).getByRole("button", { name: "Change orders" }));
    const change = screen.getByRole("dialog", { name: "Change target orders" });
    expect(within(change).getByRole("textbox", { name: "Target ID" })).toHaveAttribute("readonly");
    expect(within(change).getByRole("combobox", { name: "Target type" })).toBeDisabled();
    await user.click(within(change).getByRole("checkbox", { name: "Allow personal sessions" }));
    await user.click(within(change).getByRole("button", { name: "Save changes" }));
    await waitFor(() =>
      expect(apiMock.updatePAMTarget).toHaveBeenCalledWith(
        "postgres",
        "orders",
        { provider_id: "tenant-pg", allowed_roles: ["readonly"], folder: "on-call", allow_personal_sessions: true, revision: 1 },
        expect.any(String),
      ),
    );
    await waitFor(() => expect(screen.queryByRole("list", { name: "Still missing before a request can work" })).not.toBeInTheDocument());

    await user.click(screen.getByRole("button", { name: "Request privileged session" }));
    const request = screen.getByRole("dialog", { name: "Request privileged session" });
    await user.click(within(request).getByRole("button", { name: "Use my sign-in" }));
    await user.selectOptions(await within(request).findByRole("combobox", { name: "Target ID" }), "orders");
    await user.type(within(request).getByRole("textbox", { name: "Reason" }), "Check a stuck order");
    // A sign-in older than five minutes is renewed in its own window; the form
    // stays, and the same request goes out again by itself.
    const open = vi.spyOn(window, "open").mockReturnValue({} as Window);
    apiMock.requestPAMSession.mockRejectedValueOnce(new ReauthenticationRequiredError("{}", 300));
    await user.click(within(request).getByRole("button", { name: "Request review" }));
    await user.click(await within(request).findByRole("button", { name: "Sign in again" }));
    window.dispatchEvent(new MessageEvent("message", { data: { type: REAUTH_MESSAGE }, origin: window.location.origin }));
    await waitFor(() => expect(apiMock.requestPAMSession).toHaveBeenCalledTimes(2));
    expect(apiMock.requestPAMSession.mock.calls[1]).toEqual(apiMock.requestPAMSession.mock.calls[0]);
    open.mockRestore();
    await user.click(await within(request).findByRole("button", { name: "Refresh approval status" }));
    await user.click(await within(request).findByRole("button", { name: "Activate approved session" }));
    await user.click(await within(request).findByRole("button", { name: "Reveal one-time credential" }));
    expect(within(request).getByText(/shown-once/)).toBeInTheDocument();
    await user.click(within(request).getByRole("button", { name: "Close" }));
    await user.click(within(request).getByRole("button", { name: "I saved it. Close" }));

    await user.click(await screen.findByRole("button", { name: "Details" }));
    const detail = screen.getByRole("dialog", { name: /Privileged session/ });
    await user.type(within(detail).getByRole("textbox", { name: "Revocation reason" }), "Done");
    await user.click(within(detail).getByRole("button", { name: "Revoke this session" }));
    await waitFor(() => expect(apiMock.revokePAMSession).toHaveBeenCalledWith(session.id, "Done", expect.any(String)));
    expect(await within(detail).findByText(/Target removal confirmed/)).toBeInTheDocument();
    expect(within(detail).getByText("On-call database access: Check a stuck order")).toBeInTheDocument();
  });
});

it("says that nobody else can approve, and lets a template be changed and deleted", async () => {
  templates = [
    {
      id: "11111111-2222-4333-8444-555555555555",
      name: "on-call",
      reason: "On-call",
      required_approvals: 1,
      max_ttl_seconds: 90,
      require_recording: true,
      revision: 3,
      saved_at: "2026-11-07T18:00:00Z",
    },
  ];
  folders = [{ name: "databases", template_id: templates[0]!.id, revision: 1, targets: 1 } as PAMFolder];
  targets = [
    {
      id: "orders",
      target_type: "postgres",
      provider_id: "tenant-pg",
      allowed_roles: ["readonly"],
      folder: "databases",
      source: "tenant",
      enabled: true,
      revision: 1,
    },
  ];
  apiMock.singleOperator.mockResolvedValue({ ...governance(false), kinds: [{ ...governance(false).kinds[0], others_who_decide: [] }] });
  apiMock.updatePAMTemplate.mockImplementation(async (_id, input) => ({ ...input, revision: 4 }));
  apiMock.deletePAMTemplate.mockResolvedValue({});
  const user = await openPage();

  const missing = await screen.findByRole("list", { name: "Still missing before a request can work" });
  expect(await within(missing).findByText(/No one else can approve a request/)).toBeInTheDocument();
  expect(within(missing).getByText(/requires recording, which needs a gateway/)).toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Change template on-call" }));
  const edit = screen.getByRole("dialog", { name: "Change access template" });
  await user.clear(within(edit).getByRole("textbox", { name: "Reason on record" }));
  await user.type(within(edit).getByRole("textbox", { name: "Reason on record" }), "Database duty");
  await user.click(within(edit).getByRole("button", { name: "Save template" }));
  await waitFor(() =>
    expect(apiMock.updatePAMTemplate).toHaveBeenCalledWith(
      templates[0]!.id,
      // A length that is not whole minutes is kept as it was.
      expect.objectContaining({ reason: "Database duty", max_ttl_seconds: 90, require_recording: true, revision: 3 }),
      expect.any(String),
    ),
  );

  await user.click(screen.getByRole("button", { name: "Delete template on-call" }));
  const remove = screen.getByRole("dialog", { name: "Delete template on-call" });
  expect(within(remove).getByText(/These folders use it: databases/)).toBeInTheDocument();
  await user.click(within(remove).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(apiMock.deletePAMTemplate).toHaveBeenCalledWith(templates[0]!.id, expect.any(String)));
});
