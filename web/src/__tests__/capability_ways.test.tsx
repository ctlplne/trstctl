// SPDX-License-Identifier: BUSL-1.1
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { ConnectionsPanel } from "@/components/ConnectionsPanel";
import { TenantSignInPanel } from "@/components/TenantSignInPanel";
import { I18nProvider } from "@/i18n/I18nProvider";
import type { TenantSignIn } from "@/lib/api-types.gen";
import { CodeSigningKeyCertificate } from "@/pages/codesigning/CodeSigningKeyCertificate";
import { CustomRoleDialog } from "@/pages/access/CustomRoleDialog";
import { MemberRoleSummary } from "@/pages/access/RoleChange";
import { ScopedSyncsWorkflow } from "@/pages/secrets/ScopedSyncsWorkflow";
import { FindingSecretMove } from "@/pages/discovery/FindingSecretMove";

const state = vi.hoisted(() => ({ permissions: [] as string[], signIn: {} as Record<string, unknown> }));
const sent = vi.hoisted(() => vi.fn(async () => ({})));
const define = vi.hoisted(() => vi.fn(async (name: string) => ({ name, permissions: [], custom: true })));
const readCertificate = vi.hoisted(() => vi.fn());
const removeSync = vi.hoisted(() => vi.fn(async () => undefined));
const sync = vi.hoisted(() => ({ id: "s1", name: "payments", source_prefix: "apps/pay/", target: "kv", mode: "manual", delete_scope: "none", keys: [] }));

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { subject: "ada", tenant_id: "t1", permissions: state.permissions }, preview: false }),
}));
vi.mock("@/components/rbac", () => ({ useCan: () => true }));
vi.mock("@/lib/apiTransport", async (original) => ({
  ...(await original<object>()),
  mutate: sent,
  req: vi.fn(async () => state.signIn),
}));
vi.mock("@/lib/scopedSyncsApi", async (original) => ({ ...(await original<object>()), removeSecretScopedSync: removeSync }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      defineTenantCustomRole: define,
      codeSigningKeyCertificate: readCertificate,
      listSecretScopedSyncs: vi.fn(async () => ({ items: [sync] })),
      getSecretScopedSync: vi.fn(async () => sync),
    },
  };
});

const show = (node: React.ReactNode) =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider>
        <MemoryRouter>{node}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>,
  );

const catalog = [
  { name: "viewer", permissions: ["certs:read", "owners:read"] },
  { name: "operator", permissions: ["certs:read", "certs:issue"] },
  { name: "responder", custom: true, description: "On call", holders: 3, edit_revision: "rev-1", permissions: ["certs:read", "owners:read"] },
];

const signIn: TenantSignIn = {
  fixed_mappings: [],
  draft_version: 2,
  tested: false,
  used: false,
  recordable: true,
  sign_in_path: "/auth/login?organization=t1",
  test_path: "/auth/login?organization=t1&test=1",
  draft: { kind: "own", issuer: "https://id.example.test", client_id: "trstctl", groups: [{ group: "pki", roles: ["admin"] }] },
};

beforeEach(() => {
  state.permissions = ["provider-permissions:write", "keys:write"];
  state.signIn = { ...signIn };
  sent.mockClear();
  define.mockClear();
});

describe("F8: what a change of roles does, before it is saved", () => {
  it("says how many people a custom role reaches and what they gain and lose", async () => {
    const user = userEvent.setup();
    show(<CustomRoleDialog roles={catalog} editing={catalog[2]} returnFocusRef={{ current: null }} onClose={() => {}} onDefined={() => {}} />);
    expect(screen.getByText("3 people hold this role now. It changes for all of them when you save.")).toBeInTheDocument();
    expect(screen.getByText("The permissions stay as they are.")).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: "owners:read" }));
    await user.click(screen.getByRole("checkbox", { name: "certs:issue" }));
    expect(screen.getByText("Adds: certs:issue")).toBeInTheDocument();
    expect(screen.getByText("Takes away: owners:read")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save role" }));
    await waitFor(() => expect(define).toHaveBeenCalled());
    // The server refuses the save when somebody else changed the role in the meantime.
    expect(define.mock.calls[0]).toEqual(["responder", { description: "On call", permissions: ["certs:read", "certs:issue"], edit_revision: "rev-1" }]);
  });

  it("says what a change of one person's roles adds and takes away", () => {
    show(<MemberRoleSummary catalog={catalog} subject="grace" before={["viewer"]} after={["operator"]} />);
    expect(screen.getByRole("heading", { name: "What this changes for grace" })).toBeInTheDocument();
    expect(screen.getByText("Adds: certs:issue")).toBeInTheDocument();
    expect(screen.getByText("Takes away: owners:read")).toBeInTheDocument();
  });
});

describe("F13: an organization's own identity provider", () => {
  it("keeps Switch on off until the draft passed its test sign-in, and says why", async () => {
    show(<TenantSignInPanel roles={["admin", "viewer"]} />);
    const on = await screen.findByRole("button", { name: "Switch on" });
    expect(on).toBeDisabled();
    expect(on).toHaveAccessibleDescription("Switch on is off until the test sign-in of this draft succeeds.");
    expect(screen.getByRole("link", { name: "Open the test sign-in" })).toHaveAttribute("href", signIn.test_path);
  });

  it("switches a tested draft on and asks before it switches the live one off", async () => {
    const user = userEvent.setup();
    state.signIn = { ...signIn, tested: true, live: signIn.draft };
    const { container } = show(<TenantSignInPanel roles={["admin"]} />);
    await user.click(await screen.findByRole("button", { name: "Switch on" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith("POST", "/api/v1/tenant/sign-in/switch-on", undefined, expect.any(String), expect.anything()));
    await user.click(screen.getByRole("button", { name: "Switch off" }));
    expect(sent).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole("button", { name: "Yes, switch it off" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith("DELETE", "/api/v1/tenant/sign-in", undefined, expect.any(String), expect.anything()));
    expect((await axe(container)).violations).toEqual([]);
  });

  it("says where sign-in is set when the product does not record it, and who may change it", async () => {
    state.signIn = { ...signIn, recordable: false };
    const first = show(<TenantSignInPanel roles={[]} />);
    expect(await screen.findByText(/is set in the server settings/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save draft" })).not.toBeInTheDocument();
    first.unmount();
    state.permissions = ["access:read"];
    show(<TenantSignInPanel roles={[]} />);
    expect(screen.getByText(/Only an administrator of this workspace/)).toBeInTheDocument();
  });
});

describe("F15: the control plane's connections", () => {
  it("shows how each is protected, when its certificate ends and which end is near", () => {
    const soon = new Date(Date.now() + 5 * 24 * 3600_000).toISOString();
    const later = new Date(Date.now() + 300 * 24 * 3600_000).toISOString();
    show(
      <ConnectionsPanel
        formatPolicy={{ locale: "en-US", timeZone: "UTC" }}
        connections={[
          { name: "api", protection: "tls", minimum_version: "1.3", certificate_source: "built_in", issuer: "CN=localhost", certificate_expires_at: soon },
          { name: "agents", protection: "mutual_tls", issuer: "CN=agent CA", certificate_expires_at: soon, issuer_expires_at: later },
          { name: "signer", protection: "local_socket" },
        ]}
      />,
    );
    expect(screen.getByText("Oldest TLS version accepted: 1.3")).toBeInTheDocument();
    expect(screen.getByText("A local socket on this machine. Nothing travels over a network.")).toBeInTheDocument();
    // The agents' listener certificate lives a day and renews itself, so only the web certificate warns.
    expect(screen.getAllByText("Ends within 30 days. Plan the replacement now.")).toHaveLength(1);
  });
});

describe("changes that are made outside the console, or were missing from it", () => {
  it("names the command that moves a leaked secret into the vault", () => {
    show(<FindingSecretMove finding={{ id: "f-1", kind: "leaked_secret" } as never} />);
    expect(screen.getByText("trstctl-cli secrets scans move f-1 --repo <folder> --name <secret name>")).toBeInTheDocument();
  });

  it("stops a scoped sync only after a yes", async () => {
    const user = userEvent.setup();
    show(<ScopedSyncsWorkflow targets={["kv"]} />);
    await user.click(await screen.findByRole("button", { name: "Open" }));
    await user.click(await screen.findByRole("button", { name: "Stop this sync" }));
    expect(removeSync).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Yes, stop it" }));
    await waitFor(() => expect(removeSync).toHaveBeenCalledWith("s1"));
  });

  it("removes an attached code-signing certificate only after a yes", async () => {
    const user = userEvent.setup();
    readCertificate.mockResolvedValue({ key_id: "release", source: "attached", not_after: "2027-01-01T00:00:00Z", leaf_fingerprint: "ab" });
    show(<CodeSigningKeyCertificate />);
    fireEvent.change(screen.getByRole("textbox", { name: "Key ID" }), { target: { value: "release" } });
    await user.click(screen.getByRole("button", { name: "Show certificate" }));
    await user.click(await screen.findByRole("button", { name: "Remove attached certificate" }));
    expect(sent).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Yes, remove it" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith("DELETE", "/api/v1/code-signing/keys/release/certificate", undefined, expect.any(String)));
  });
});
