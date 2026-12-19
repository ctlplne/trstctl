import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { PAMDiscoveryPanel } from "@/pages/PAMDiscoveryPanel";

// A260: the discovery panel scans a source, lists its staged privileged
// accounts, imports selected ones into a folder after review (the requester
// applies the exact approval), dismisses one with a reason, and lists the
// imported accounts. Importing grants nothing.

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    pamDiscoverySources: vi.fn(),
    pamWindowsLocalAccountHosts: vi.fn(),
    pamDiscoveredAccounts: vi.fn(),
    pamImportedAccounts: vi.fn(),
    pamServiceDependentHosts: vi.fn(),
    dynamicSecretProviders: vi.fn(),
    savePAMDiscoverySource: vi.fn(),
    runPAMDiscovery: vi.fn(),
    requestPAMDiscoveryImport: vi.fn(),
    applyPAMDiscoveryImport: vi.fn(),
    dismissPAMDiscoveredAccount: vi.fn(),
  },
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const account = (id: string, name: string, privileges: string[]) => ({
  id,
  provider_id: "orders-pg",
  key: `role:${name}`,
  name,
  kind: "database_role",
  privileges,
  disabled: false,
  first_seen_at: "2026-11-05T01:00:00Z",
  last_seen_at: "2026-11-05T01:00:00Z",
  status: "staged",
});

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.pamWindowsLocalAccountHosts.mockResolvedValue({ items: [] });
  apiMock.pamDiscoverySources.mockResolvedValue({
    items: [
      {
        provider_id: "orders-pg",
        provider_type: "postgresql",
        interval_seconds: 86400,
        saved_at: "2026-11-05T01:00:00Z",
        last_run: {
          id: "r1",
          provider_id: "orders-pg",
          status: "completed",
          requested_by: "op",
          started_at: "",
          finished_at: "",
          accounts: 2,
          added: 2,
          removed: 0,
          changed: 0,
        },
      },
    ],
  });
  apiMock.pamDiscoveredAccounts.mockResolvedValue({
    items: [account("a-1", "app_admin", ["superuser"]), account("a-2", "etl", ["member:pg_read_all_data"])],
  });
  apiMock.pamImportedAccounts.mockResolvedValue({ items: [] });
  apiMock.pamServiceDependentHosts.mockResolvedValue({ items: [] });
  apiMock.dynamicSecretProviders.mockResolvedValue({
    configured_providers: [
      { id: "orders-pg", type: "postgresql" },
      { id: "openai", type: "openai" },
    ],
  });
});

function mount(canManage: boolean, providerAccess: "available" | "denied" | "unavailable" | "unknown" = "available") {
  return render(
    <AppQueryProvider>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <MemoryRouter>
          <PAMDiscoveryPanel canManage={canManage} providerAccess={providerAccess} />
        </MemoryRouter>
      </IntlProvider>
    </AppQueryProvider>,
  );
}

it.each(["denied", "unavailable", "unknown"] as const)("does not ask for the secret catalog when access is %s", async (state) => {
  mount(true, state);
  expect(await screen.findByRole("table", { name: "Discovery sources" })).toBeInTheDocument();
  expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
  expect(screen.queryByRole("combobox", { name: "Provider" })).not.toBeInTheDocument();
  expect(
    screen.getByText(
      state === "denied"
        ? /read access to the secret provider catalog/
        : state === "unavailable"
          ? /The secret provider catalog is disabled/
          : /Cannot confirm access to the secret provider catalog/,
    ),
  ).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Scan orders-pg now" })).toBeEnabled();
});

it("does not turn a catalog failure into an empty selector", async () => {
  apiMock.dynamicSecretProviders.mockRejectedValue(new Error("internal source description"));
  mount(true);
  expect(await screen.findByText(/Could not load the secret provider catalog/)).toBeInTheDocument();
  expect(screen.queryByText(/internal source description/)).not.toBeInTheDocument();
  expect(screen.queryByRole("combobox", { name: "Provider" })).not.toBeInTheDocument();
});

it("scans a source, imports selected accounts after review and dismisses one", async () => {
  const user = userEvent.setup();
  apiMock.runPAMDiscovery.mockResolvedValue({ id: "r2", provider_id: "orders-pg", status: "completed", accounts: 2, added: 0, removed: 1, changed: 1 });
  apiMock.requestPAMDiscoveryImport.mockResolvedValue({
    request_id: "req-1",
    approval_request_id: "appr-1",
    intent_digest: "digest-1",
    status: "pending",
    approval_count: 0,
    required_approvals: 2,
    expires_at: "2026-11-05T02:00:00Z",
    accounts: 2,
  });
  apiMock.applyPAMDiscoveryImport.mockResolvedValue({ items: [{ name: "app_admin" }, { name: "etl" }] });
  apiMock.dismissPAMDiscoveredAccount.mockResolvedValue({ ...account("a-2", "etl", []), status: "dismissed" });
  const view = mount(true);

  const sources = await screen.findByRole("table", { name: "Discovery sources" });
  expect(within(sources).getByText(/2 privileged accounts; 2 added, 0 removed/)).toBeInTheDocument();
  // Only providers of a type discovery reads are offered.
  const provider = screen.getByRole("combobox", { name: "Provider" });
  expect(within(provider).queryByRole("option", { name: /openai/ })).not.toBeInTheDocument();
  expect(await axe(view.container)).toHaveNoViolations();

  await user.click(screen.getByRole("button", { name: "Scan orders-pg now" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Scan of orders-pg: 2 privileged accounts, 0 added, 1 removed, 1 changed."));

  await user.click(await screen.findByRole("checkbox", { name: "Select app_admin for import" }));
  await user.click(screen.getByRole("checkbox", { name: "Select etl for import" }));
  await user.click(screen.getByRole("button", { name: "Import 2 selected accounts" }));
  const dialog = screen.getByRole("dialog", { name: "Import 2 accounts into a folder" });
  await user.type(within(dialog).getByRole("textbox", { name: "Folder" }), "db-admins");
  await user.type(within(dialog).getByRole("textbox", { name: "Reason" }), "bring the DBAs under review");
  await user.click(within(dialog).getByRole("button", { name: "Request review" }));
  await waitFor(() =>
    expect(apiMock.requestPAMDiscoveryImport).toHaveBeenCalledWith(
      expect.objectContaining({ account_ids: ["a-1", "a-2"], folder: "db-admins", reason: "bring the DBAs under review" }),
      expect.any(String),
    ),
  );
  expect(await within(dialog).findByText(/Waiting for 2 approvals from reviewers other than you/)).toBeInTheDocument();
  await user.click(within(dialog).getByRole("button", { name: "Apply approved import" }));
  await waitFor(() =>
    expect(apiMock.applyPAMDiscoveryImport).toHaveBeenCalledWith(
      expect.objectContaining({ account_ids: ["a-1", "a-2"], folder: "db-admins", approval_request_id: "appr-1", intent_digest: "digest-1" }),
      expect.any(String),
    ),
  );
  const request = apiMock.requestPAMDiscoveryImport.mock.calls[0][0];
  expect(apiMock.applyPAMDiscoveryImport.mock.calls[0][0].request_id).toBe(request.request_id);
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Imported 2 accounts into db-admins."));

  await user.click(screen.getByRole("button", { name: "Dismiss etl" }));
  const dismiss = screen.getByRole("dialog", { name: "Dismiss etl" });
  await user.type(within(dismiss).getByRole("textbox", { name: "Reason" }), "a break-glass role kept outside");
  await user.click(within(dismiss).getByRole("button", { name: "Dismiss account" }));
  await waitFor(() => expect(apiMock.dismissPAMDiscoveredAccount).toHaveBeenCalledWith("a-2", "a break-glass role kept outside", expect.any(String)));
});

it("shows a reader the staged and imported accounts without actions", async () => {
  apiMock.pamImportedAccounts.mockResolvedValue({
    items: [{ provider_id: "orders-pg", key: "role:app_admin", name: "app_admin", privileges: ["superuser"], folder: "db-admins", imported_by: "op" }],
  });
  const view = mount(false);
  const importedTable = await screen.findByRole("table", { name: "Imported accounts" });
  expect(within(importedTable).getByText("db-admins")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Scan .* now/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
  expect(await axe(view.container)).toHaveNoViolations();
});

it("shows a native AD service identity without inventing administrator rights", async () => {
  apiMock.pamDiscoveredAccounts.mockResolvedValue({
    items: [
      {
        ...account("ad-service", "orders-service", []),
        key: "user:orders-service",
        kind: "directory_service_account",
        provider_id: "ad-services",
        details: {
          service_account: "true",
          native_sid: "S-1-5-21-1-2-3-1001",
          native_guid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          configured_rotation_account: "true",
        },
      },
    ],
  });
  mount(false);
  expect(await screen.findByText("AD service account")).toBeVisible();
  expect(screen.getByText("No administrator privileges inferred")).toBeVisible();
  expect(screen.getByText("S-1-5-21-1-2-3-1001")).toBeVisible();
  expect(screen.getByText("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).toBeVisible();
});

it("says where a host account's keys were read from and that a command can add others (A260-L2)", async () => {
  apiMock.pamDiscoveredAccounts.mockResolvedValue({
    items: [
      {
        ...account("h-1", "orders-svc-a", ["authorized_keys:1", "group:sudo"]),
        key: "user:orders-svc-a",
        kind: "local_user",
        provider_id: "orders-host",
        details: {
          authorized_keys: "ssh-ed25519 SHA256:ZUpKtGMGRETPHM0PB9T33QPyS819RJFBPoNlAV+BA3Q",
          authorized_keys_files: ".ssh/authorized_keys /etc/ssh/keys.d/%u",
          authorized_keys_command: "configured",
        },
      },
      { ...account("h-2", "plain-admin", ["uid0"]), key: "user:plain-admin", kind: "local_user", provider_id: "orders-host", details: {} },
    ],
  });
  const view = mount(false);
  expect(await screen.findByText(".ssh/authorized_keys /etc/ssh/keys.d/%u")).toBeVisible();
  expect(screen.getAllByText("Keys read from:")).toHaveLength(1);
  expect(screen.getAllByText("This host's sshd also takes keys from an AuthorizedKeysCommand, which the scan cannot read.")).toHaveLength(1);
  expect(await axe(view.container)).toHaveNoViolations();
});

it("keeps native host inventory reachable after an AD account is imported", async () => {
  const native = {
    ...account("native-imported", "svc-web", []),
    kind: "directory_service_account",
    status: "imported",
    details: { native_sid: "S-1-5-21-1-2-3-1001", native_guid: "a".repeat(32) },
  };
  apiMock.pamImportedAccounts.mockResolvedValue({ items: [{ ...native, folder: "service-accounts", imported_by: "owner" }] });
  apiMock.pamDiscoveredAccounts.mockImplementation(async (options) => ({ items: options?.status === "imported" ? [native] : [] }));
  mount(false);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Dependent hosts" }));
  await screen.findByRole("dialog");
  expect(apiMock.pamServiceDependentHosts).toHaveBeenCalledWith(native.id, "");
  expect(screen.queryByRole("button", { name: "Add host" })).not.toBeInTheDocument();
});

it("keeps an admitted source scan queued until the provider result is observed", async () => {
  apiMock.runPAMDiscovery.mockImplementation(async () => {
    apiMock.pamDiscoverySources.mockResolvedValue({
      items: [
        {
          provider_id: "orders-pg",
          provider_type: "postgresql",
          interval_seconds: 0,
          saved_at: "2026-11-06T00:00:00Z",
          last_run: {
            id: "queued-read",
            provider_id: "orders-pg",
            status: "queued",
            requested_by: "operator",
            started_at: "2026-11-06T00:00:00Z",
            accounts: 0,
            added: 0,
            removed: 0,
            changed: 0,
          },
        },
      ],
    });
    return {
      id: "queued-read",
      provider_id: "orders-pg",
      status: "queued",
      requested_by: "operator",
      started_at: "2026-11-06T00:00:00Z",
      accounts: 0,
      added: 0,
      removed: 0,
      changed: 0,
    };
  });
  mount(true);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: /scan.*orders-pg/i }));
  await screen.findByText(/Scan queued-read queued for orders-pg/);
  await screen.findByText(/Scan queued-read queued; waiting for the provider read/);
  expect(screen.getByRole("button", { name: /scan.*orders-pg/i })).toBeDisabled();
});

it("routes Windows host inventory through its native panel without offering generic source scan or import", async () => {
  const native = account("native-local", "OwnedLocalAdmin", ["local_administrator"]);
  apiMock.pamDiscoverySources.mockResolvedValue({
    items: [
      {
        provider_id: "windows-host:11111111-1111-4111-8111-111111111111",
        provider_type: "windows_local",
        interval_seconds: 0,
        saved_at: "2026-11-07T00:00:00Z",
      },
    ],
  });
  apiMock.pamDiscoveredAccounts.mockResolvedValue({
    items: [{ ...native, provider_id: "windows-host:11111111-1111-4111-8111-111111111111", kind: "local_user" }],
  });
  mount(true);
  expect(await screen.findByRole("heading", { name: "Windows local administrators" })).toBeInTheDocument();
  await waitFor(() => expect(apiMock.pamDiscoveredAccounts).toHaveBeenCalled());
  expect(screen.queryByRole("button", { name: /Scan windows-host:/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("checkbox", { name: "Select OwnedLocalAdmin for import" })).not.toBeInTheDocument();
  expect(apiMock.runPAMDiscovery).not.toHaveBeenCalled();
});
