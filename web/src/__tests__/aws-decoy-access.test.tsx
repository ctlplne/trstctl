import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider } from "@/lib/query";
import { hasAnyPermission } from "@/lib/access";
import { permissionAnyForPath } from "@/lib/navigation";
import { AWSHoneyTokenWorkflow } from "@/pages/secrets/AWSHoneyTokenWorkflow";
import { Secrets } from "@/pages/Secrets";
import type { Me } from "@/lib/api";

const { session, mocks, other } = vi.hoisted(() => ({
  session: { user: null as Me | null },
  mocks: {
    listAWSHoneyAccounts: vi.fn(),
    previewAWSHoneyToken: vi.fn(),
    createAWSHoneyToken: vi.fn(),
    listAWSHoneyTokens: vi.fn(),
    getAWSHoneyToken: vi.fn(),
    retireAWSHoneyToken: vi.fn(),
    rearmAWSHoneyToken: vi.fn(),
  },
  other: vi.fn(),
}));
vi.mock("@/auth/AuthProvider", async (original) => ({ ...(await original<typeof import("@/auth/AuthProvider")>()), useAuth: () => session }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: new Proxy(mocks, {
      get(target, key) {
        if (key in target || typeof key !== "string") return Reflect.get(target, key);
        return (...args: unknown[]) => other(key, ...args);
      },
    }),
  };
});
const account = { id: "attached", account_id: "123456789012", regions: ["us-east-1"], max_ttl_seconds: 3600, poll_interval_seconds: 60 };
const token = {
  id: "token-1",
  kind: "aws",
  state: "active",
  name: "Mailbox",
  placement: "test cabinet",
  aws_access_key_id: "TEST-KEY-1",
  aws_account_config_id: "attached",
  aws_account_id: account.account_id,
  aws_lease_id: "lease-1",
  alarm_generation: 0,
  aws_regions: account.regions,
  aws_poll_interval_seconds: 60,
  created_at: "2026-12-04T00:00:00Z",
};
const detail = { ...token, lease: { id: "lease-1", state: "active" }, monitoring: [], uses: [] };
const plan = {
  name: token.name,
  placement: token.placement,
  account_attachment_id: account.id,
  aws_account_id: account.account_id,
  ttl_seconds: 3600,
  effect_free: true,
  ready: true,
  remote_authority_checked: false,
  regions: account.regions,
  iam_actions: ["iam.create_tagged_user", "iam.install_and_verify_deny_all", "iam.create_access_key", "cloudtrail.queue_monitor"],
  preview_fingerprint: "review-hash",
};
const created = { ...token, access_key_id: token.aws_access_key_id, secret_access_key: "only-this-operator" };
const full = ["decoys:read", "decoys:write"];
beforeEach(() => {
  session.user = { subject: "operator", tenant_id: "tenant-a", permissions: full };
  other.mockReset().mockResolvedValue([]);
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.listAWSHoneyAccounts.mockResolvedValue({ accounts: [account] });
  mocks.listAWSHoneyTokens.mockResolvedValue({ items: [token] });
  mocks.getAWSHoneyToken.mockResolvedValue(detail);
  mocks.previewAWSHoneyToken.mockResolvedValue(plan);
  mocks.createAWSHoneyToken.mockResolvedValue(created);
  mocks.retireAWSHoneyToken.mockResolvedValue({
    ...detail,
    state: "retiring",
    lease: { id: token.aws_lease_id, state: "revoked", revocation_status: "pending" },
  });
});
function ui(page = false, permissions = session.user?.permissions ?? [], path = "/secrets/engines") {
  return (
    <MemoryRouter initialEntries={[path]}>
      <AppQueryProvider>
        <RbacProvider permissions={permissions}>{page ? <Secrets /> : <AWSHoneyTokenWorkflow />}</RbacProvider>
      </AppQueryProvider>
    </MemoryRouter>
  );
}
const button = (name: string) => screen.getByRole("button", { name });
async function review() {
  const user = userEvent.setup();
  await user.type(await screen.findByRole("textbox", { name: "Decoy name" }), token.name);
  await user.type(screen.getByRole("textbox", { name: "Intended placement" }), token.placement);
  await user.click(button("Review AWS decoy creation"));
  return user;
}
it("exposes a narrow IAM decoy route without widening any other Secrets capability", async () => {
  expect(hasAnyPermission(session.user, permissionAnyForPath("/secrets/engines"))).toBe(true);
  for (const path of ["/secrets", "/secrets/sharing", "/secrets/access", "/secrets/sync", "/secrets/scanning", "/secrets/projects", "/secrets/developer"])
    expect(hasAnyPermission(session.user, permissionAnyForPath(path))).toBe(false);
  render(ui(true));
  expect(await screen.findByRole("heading", { name: "AWS IAM decoy keys" })).toBeVisible();
  expect(await screen.findByText(token.name)).toBeVisible();
  expect(button("Retire IAM key")).toBeEnabled();
  expect(screen.queryByText("Open certificate request")).toBeNull();
  expect(screen.queryByText("Open decoy credentials")).toBeNull();
  expect(other).not.toHaveBeenCalled();
});
it.each(["/secrets", "/secrets/access", "/secrets/projects", "/secrets/sync", "/secrets/sharing", "/secrets/developer", "/secrets/scanning"])(
  "does no privileged read after a direct visit to %s with only decoy grants",
  async (path) => {
    await act(async () => {
      render(ui(true, full, path));
    });
    expect(mocks.listAWSHoneyAccounts).not.toHaveBeenCalled();
    expect(mocks.listAWSHoneyTokens).not.toHaveBeenCalled();
    expect(other).not.toHaveBeenCalled();
    expect(screen.queryByText("Open decoy credentials")).toBeNull();
  },
);
it.each([{ permissions: ["decoys:read"] }, { permissions: ["secrets:read"] }])(
  "renders metadata and suppresses mutations under $permissions",
  async ({ permissions }) => {
    session.user!.permissions = permissions;
    mocks.listAWSHoneyTokens.mockResolvedValue({ items: [{ ...token, state: "triggered" }] });
    render(ui());
    expect(await screen.findByText(token.name)).toBeVisible();
    expect(screen.queryByRole("button", { name: /Retire|Rearm|Review AWS/ })).toBeNull();
    expect(button("Inspect use and coverage")).toBeEnabled();
  },
);
it.each([{ permissions: ["secrets:read", "decoys:write"] }, { permissions: ["decoys:read", "secrets:write"] }, { permissions: ["*"] }])(
  "respects each explicit or inherited decoy grant under $permissions",
  async ({ permissions }) => {
    session.user!.permissions = permissions;
    render(ui());
    expect(await screen.findByText(token.name)).toBeVisible();
    expect(button("Review AWS decoy creation")).toBeEnabled();
    expect(button("Retire IAM key")).toBeEnabled();
  },
);
it.each(["unauthenticated", "tenant missing", "write only", "no grants", "RBAC denied"])("performs no decoy reads for %s", async (why) => {
  if (why === "unauthenticated") session.user = null;
  if (why === "tenant missing") session.user!.tenant_id = "";
  if (why === "write only") session.user!.permissions = ["decoys:write"];
  if (why === "no grants") session.user!.permissions = [];
  await act(async () => {
    render(ui(false, why === "RBAC denied" ? [] : full));
  });
  expect(mocks.listAWSHoneyAccounts).not.toHaveBeenCalled();
  expect(mocks.listAWSHoneyTokens).not.toHaveBeenCalled();
});
it.each(["operator", "role", "tenant", "permission", "RBAC"])("discards one-time material and confirmation when the %s changes", async (change) => {
  const { rerender } = render(ui());
  const user = await review();
  await user.click(button("Create AWS decoy key"));
  expect(await screen.findByText(created.secret_access_key)).toBeVisible();
  await user.click(button("Retire IAM key"));
  expect(await screen.findByRole("alertdialog")).toBeVisible();
  if (change === "operator") session.user!.subject = "someone-else";
  if (change === "role") session.user!.roles = ["new-role"];
  if (change === "tenant") session.user!.tenant_id = "tenant-b";
  if (change === "permission") session.user!.permissions = ["decoys:read"];
  rerender(ui(false, change === "RBAC" ? ["decoys:read"] : session.user!.permissions));
  expect(screen.queryByText(created.secret_access_key)).toBeNull();
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(mocks.retireAWSHoneyToken).not.toHaveBeenCalled();
});
it("drops delayed create responses even after switching back to the same tenant", async () => {
  let finish!: (result: typeof created) => void;
  mocks.createAWSHoneyToken.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  mocks.listAWSHoneyTokens.mockResolvedValue({ items: [] });
  const { rerender } = render(ui());
  const user = await review();
  await user.click(button("Create AWS decoy key"));
  expect(mocks.createAWSHoneyToken).toHaveBeenCalledTimes(1);
  session.user!.tenant_id = "other";
  rerender(ui());
  session.user!.tenant_id = "tenant-a";
  rerender(ui());
  await act(async () => finish(created));
  expect(screen.queryByText(created.secret_access_key)).toBeNull();
  expect(screen.queryByText(token.name)).toBeNull();
  expect(mocks.getAWSHoneyToken).not.toHaveBeenCalled();
});
it("does not restore stale metadata from the previous viewer", async () => {
  let finish!: (result: { items: (typeof token)[] }) => void;
  mocks.listAWSHoneyTokens
    .mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    )
    .mockResolvedValue({ items: [{ ...token, name: "New operator listing" }] });
  const { rerender } = render(ui());
  session.user!.subject = "someone-else";
  rerender(ui());
  await act(async () => finish({ items: [token] }));
  expect(screen.queryByText(token.name)).toBeNull();
  expect(await screen.findByText("New operator listing")).toBeVisible();
});
it("requires explicit confirmation against the current account, key and placement before retirement", async () => {
  render(ui());
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Retire IAM key" }));
  expect(mocks.retireAWSHoneyToken).not.toHaveBeenCalled();
  const dialog = within(await screen.findByRole("alertdialog"));
  expect(dialog.getByText(token.name)).toBeVisible();
  expect(dialog.getByText(token.placement)).toBeVisible();
  expect(dialog.getByText(account.account_id)).toBeVisible();
  expect(dialog.getByText(token.aws_access_key_id)).toBeVisible();
  await user.click(dialog.getByRole("button", { name: "Cancel" }));
  expect(mocks.retireAWSHoneyToken).not.toHaveBeenCalled();
  await user.click(button("Retire IAM key"));
  await user.click(await screen.findByRole("button", { name: "Confirm IAM removal" }));
  expect(mocks.retireAWSHoneyToken).toHaveBeenCalledExactlyOnceWith(token.id);
  expect(screen.queryByRole("alertdialog")).toBeNull();
});
it.each([
  { aws_access_key_id: "other" },
  { id: "wrong" },
  { aws_account_id: "456789012345" },
  { aws_lease_id: "changed" },
  { alarm_generation: 2 },
  { state: "revoked" },
  { name: "Renamed" },
  { placement: "changed" },
])("refuses retirement when fresh details have changed %o", async (mismatch) => {
  mocks.getAWSHoneyToken.mockResolvedValue({ ...detail, ...mismatch });
  render(ui());
  fireEvent.click(await screen.findByRole("button", { name: "Retire IAM key" }));
  expect(mocks.retireAWSHoneyToken).not.toHaveBeenCalled();
  const dialog = within(await screen.findByRole("alertdialog"));
  expect(await dialog.findByText(/Refresh the inventory and review the key again/)).toBeVisible();
  expect(dialog.queryByRole("button", { name: "Confirm IAM removal" })).toBeNull();
});
it("shows event identity and detection time alongside source time for every observation", async () => {
  mocks.getAWSHoneyToken.mockResolvedValue({
    ...detail,
    uses: [
      {
        event_id: "evt-1",
        detected_at: "2026-10-05T13:04:00Z",
        event_time: "2026-10-04T10:12:00Z",
        event_source: "test",
        event_name: "read",
        region: "us-east-1",
        source_ip_address: "192.0.2.9",
        found_in: "lookup",
      },
    ],
  });
  render(ui());
  fireEvent.click(await screen.findByRole("button", { name: "Inspect use and coverage" }));
  const panel = within(await screen.findByRole("region", { name: "AWS decoy investigation" }));
  expect(panel.getByText("evt-1")).toBeVisible();
  expect(panel.getByText(/Detected at/)).toHaveTextContent(/Oct 5, 2026/);
  expect(panel.getByText(/Event time/)).toHaveTextContent(/Oct 4, 2026/);
});
it.each([
  { name: "changed" },
  { account_attachment_id: "another" },
  { aws_account_id: "987654321012" },
  { ttl_seconds: 300 },
  { placement: "replacement" },
  { regions: ["us-west-1"] },
  { effect_free: false },
  { iam_actions: ["iam.create_access_key"] },
  { preview_fingerprint: "" },
])("rejects an inconsistent creation review %o", async (mismatch) => {
  session.user!.permissions = ["*"];
  mocks.previewAWSHoneyToken.mockResolvedValue({ ...plan, ...mismatch });
  render(ui());
  await review();
  expect(screen.queryByRole("button", { name: "Create AWS decoy key" })).toBeNull();
  expect(mocks.createAWSHoneyToken).not.toHaveBeenCalled();
});

it("keeps retry separate from confirmation, then verifies provider removal before claiming it", async () => {
  const failed = { ...token, state: "retirement_failed" };
  const result = { ...detail, state: "retiring", lease: { id: token.aws_lease_id, state: "revoked", revocation_status: "pending" } };
  mocks.listAWSHoneyTokens.mockResolvedValue({ items: [failed] });
  mocks.getAWSHoneyToken.mockResolvedValue({
    ...detail,
    state: "retirement_failed",
    lease: { id: token.aws_lease_id, state: "revoked", revocation_status: "failed" },
  });
  render(ui());
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Retry IAM removal" }));
  const confirm = await screen.findByRole("button", { name: "Confirm IAM removal" });
  expect(mocks.retireAWSHoneyToken).not.toHaveBeenCalled();
  mocks.listAWSHoneyTokens.mockResolvedValue({ items: [{ ...token, state: "retiring" }] });
  mocks.getAWSHoneyToken.mockResolvedValue(result);
  await user.click(confirm);
  expect(mocks.retireAWSHoneyToken).toHaveBeenCalledExactlyOnceWith(token.id);
  const panel = within(await screen.findByRole("region", { name: "AWS decoy investigation" }));
  expect(await panel.findByText(/IAM removal.*pending/i)).toBeVisible();
  expect(panel.queryByText(/completed/i)).toBeNull();
  mocks.getAWSHoneyToken.mockResolvedValue({ ...result, state: "revoked", lease: { ...result.lease, revocation_status: "completed" } });
  await user.click(panel.getByRole("button", { name: "Refresh incidents" }));
  expect(await panel.findByText(/IAM removal.*completed/i)).toBeVisible();
  expect(await screen.findByText("Retired")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Retry IAM removal" })).toBeNull();
  expect(mocks.retireAWSHoneyToken).toHaveBeenCalledTimes(1);
});
it("stops on an unverified or changed investigation response", async () => {
  mocks.getAWSHoneyToken.mockResolvedValue({ ...detail, aws_access_key_id: "unexpected-key", name: "Wrong name" });
  render(ui());
  fireEvent.click(await screen.findByRole("button", { name: "Inspect use and coverage" }));
  expect(await screen.findByText(/The response does not match the selected decoy/)).toBeVisible();
  expect(screen.queryByText(/unexpected-key/)).toBeNull();
  expect(screen.queryByRole("region", { name: "AWS decoy investigation" })).toBeNull();
});
it("refuses to display material returned for the wrong creation request", async () => {
  mocks.createAWSHoneyToken.mockResolvedValue({ ...created, aws_account_config_id: "other" });
  render(ui());
  const user = await review();
  await user.click(button("Create AWS decoy key"));
  expect(await screen.findByText(/The response does not match the selected decoy/)).toBeVisible();
  expect(screen.queryByText(created.secret_access_key)).toBeNull();
  expect(screen.queryByRole("button", { name: "Create AWS decoy key" })).toBeNull();
});
it("drops late readback after cancellation and requires a fresh inspection when reopening", async () => {
  let finish!: (result: typeof detail) => void;
  mocks.getAWSHoneyToken
    .mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    )
    .mockResolvedValue({ ...detail, aws_lease_id: "changed" });
  render(ui());
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Retire IAM key" }));
  expect(screen.queryByRole("button", { name: "Confirm IAM removal" })).toBeNull();
  await user.click(button("Cancel"));
  await user.click(button("Retire IAM key"));
  await act(async () => finish(detail));
  expect(mocks.getAWSHoneyToken).toHaveBeenCalledTimes(2);
  expect(await screen.findByText(/Refresh the inventory and review the key again/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Confirm IAM removal" })).toBeNull();
  expect(mocks.retireAWSHoneyToken).not.toHaveBeenCalled();
});
it("keeps an ambiguous network retry bound to the reviewed creation, then hides the one-time result after dismissal", async () => {
  mocks.createAWSHoneyToken.mockRejectedValueOnce(new Error("temporary failure"));
  render(ui());
  const user = await review();
  expect(await screen.findByText(/refresh the decoy list and match the account and placement/i)).toBeVisible();
  expect(screen.getByText(/Confirm IAM removal before creating a replacement/)).toBeVisible();
  await user.click(button("Create AWS decoy key"));
  expect(mocks.createAWSHoneyToken).toHaveBeenCalledTimes(1);
  await user.click(button("Review AWS decoy creation"));
  await user.click(button("Create AWS decoy key"));
  expect(mocks.createAWSHoneyToken).toHaveBeenCalledTimes(2);
  expect(mocks.createAWSHoneyToken.mock.calls[0]).toEqual(mocks.createAWSHoneyToken.mock.calls[1]);
  expect(mocks.createAWSHoneyToken.mock.calls[1][1]).toBeTruthy();
  expect(await screen.findByText(created.secret_access_key)).toBeVisible();
  await user.click(button("Dismiss"));
  expect(screen.queryByText(created.secret_access_key)).toBeNull();
});
