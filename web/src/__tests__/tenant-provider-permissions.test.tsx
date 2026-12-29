import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TenantProviderPermissionsPanel } from "@/components/TenantProviderPermissionsPanel";
import type { Me } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { RbacProvider } from "@/components/rbac";
const { auth } = vi.hoisted(() => ({ auth: { user: null as Me | null, preview: false } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
const operations = {
  read: "allow",
  configure: "allow",
  brand: "allow",
  export: "refuse",
  enroll: "refuse",
  suspend: "allow",
  offboard: "refuse",
  release: "refuse",
};
const current = { configured: false, claimed: true, operations, set_at: "", set_by: "", guidance: "informational" };
const saved = { ...current, configured: true, operations: { ...operations, export: "allow" }, set_by: "admin+qa", set_at: "2026-12-03T15:00:00Z" };
const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const url = "/api/v1/tenant/provider-permissions";
const get = vi.fn(),
  put = vi.fn();
const request = vi.fn(async (path: string, init: RequestInit) => {
  if (path !== url) return answer({}, 404);
  if (init.method === "PUT") return put(init);
  return get(init);
});
beforeEach(() => {
  auth.user = { subject: "admin+qa", tenant_id: "tenant-a", permissions: ["*"] };
  auth.preview = false;
  get.mockReset().mockImplementation(async () => answer(current));
  put.mockReset().mockImplementation(async () => {
    get.mockImplementation(async () => answer(saved));
    return answer(saved);
  });
  request.mockClear();
  vi.stubGlobal("fetch", request);
});
afterEach(() => vi.unstubAllGlobals());
function ui(permissions = auth.user?.permissions ?? []) {
  return (
    <AppQueryProvider>
      <RbacProvider permissions={permissions}>
        <TenantProviderPermissionsPanel />
      </RbacProvider>
    </AppQueryProvider>
  );
}
const action = (name: string) => screen.getByRole("button", { name });
const start = async () => fireEvent.click(await screen.findByRole("button", { name: "Allow export" }));
const confirm = () => fireEvent.click(action("Confirm provider change"));
it.each(["no grant", "write only", "preview", "missing user", "tenant missing", "provider denied"])(
  "does not read permission metadata under %s",
  async (mode) => {
    if (mode === "no grant") auth.user!.permissions = [];
    if (mode === "write only") auth.user!.permissions = ["access:write"];
    if (mode === "preview") auth.preview = true;
    if (mode === "missing user") auth.user = null;
    if (mode === "tenant missing") auth.user!.tenant_id = "";
    await act(async () => {
      render(mode === "provider denied" ? ui([]) : ui());
    });
    expect(request).not.toHaveBeenCalled();
    expect(screen.queryByText("Managed provider permissions")).toBeNull();
  },
);
it.each([["access:read"], ["access:read", "access:write"]])("shows the eight effective permissions to %s without wildcard writes", async (...permissions) => {
  auth.user!.permissions = permissions;
  render(ui());
  for (const op of Object.keys(operations)) expect(await screen.findByText(op)).toBeVisible();
  expect(screen.queryByRole("button", { name: /^(Allow|Refuse)/ })).toBeNull();
  expect(put).not.toHaveBeenCalled();
});
it.each(["denied", "missing class", "unknown class", "unknown mode", "missing authority"])("suppresses uncertain permissions for %s", async (mode) => {
  const values: Record<string, string> = { ...operations };
  if (mode === "missing class") delete values.release;
  if (mode === "unknown class") values.extra = "refuse";
  if (mode === "unknown mode") values.suspend = "yes";
  get.mockImplementation(async () =>
    mode === "denied"
      ? answer({ detail: "private message" }, 403)
      : answer({ ...current, claimed: mode === "missing authority" ? undefined : true, operations: values }),
  );
  render(ui());
  expect(await screen.findByText(/Cannot confirm the provider permissions/)).toBeVisible();
  expect(screen.queryByText(/private message/)).toBeNull();
  expect(screen.queryByRole("button", { name: /^(Allow|Refuse)/ })).toBeNull();
});
it("only submits the reviewed class and verifies it through independent readback", async () => {
  render(ui());
  await start();
  expect(put).not.toHaveBeenCalled();
  expect(screen.getByText(/Change export from Refuse to Allow/)).toBeVisible();
  fireEvent.click(action("Cancel"));
  expect(put).not.toHaveBeenCalled();
  await start();
  confirm();
  expect(await screen.findByText(/Verified the new permission for export/)).toBeVisible();
  expect(put).toHaveBeenCalledTimes(1);
  const init = put.mock.calls[0]![0];
  expect(init.headers).toMatchObject({ "X-Tenant-ID": "tenant-a", "X-Trstctl-Expected-Subject": "admin%2Bqa", "Idempotency-Key": expect.any(String) });
  expect(JSON.parse(init.body)).toEqual({ operations: { export: "allow" } });
  expect(get.mock.calls.length).toBeGreaterThanOrEqual(3);
  expect(action("Refuse export")).toBeVisible();
  expect(screen.getByText(/admin\+qa/)).toBeVisible();
});
it("never promotes the unclaimed broad default into an explicit choice", async () => {
  get.mockImplementation(async () => answer({ ...current, claimed: false, operations: Object.fromEntries(Object.keys(operations).map((k) => [k, "allow"])) }));
  render(ui());
  await screen.findByText(/no active member/i);
  fireEvent.click(action("Refuse export"));
  confirm();
  await waitFor(() => expect(put).toHaveBeenCalledTimes(1));
  expect(JSON.parse(put.mock.calls[0]![0].body)).toEqual({ operations: { export: "refuse" } });
  expect(await screen.findByText(/Could not verify/)).toBeVisible();
});
it.each(["subject", "tenant", "role", "signed in", "write removed"])("aborts a pending permission review on %s change", async (why) => {
  let respond!: (v: Response) => void;
  const { rerender } = render(ui());
  await start();
  get.mockImplementationOnce(
    () =>
      new Promise((r) => {
        respond = r;
      }),
  );
  confirm();
  await waitFor(() => expect(respond).toBeDefined());
  if (why === "subject") auth.user!.subject = "other";
  if (why === "tenant") auth.user!.tenant_id = "other";
  if (why === "role") auth.user!.roles = ["altered"];
  if (why === "signed in") auth.user!.signed_in_at = "2026-12-03T17:00:00Z";
  if (why === "write removed") auth.user!.permissions = ["access:read"];
  rerender(ui());
  await act(async () => respond(answer(current)));
  expect(put).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Confirm provider change" })).toBeNull();
});
it.each(["changed class", "changed claim", "changed author", "denied refresh"])("requires another review after %s", async (why) => {
  render(ui());
  await start();
  const next = why === "changed class" ? saved : why === "changed claim" ? { ...current, claimed: false } : { ...current, set_by: "other" };
  get.mockImplementation(async () => (why === "denied refresh" ? answer({}, 403) : answer(next)));
  confirm();
  expect(await screen.findByText(/Review the current permissions/)).toBeVisible();
  expect(put).not.toHaveBeenCalled();
});
it.each(["unconfirmed", "wrong reply", "missing reply", "wrong reviewer"])("withholds success after %s", async (why) => {
  render(ui());
  await start();
  put.mockImplementation(async () =>
    why === "missing reply" ? answer({}, 503) : answer(why === "wrong reply" ? current : why === "wrong reviewer" ? { ...saved, set_by: "other" } : saved),
  );
  confirm();
  expect(await screen.findByText(/Could not verify/)).toBeVisible();
  expect(screen.queryByText(/Verified the new permission/)).toBeNull();
  expect(put).toHaveBeenCalledTimes(1);
});
it("preserves the same key for the same reviewed operation after a lost reply", async () => {
  render(ui());
  await start();
  put.mockImplementationOnce(async () => {
    throw Error("dropped");
  });
  confirm();
  await screen.findByText(/Could not verify/);
  await start();
  confirm();
  expect(await screen.findByText(/Verified the new permission for export/)).toBeVisible();
  expect(put).toHaveBeenCalledTimes(2);
  expect(put.mock.calls[0]![0].headers["Idempotency-Key"]).toBe(put.mock.calls[1]![0].headers["Idempotency-Key"]);
});
