import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, afterEach, expect, it, vi } from "vitest";
import { createRef } from "react";
import { LocalPassphraseDialog } from "@/components/LocalPassphraseDialog";
import { RbacProvider } from "@/components/rbac";
import type { Me } from "@/lib/api";
const { auth } = vi.hoisted(() => ({ auth: { user: null as Me | null, preview: false } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
const who = (): Me => ({
  subject: "local+operator",
  tenant_id: "tenant-a",
  signed_in_at: new Date(Date.now() - 30000).toISOString(),
  permissions: ["capabilities:read"],
  local_reauthentication: true,
});
const reply = (body: unknown, status = 200, headers?: HeadersInit) => new Response(JSON.stringify(body), { status, headers });
const current = () => reply(auth.user);
const fresh = () => reply({ ...auth.user, signed_in_at: new Date().toISOString() });
const read = vi.fn(),
  write = vi.fn(),
  close = vi.fn();
const transport = vi.fn(async (url: string, init: RequestInit) => {
  if (url === "/auth/me" && !init.method) return read(init);
  if (url === "/api/v1/auth/local/passphrase" && init.method === "POST") return write(init);
  return reply({}, 404);
});
beforeEach(() => {
  auth.user = who();
  auth.preview = false;
  close.mockReset();
  transport.mockClear();
  read.mockReset().mockImplementation(current);
  write.mockReset().mockImplementation(() => {
    read.mockImplementation(fresh);
    return reply({ changed: true });
  });
  vi.stubGlobal("fetch", transport);
  document.cookie = "trstctl_csrf=qa-csrf;path=/";
});
afterEach(() => {
  vi.unstubAllGlobals();
  document.cookie = "trstctl_csrf=;Max-Age=0;path=/";
});
const focus = createRef<HTMLButtonElement>();
const prior = "  prior test entry  ",
  replacement = "new trial phrase  ";
function ui(permissions = auth.user?.permissions ?? []) {
  return (
    <RbacProvider permissions={permissions}>
      <LocalPassphraseDialog onClose={close} returnFocusRef={focus} />
    </RbacProvider>
  );
}
const field = (pattern: RegExp) => screen.getByLabelText(pattern) as HTMLInputElement;
function submit(input = replacement, confirm = input, existing = prior) {
  fireEvent.change(field(/Current passphrase/), { target: { value: existing } });
  fireEvent.change(field(/^New passphrase/), { target: { value: input } });
  fireEvent.change(field(/Confirm new passphrase/), { target: { value: confirm } });
  fireEvent.click(screen.getByRole("button", { name: "Save passphrase" }));
}
it.each(["external", "missing", "grants", "RBAC", "preview", "no tenant"])("sends nothing for %s", async (reason) => {
  if (reason === "external") auth.user!.local_reauthentication = false;
  if (reason === "missing") auth.user = null;
  if (reason === "grants") auth.user!.permissions = [];
  if (reason === "preview") auth.preview = true;
  if (reason === "no tenant") auth.user!.tenant_id = "";
  await act(async () => {
    render(reason === "RBAC" ? ui([]) : ui());
  });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(transport).not.toHaveBeenCalled();
});
it.each(["blank", "short", "more than 512 bytes", "username", "unchanged", "mismatch"])("blocks %s locally", async (why) => {
  const choice =
    why === "blank"
      ? " ".repeat(13)
      : why === "short"
        ? "🔑".repeat(10)
        : why === "more than 512 bytes"
          ? "🔑".repeat(129)
          : why === "username"
            ? auth.user!.subject.toUpperCase()
            : why === "unchanged"
              ? prior
              : replacement;
  render(ui());
  submit(choice, why === "mismatch" ? "wrong" : choice);
  await waitFor(() => expect(field(why === "mismatch" ? /Confirm new passphrase/ : /^New passphrase/)).toHaveAttribute("aria-invalid", "true"));
  expect(transport).not.toHaveBeenCalled();
});
it("sends the exact passphrases once to the same origin and verifies a new local session", async () => {
  render(ui());
  expect(field(/Current passphrase/)).toHaveAttribute("type", "password");
  expect(field(/Current passphrase/)).toHaveAttribute("autocomplete", "current-password");
  expect(field(/^New passphrase/)).toHaveAttribute("autocomplete", "new-password");
  submit();
  expect(await screen.findByText(/Your passphrase changed/)).toBeVisible();
  expect(read).toHaveBeenCalledTimes(2);
  expect(write).toHaveBeenCalledTimes(1);
  const action = write.mock.calls[0]![0] as RequestInit;
  expect(action).toMatchObject({
    method: "POST",
    mode: "same-origin",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    referrerPolicy: "no-referrer",
  });
  expect(action.headers).toMatchObject({
    "Idempotency-Key": expect.any(String),
    "X-CSRF-Token": "qa-csrf",
    "X-Tenant-ID": "tenant-a",
    "X-Trstctl-Expected-Subject": "local%2Boperator",
  });
  expect(JSON.parse(String(action.body))).toEqual({ current_passphrase: prior, new_passphrase: replacement });
  expect(screen.queryByLabelText(/Current passphrase/)).toBeNull();
  expect(document.body.textContent).not.toContain(replacement);
  expect(document.body.textContent).not.toContain(prior);
  expect(sessionStorage.length).toBe(0);
});
it.each(["subject", "tenant", "session", "grant", "method", "role", "denied"])("does not send a passphrase if the current account changes %s", async (mode) => {
  const other = { ...auth.user };
  if (mode === "subject") other.subject = "other";
  if (mode === "tenant") other.tenant_id = "other";
  if (mode === "session") other.signed_in_at = new Date().toISOString();
  if (mode === "grant") other.permissions = [];
  if (mode === "role") other.roles = ["other"];
  if (mode === "method") other.local_reauthentication = false;
  read.mockImplementation(() => (mode === "denied" ? reply({}, 403) : reply(other)));
  render(ui());
  submit();
  expect(await screen.findByRole("link", { name: "Sign in again" })).toHaveAttribute("href", "/login?reauth=1");
  expect(write).not.toHaveBeenCalled();
  expect(screen.queryByLabelText(/Current passphrase/)).toBeNull();
});
it.each([401, 403, 409, 422, 429, 500])("clears inputs on %s without displaying a server echo", async (status) => {
  write.mockImplementation(() =>
    reply(
      { detail: "redacted test sentinel" },
      status,
      status === 401 ? { "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", max_age="900"' } : undefined,
    ),
  );
  render(ui());
  submit();
  await screen.findByRole("alert");
  expect(write).toHaveBeenCalledTimes(1);
  expect(screen.queryByDisplayValue(prior)).toBeNull();
  expect(screen.queryByDisplayValue(replacement)).toBeNull();
  expect(document.body.textContent).not.toContain("redacted test sentinel");
  if (status === 401 || status === 409) expect(screen.getByRole("link", { name: "Sign in again" })).toHaveAttribute("href", "/login?reauth=1");
});
it.each(["lost reply", "not changed", "other tenant", "older session", "no local session"])("withholds success for %s", async (mode) => {
  write.mockImplementation(() => {
    if (mode === "lost reply") throw Error("synthetic disconnect");
    const next = { ...auth.user, signed_in_at: new Date().toISOString() };
    if (mode === "other tenant") next.tenant_id = "new";
    if (mode === "older session") next.signed_in_at = "2001-02-03T04:00:00Z";
    if (mode === "no local session") next.local_reauthentication = false;
    read.mockImplementation(() => reply(next));
    return reply({ changed: mode !== "not changed" });
  });
  render(ui());
  submit();
  expect(await screen.findByRole("alert")).toHaveTextContent(/Could not verify/);
  expect(screen.queryByText(/Your passphrase changed/)).toBeNull();
  expect(screen.queryByLabelText(/Current passphrase/)).toBeNull();
  expect(write).toHaveBeenCalledTimes(1);
});
it("aborts the check and drops the form when the active operator changes", async () => {
  let finish!: (r: Response) => void;
  const old = { ...auth.user };
  read.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const { rerender } = render(ui());
  submit();
  await waitFor(() => expect(finish).toBeDefined());
  auth.user!.subject = "other";
  rerender(ui());
  expect(read.mock.calls[0]![0].signal.aborted).toBe(true);
  await act(async () => finish(reply(old)));
  expect(write).not.toHaveBeenCalled();
  expect(screen.queryByDisplayValue(prior)).toBeNull();
  expect(screen.queryByDisplayValue(replacement)).toBeNull();
});
it("discards secrets on cancel and reopen", async () => {
  const view = render(ui());
  fireEvent.change(field(/Current passphrase/), { target: { value: prior } });
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(close).toHaveBeenCalledOnce();
  view.unmount();
  render(ui());
  expect(field(/Current passphrase/)).toHaveValue("");
  expect(write).not.toHaveBeenCalled();
});
it("never retries after an uncertain session readback and clears inputs before the reply", async () => {
  let finish!: (v: Response) => void;
  write.mockImplementationOnce(
    () =>
      new Promise((r) => {
        finish = r;
      }),
  );
  render(ui());
  submit();
  await waitFor(() => expect(finish).toBeDefined());
  expect(screen.queryByDisplayValue(prior)).toBeNull();
  expect(screen.queryByDisplayValue(replacement)).toBeNull();
  expect(screen.getByRole("button", { name: "Save passphrase" })).toBeDisabled();
  read.mockImplementationOnce(() => reply({}, 401));
  await act(async () => finish(reply({ changed: true })));
  expect(await screen.findByRole("alert")).toHaveTextContent(/Could not verify/);
  expect(write).toHaveBeenCalledTimes(1);
});
