import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { RbacProvider } from "@/components/rbac";
import { ProviderAccessConsentPanel } from "@/components/ProviderAccessConsentPanel";
import { AppQueryProvider } from "@/lib/query";
import type { Me } from "@/lib/api";

const { auth } = vi.hoisted(() => ({ auth: { user: null as Me | null } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
const grants = ["access:read", "access:write"];
const now = () => new Date(Date.now() + 3600000).toISOString();
const request = () => ({
  grant_id: "grant-a",
  operator_email: "demo@example.test",
  reason: "Recover test",
  expires_at: now(),
  requested_at: new Date().toISOString(),
  denied: false,
  approvals: 0,
});
const consent = { grant_id: "grant-a", subject: "someone", approve: true, reason: "Test decision", decided_at: "2026-12-03T01:00:01Z" };
const policy = { configured: true, require_tenant_consent: true, approvals: 3, set_by: "reviewer", set_at: "2026-12-03T00:00:00Z" };
const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const sends = vi.fn();
let getPolicy = () => Promise.resolve(answer(policy)),
  getRequests = () => Promise.resolve(answer({ items: [request()] })),
  getHistory = () => Promise.resolve(answer({ items: [] }));
const fetcher = vi.fn(async (path: string, init: RequestInit) => {
  if (init.method === "PUT" || init.method === "POST") return sends(path, init);
  if (path === "/api/v1/provider-access/policy") return getPolicy();
  if (path === "/api/v1/provider-access/requests") return getRequests();
  if (path === "/api/v1/provider-access/consents/grant-a") return getHistory();
  return answer({ detail: "unexpected request" }, 404);
});
beforeEach(() => {
  auth.user = { subject: "reviewer+test", tenant_id: "tenant-1", permissions: grants };
  sends.mockReset();
  fetcher.mockClear();
  const current = request();
  getPolicy = () => Promise.resolve(answer(policy));
  getRequests = () => Promise.resolve(answer({ items: [current] }));
  getHistory = () => Promise.resolve(answer({ items: [] }));
  vi.stubGlobal("fetch", fetcher);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});
function ui(permissions = auth.user?.permissions ?? []) {
  return (
    <AppQueryProvider>
      <RbacProvider permissions={permissions}>
        <ProviderAccessConsentPanel />
      </RbacProvider>
    </AppQueryProvider>
  );
}
const review = async () => fireEvent.click(await screen.findByRole("button", { name: "Review decisions" }));
const action = (name: string) => screen.queryByRole("button", { name });
it.each(["no role", "session missing", "write only", "RBAC denied"])("makes no provider calls under %s", async (why) => {
  if (why === "no role") auth.user!.permissions = [];
  if (why === "write only") auth.user!.permissions = ["access:write"];
  if (why === "session missing") auth.user = null;
  await act(async () => {
    render(why === "RBAC denied" ? ui([]) : ui());
  });
  expect(fetcher).not.toHaveBeenCalled();
  expect(screen.queryByText(/consent is not required/)).toBeNull();
});
it("never calls missing evidence consent off or an empty queue", async () => {
  let finish!: (v: Response) => void;
  const slow = new Promise<Response>((resolve) => (finish = resolve));
  getPolicy = () => slow;
  getRequests = async () => answer({ detail: "private outage" }, 503);
  render(ui());
  expect(screen.queryByText(/consent is not required/)).toBeNull();
  expect(screen.queryByText(/No open Provider/)).toBeNull();
  await act(async () => finish(answer({ detail: "private outage" }, 403)));
  expect(await screen.findByText(/Cannot read the consent policy/)).toBeVisible();
  expect(await screen.findByText(/Cannot read emergency requests/)).toBeVisible();
  expect(screen.queryByText(/private outage/)).toBeNull();
  expect(screen.queryByText(/consent is not required/)).toBeNull();
  expect(screen.queryByText(/No open Provider/)).toBeNull();
  expect(action("Require this tenant's consent")).toBeNull();
});
it("exposes authorized decisions to readers without casting a vote", async () => {
  auth.user!.permissions = ["access:read"];
  getHistory = async () => answer({ items: [consent] });
  render(ui());
  await review();
  expect(await screen.findByText(consent.subject)).toBeVisible();
  expect(screen.getByText(consent.reason)).toBeVisible();
  expect(action("Approve")).toBeNull();
  expect(action("Stop requiring this tenant's consent")).toBeNull();
  expect(sends).not.toHaveBeenCalled();
});
it.each([
  "denied",
  "wrong record",
  "history denied",
  "previous vote",
  "stale count",
  "expired",
  "bad deadline",
  "no policy",
  "malformed response",
  "already approved",
])("disallows a decision for %s", async (why) => {
  const item = request();
  if (why === "expired") item.expires_at = "2001-01-01T00:00:00Z";
  if (why === "bad deadline") item.expires_at = "unreliable";
  if (why === "denied") item.denied = true;
  if (why === "stale count") item.approvals = 1;
  if (why === "no policy") getPolicy = async () => answer({ ...policy, require_tenant_consent: false });
  if (why === "already approved") {
    item.approvals = 3;
    getHistory = async () => answer({ items: ["a", "b", "c"].map((subject) => ({ ...consent, subject })) });
  }
  if (why === "wrong record") getHistory = async () => answer({ items: [{ ...consent, grant_id: "other" }] });
  if (why === "previous vote") {
    item.approvals = 1;
    getHistory = async () => answer({ items: [{ ...consent, subject: auth.user!.subject }] });
  }
  if (why === "history denied") getHistory = async () => answer({ detail: "private outage" }, 403);
  if (why === "malformed response") getHistory = async () => answer({ items: [{ ...consent, approve: "no" }] });
  getRequests = async () => answer({ items: [item] });
  render(ui());
  await review();
  await waitFor(() => expect(screen.queryByText(/Reading decisions/)).toBeNull());
  expect(fetcher.mock.calls.some(([path]) => path.endsWith("/consents/grant-a"))).toBe(true);
  if (["wrong record", "malformed response"].includes(why)) expect(screen.queryByText(consent.subject)).toBeNull();
  expect(screen.queryByText(/private outage/)).toBeNull();
  expect(action("Approve")).toBeNull();
  expect(action("Deny")).toBeNull();
  expect(sends).not.toHaveBeenCalled();
});
it("checks expiry again at submit even after the browser sleeps", async () => {
  render(ui());
  await review();
  const approve = await screen.findByRole("button", { name: "Approve" });
  const later = Date.now() + 7200000;
  vi.spyOn(Date, "now").mockReturnValue(later);
  fireEvent.click(approve);
  expect(sends).not.toHaveBeenCalled();
  expect(await screen.findByText(/This request has expired/)).toBeVisible();
});
it.each([true, false])("records the precise grant and reviewer once for approve=%s", async (approve) => {
  const user = userEvent.setup();
  sends.mockImplementation(async () => answer({ ...consent, subject: auth.user!.subject, approve, reason: "reviewed" }, 201));
  render(ui());
  await review();
  expect(await screen.findByRole("button", { name: "Deny" })).toBeDisabled();
  await user.type(screen.getByRole("textbox", { name: /Reason/ }), "reviewed");
  await user.click(screen.getByRole("button", { name: approve ? "Approve" : "Deny" }));
  expect(await screen.findByText(/Your (approval|denial) of grant grant-a is recorded/)).toBeVisible();
  expect(action("Approve")).toBeNull();
  expect(sends).toHaveBeenCalledTimes(1);
  const [path, init] = sends.mock.calls[0]!;
  expect(path).toBe("/api/v1/provider-access/consents/grant-a");
  expect(init.method).toBe("POST");
  expect(JSON.parse(init.body)).toEqual({ approve, reason: "reviewed" });
  expect(init.headers).toMatchObject({ "Idempotency-Key": expect.any(String), "X-Tenant-ID": "tenant-1", "X-Trstctl-Expected-Subject": "reviewer%2Btest" });
});
it.each(["tenant", "role", "subject", "renewed"])("forgets a pending history on a %s change", async (change) => {
  let finish!: (v: Response) => void;
  getHistory = () =>
    new Promise((r) => {
      finish = r;
    });
  const { rerender } = render(ui());
  await review();
  await waitFor(() => expect(finish).toBeDefined());
  if (change === "tenant") auth.user!.tenant_id = "other";
  if (change === "role") auth.user!.permissions = ["access:read"];
  if (change === "subject") auth.user!.subject = "another";
  if (change === "renewed") auth.user!.signed_in_at = new Date().toISOString();
  rerender(ui());
  await act(async () => finish(answer({ items: [consent] })));
  expect(screen.queryByText(consent.reason)).toBeNull();
  expect(action("Approve")).toBeNull();
  expect(sends).not.toHaveBeenCalled();
});
it("reviews consent changes without silently resetting the approval count", async () => {
  const next = { ...policy, require_tenant_consent: false };
  sends.mockImplementation(async () => {
    getPolicy = async () => answer(next);
    return answer(next);
  });
  render(ui());
  fireEvent.click(await screen.findByRole("button", { name: "Stop requiring this tenant's consent" }));
  expect(sends).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Confirm policy change" }));
  await waitFor(() => expect(sends).toHaveBeenCalledTimes(1));
  const [path, init] = sends.mock.calls[0]!;
  expect(path).toBe("/api/v1/provider-access/policy");
  expect(init.method).toBe("PUT");
  expect(JSON.parse(init.body)).toEqual({ require_tenant_consent: false, approvals: 3 });
  expect(init.headers).toMatchObject({ "Idempotency-Key": expect.any(String), "X-Tenant-ID": "tenant-1", "X-Trstctl-Expected-Subject": "reviewer%2Btest" });
  expect(await screen.findByText(/Consent is no longer required/)).toBeVisible();
});
it("refuses a changed policy between review and submit", async () => {
  render(ui());
  fireEvent.click(await screen.findByRole("button", { name: "Stop requiring this tenant's consent" }));
  getPolicy = async () => answer({ ...policy, approvals: 4 });
  fireEvent.click(screen.getByRole("button", { name: "Confirm policy change" }));
  expect(await screen.findByText(/Review the current policy/)).toBeVisible();
  expect(sends).not.toHaveBeenCalled();
});
it("retrieves a closed grant by ID without opening a decision path", async () => {
  getRequests = async () => answer({ items: [] });
  getHistory = async () => answer({ items: [consent] });
  render(ui());
  await screen.findByText(/No open Provider/);
  const field = screen.getByRole("textbox", { name: "Grant ID" });
  fireEvent.change(field, { target: { value: "grant-a" } });
  fireEvent.click(screen.getByRole("button", { name: "Look up past decisions" }));
  expect(await screen.findByText(consent.subject)).toBeVisible();
  expect(action("Deny")).toBeNull();
  expect(action("Approve")).toBeNull();
  fireEvent.change(field, { target: { value: "../other" } });
  expect(screen.queryByText(consent.subject)).toBeNull();
  expect(screen.getByRole("button", { name: "Look up past decisions" })).toBeDisabled();
  expect(fetcher.mock.calls.filter(([path]) => path.includes("/consents/"))).toHaveLength(1);
});
it.each(["history", "requests"])("does not turn a malformed %s response into zero votes", async (fail) => {
  if (fail === "history") getHistory = async () => answer({});
  else getRequests = async () => answer({});
  render(ui());
  if (fail === "history") await review();
  expect(await screen.findByText(/Cannot (verify the decisions|read emergency requests)/)).toBeVisible();
  expect(screen.queryByText(/No open Provider/)).toBeNull();
  expect(action("Approve")).toBeNull();
});
it.each(["wrong target", "wrong subject", "wrong outcome", "lost reply"])("withholds a receipt for %s", async (why) => {
  sends.mockImplementation(async () =>
    why === "lost reply"
      ? answer({}, 503)
      : answer({
          ...consent,
          subject: why === "wrong subject" ? "wrong" : auth.user!.subject,
          grant_id: why === "wrong target" ? "other" : "grant-a",
          approve: why !== "wrong outcome",
        }),
  );
  render(ui());
  await review();
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  expect(await screen.findByText(/Your decision could not be confirmed/)).toBeVisible();
  expect(screen.queryByText(/Your approval/)).toBeNull();
  expect(action("Approve")).toBeNull();
  expect(sends).toHaveBeenCalledTimes(1);
});
