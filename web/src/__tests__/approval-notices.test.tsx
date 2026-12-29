import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ToastProvider } from "@/components/ToastProvider";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider } from "@/lib/query";
import { canRetryDelivery, deliveryProblem, retryingDelivery, meaningfulAttention } from "@/lib/notificationAttention";
import { Notifications } from "@/pages/Notifications";
import type { Notification } from "@/lib/api";

const { principal, mocks } = vi.hoisted(() => ({
  principal: { tenant_id: "tenant-one", subject: "reviewer", permissions: ["*"] },
  mocks: { notifications: vi.fn(), notification: vi.fn(), notificationChannels: vi.fn(), notificationRoutingPolicies: vi.fn(), requeueNotification: vi.fn() },
}));
vi.mock("@/auth/AuthProvider", async (original) => ({ ...(await original<typeof import("@/auth/AuthProvider")>()), useAuth: () => ({ user: principal }) }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...mocks } };
});

const id = "d7acd968-b903-5fdc-942d-536f9ca56a34";
const target = "mcp:" + "9".repeat(64);
const request = {
  request_id: id,
  resource_id: target,
  resource_kind: "mcp_tool",
  action: "execute",
  status: "pending" as const,
  expires_at: "2099-02-25T13:04:08.123456Z",
  operation: "deleteOwner",
  resource_name: "Remove an owner",
};
const row: Notification = {
  id: "513",
  tenant_id: "tenant-one",
  kind: "approval.requested",
  destination: "notification.approval",
  operation_id: "approval-" + id,
  idempotency_key: "approval-request:" + id,
  subject: target,
  status: "dead",
  severity: "warning",
  attempts: 10,
  last_error: "notification_receiver_not_configured",
  approval: request,
  created_at: "2026-12-18T00:00:00Z",
};
beforeEach(() => {
  Object.values(mocks).forEach((fn) => fn.mockReset());
  principal.permissions = ["*"];
  mocks.notificationChannels.mockResolvedValue({ items: [] });
  mocks.notificationRoutingPolicies.mockResolvedValue({ items: [] });
});
afterEach(() => {
  vi.useRealTimers();
});

function open(items: Notification[]) {
  mocks.notifications.mockResolvedValue({ items });
  mocks.notification.mockResolvedValue(items[0]);
  return render(
    <AppQueryProvider>
      <MemoryRouter>
        <ToastProvider>
          <RbacProvider permissions={principal.permissions}>
            <Notifications />
          </RbacProvider>
        </ToastProvider>
      </MemoryRouter>
    </AppQueryProvider>,
  );
}

it("separates the current approval decision from its original failed delivery in every view", async () => {
  const user = userEvent.setup();
  open([{ ...row, approval: { ...request, status: "approved" } }]);
  const alert = within(await screen.findByRole("article"));
  expect(alert.getByRole("heading", { name: request.resource_name })).toBeVisible();
  expect(alert.getByText("deleteOwner")).toBeVisible();
  expect(alert.getByText("Approved")).toBeVisible();
  expect(alert.getByText("Receiver missing")).toBeVisible();
  expect(alert.queryByText("No owner returned")).toBeNull();
  expect(alert.queryByText("No deadline returned")).toBeNull();
  expect(alert.queryByRole("button", { name: "Retry delivery" })).toBeNull();
  expect(alert.queryByRole("link")).toBeNull();
  await user.click(screen.getByRole("tab", { name: "Delivery failures (1)" }));
  expect(screen.getByText("Approved")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Requeue notification 513" })).toBeNull();
  await user.click(screen.getByRole("tab", { name: "History" }));
  expect(screen.getByText("Approved")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "View details for notification 513" }));
  const dialog = within(await screen.findByRole("dialog"));
  expect(await dialog.findByText("Approved")).toBeVisible();
  expect(dialog.getByText(id)).toBeVisible();
  expect(dialog.getByText(target)).toBeVisible();
  expect(dialog.getByText(/The review is closed/i)).toBeVisible();
  expect(dialog.queryByText(/choose Retry delivery/i)).toBeNull();
  expect(mocks.requeueNotification).not.toHaveBeenCalled();
});

it("links the exact pending approval and retries only that failed notice", async () => {
  const user = userEvent.setup();
  open([row]);
  const alert = within(await screen.findByRole("article"));
  expect(alert.getByRole("link", { name: "Review approval request" })).toHaveAttribute("href", "/approvals?request=" + id);
  expect(alert.getByText("Pending review")).toBeVisible();
  expect(alert.getByText("Approval deadline")).toBeVisible();
  mocks.requeueNotification.mockResolvedValue({ ...row, status: "pending", attempts: 0, last_error: undefined });
  await user.click(alert.getByRole("button", { name: "Retry delivery" }));
  expect(mocks.requeueNotification).toHaveBeenCalledExactlyOnceWith("513");
});

it.each(["denied", "expired", "superseded", "consumed", "approved"] as const)("keeps %s approval evidence without a retry action", (status) => {
  expect(canRetryDelivery({ ...row, approval: { ...request, status } })).toBe(false);
});
it.each([
  ["missing record", { approval: undefined }],
  ["other tenant target", { subject: "mcp:" + "1".repeat(64) }],
  ["wrong operation", { operation_id: "approval-elsewhere" }],
  ["contradictory key", { idempotency_key: "approval-request:other" }],
  ["wrong destination", { destination: "notification.other" }],
  ["different request", { approval: { ...request, request_id: "different" } }],
  ["different action", { approval: { ...request, action: "delete" } }],
  ["past deadline", { approval: { ...request, expires_at: "2001-01-01T00:00:00Z" } }],
  ["date parsed as a year", { approval: { ...request, expires_at: "2099" } }],
  ["impossible day", { approval: { ...request, expires_at: "2099-02-29T00:00:00Z" } }],
  ["missing timezone", { approval: { ...request, expires_at: "2099-01-01T00:00:00" } }],
] as const)("refuses a stale or uncertain approval retry for %s", (_reason, bad) => {
  expect(canRetryDelivery({ ...row, ...bad })).toBe(false);
});
it("preserves retry for other alerts sharing the transport", () => {
  expect(canRetryDelivery({ ...row, kind: "emergency.access", approval: undefined, operation_id: "emergency-one", idempotency_key: "emergency-one" })).toBe(
    true,
  );
  expect(canRetryDelivery({ ...row, approval: { ...request, expires_at: "2099-03-01T00:00:00+01:00" } })).toBe(true);
});

it.each(["viewer", "delivery manager", "wrong tenant", "missing record", "wrong resource"] as const)(
  "keeps unavailable review data out of %s views",
  async (role) => {
    const user = userEvent.setup();
    if (role === "viewer") principal.permissions = ["notifications:read"];
    if (role === "delivery manager") principal.permissions = ["notifications:read", "notifications:write", "certs:issue"];
    open([
      {
        ...row,
        detail: "Raw stale review context",
        tenant_id: role === "wrong tenant" ? "other" : row.tenant_id,
        subject: role === "wrong resource" ? "mcp:" + "4".repeat(64) : row.subject,
        approval: role === "missing record" ? undefined : request,
      },
    ]);
    const alert = within(await screen.findByRole("article"));
    expect(alert.getByText("Approval status unavailable")).toBeVisible();
    expect(alert.queryByRole("link")).toBeNull();
    expect(alert.queryByRole("button", { name: "Retry delivery" })).toBeNull();
    expect(screen.queryByText(request.resource_name)).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Delivery failures (1)" }));
    expect(screen.queryByText(request.resource_name)).toBeNull();
    expect(screen.queryByRole("button", { name: "Requeue notification 513" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "View details for notification 513" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(await dialog.findByText("Approval status unavailable")).toBeVisible();
    expect(dialog.queryByText(request.resource_name)).toBeNull();
    expect(dialog.queryByText(/^mcp:/)).toBeNull();
    expect(dialog.queryByText("Raw stale review context")).toBeNull();
    expect(dialog.queryByText(/choose Retry delivery/i)).toBeNull();
  },
);

it("removes the action when a request expires on the open page and refuses stale clicks", async () => {
  const end = Date.now() + 45000;
  open([{ ...row, approval: { ...request, expires_at: new Date(end).toISOString() } }]);
  const button = await screen.findByRole("button", { name: "Retry delivery" });
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(end);
  fireEvent.click(button);
  expect(mocks.requeueNotification).not.toHaveBeenCalled();
  await act(async () => {
    window.dispatchEvent(new Event("focus"));
  });
  expect(screen.queryByRole("button", { name: "Retry delivery" })).toBeNull();
  expect(screen.queryByRole("link", { name: "Review approval request" })).toBeNull();
});

it.each(["closed", "missing", "mismatch", "failed"] as const)("discards a cached pending retry when the fresh detail is %s", async (state) => {
  const user = userEvent.setup();
  open([row]);
  if (state === "closed") mocks.notification.mockResolvedValue({ ...row, approval: { ...request, status: "consumed" } });
  if (state === "missing") mocks.notification.mockResolvedValue({ ...row, approval: undefined });
  if (state === "mismatch")
    mocks.notification.mockResolvedValue({
      ...row,
      subject: "mcp:" + "e".repeat(64),
      approval: { ...request, resource_id: "mcp:" + "e".repeat(64), resource_name: "Wrong approval" },
    });
  if (state === "failed") mocks.notification.mockRejectedValue(new Error("review no longer available"));
  await user.click(await screen.findByRole("button", { name: "Review details" }));
  const dialog = within(await screen.findByRole("dialog"));
  expect(await dialog.findByText(state === "closed" ? "Approval used" : "Approval status unavailable")).toBeVisible();
  expect(dialog.queryByText("Wrong approval")).toBeNull();
  await user.click(dialog.getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("button", { name: "Retry delivery" })).toBeNull();
  expect(screen.queryByRole("link", { name: "Review approval request" })).toBeNull();
  expect(mocks.requeueNotification).not.toHaveBeenCalled();
});

it("can still review a non-MCP approval returned by its authorized domain without inventing an owner", async () => {
  principal.permissions = ["notifications:read", "notifications:write", "certs:issue"];
  open([
    {
      ...row,
      subject: "host-1",
      approval: { ...request, resource_kind: "identity", resource_id: "host-1", action: "rotate", resource_name: "Service identity", operation: undefined },
    },
  ]);
  const alert = within(await screen.findByRole("article"));
  expect(alert.getByRole("heading", { name: "Service identity" })).toBeVisible();
  expect(alert.getByText("rotate")).toBeVisible();
  expect(alert.queryByText("No owner returned")).toBeNull();
  expect(alert.getByRole("button", { name: "Retry delivery" })).toBeEnabled();
});

const stopped = { ...row, last_error: "notification_approval_inactive" };
it("shows a deliberate approval stop in history without asking the operator to repair delivery", async () => {
  const user = userEvent.setup();
  open([{ ...stopped, approval: { ...request, status: "denied" } }]);
  const history = await screen.findByRole("tab", { name: "History" });
  await user.click(history);
  expect(await screen.findByText("Stopped")).toBeVisible();
  expect(screen.getByText("Denied")).toBeVisible();
  expect(screen.getByText(/Delivery stopped because the review is no longer actionable/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Requeue notification 513" })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Delivery failures (1)" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "View details for notification 513" }));
  const panel = within(await screen.findByRole("dialog"));
  expect(await panel.findByText("Denied")).toBeVisible();
  expect(panel.getByText("Stopped")).toBeVisible();
  expect(panel.getByText(/Delivery stopped because the review is no longer actionable/)).toBeVisible();
  expect(panel.queryByText(stopped.last_error)).toBeNull();
});
it("keeps a stopped approval out of active queues even with a stale pending status", () => {
  for (const status of ["read", "pending", "dead"] as const) {
    const notice = { ...stopped, status };
    expect(deliveryProblem(notice)).toBe(false);
    expect(canRetryDelivery(notice)).toBe(false);
    expect(retryingDelivery(notice)).toBe(false);
    expect(meaningfulAttention([notice])).toEqual([]);
  }
  expect(deliveryProblem({ ...stopped, kind: "emergency.access" })).toBe(true);
  expect(deliveryProblem({ ...stopped, destination: "notification.other" })).toBe(true);
  expect(deliveryProblem({ ...row, approval: { ...request, status: "denied" } })).toBe(true);
});
it.each(["accepted", "conflict"] as const)("refreshes the authorization-bound approval after a retry result of %s", async (result) => {
  const user = userEvent.setup();
  open([row]);
  const retry = await screen.findByRole("button", { name: "Retry delivery" });
  if (result === "accepted")
    mocks.requeueNotification.mockResolvedValue({ ...row, subject: undefined, approval: undefined, status: "pending", attempts: 0, last_error: undefined });
  else mocks.requeueNotification.mockRejectedValue(new Error("Approval decision changed"));
  mocks.notifications.mockResolvedValue({ items: [{ ...row, approval: { ...request, status: "approved" } }] });
  await user.click(retry);
  expect(await screen.findByText("Approved")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Retry delivery" })).toBeNull();
  expect(mocks.requeueNotification).toHaveBeenCalledExactlyOnceWith(row.id);
  expect(mocks.notifications).toHaveBeenCalledTimes(2);
});

it.each(["reviewer", "viewer"])("hides empty certificate fields from a %s reading an approval receipt", async (role) => {
  if (role === "viewer") principal.permissions = ["notifications:read"];
  open([row]);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Review details" }));
  const dialog = within(await screen.findByRole("dialog"));
  if (role === "reviewer") {
    expect(await dialog.findByText("Approval deadline")).toBeVisible();
    expect(dialog.getByText(target)).toBeVisible();
  } else expect(await dialog.findByText("Approval status unavailable")).toBeVisible();
  expect(dialog.queryByText("No deadline returned")).toBeNull();
  expect(dialog.queryByText("Not after")).toBeNull();
  expect(dialog.queryByText("Certificate")).toBeNull();
  expect(dialog.queryByText("Owner email")).toBeNull();
  expect(dialog.queryByText("Threshold days")).toBeNull();
});
it("preserves supplied certificate evidence separately from its approval deadline", async () => {
  const user = userEvent.setup();
  open([
    {
      ...row,
      subject: "cert-1",
      certificate_id: "cert-1",
      serial: "9e13",
      owner_name: "Responsible person",
      not_after: "2099-06-13T13:00:00Z",
      threshold_days: 30,
      approval: {
        ...request,
        resource_id: "cert-1",
        resource_kind: "certificate",
        action: "revoke",
        operation: undefined,
        resource_name: "Service certificate",
      },
    },
  ]);
  await user.click(await screen.findByRole("button", { name: "Review details" }));
  const dialog = within(await screen.findByRole("dialog"));
  expect(await dialog.findByText("Approval deadline")).toBeVisible();
  expect(dialog.getByText("Not after")).toBeVisible();
  expect(dialog.getByText("9e13")).toBeVisible();
  expect(dialog.getByText("Responsible person")).toBeVisible();
  expect(dialog.getByText("Threshold days")).toBeVisible();
});
