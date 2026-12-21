import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { ToastProvider } from "@/components/ToastProvider";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider } from "@/lib/query";
import { Notifications } from "@/pages/Notifications";

const { api, user } = vi.hoisted(() => ({
  api: {
    notifications: vi.fn(),
    notification: vi.fn(),
    notificationChannels: vi.fn(),
    notificationRoutingPolicies: vi.fn(),
    acceptExpiryNotice: vi.fn(),
    handOffExpiryNotice: vi.fn(),
    markNotificationRead: vi.fn(),
    requeueNotification: vi.fn(),
  },
  user: { tenant_id: "tenant-a", subject: "test-operator", permissions: ["notifications:read", "notifications:write"] },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user }) }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));
const cert = "5545c3db-5244-4de3-ad1a-a64cef82dc5e";
const digest = "ab".repeat(32);
const query = "expiry=310&certificate=" + cert + "&delivery=" + digest;
const receipt = { id: "notification.delivery:" + digest, channel: "email", attempts: 1, delivered_at: "2026-12-16T10:00:00Z" };
const notice = {
  id: "310",
  tenant_id: "tenant-a",
  certificate_id: cert,
  subject: "CN=payments.example.test",
  kind: "certificate.expiry",
  destination: "notification.expiry_owner",
  severity: "critical",
  status: "sent",
  attempts: 1,
  created_at: "2026-12-16T10:00:00Z",
  delivered_at: receipt.delivered_at,
  deliveries: [receipt],
  response: { due_at: "2099-01-01T00:00:00Z", assigned_to_you: true, state: "waiting", responder: "Alex" },
};
function Location() {
  return <output aria-label="Current address">{useLocation().search || "inbox"}</output>;
}
function page(search = query) {
  return render(
    <AppQueryProvider>
      <MemoryRouter initialEntries={["/notifications?" + search]}>
        <ToastProvider>
          <RbacProvider permissions={user.permissions}>
            <Location />
            <Notifications />
          </RbacProvider>
        </ToastProvider>
      </MemoryRouter>
    </AppQueryProvider>,
  );
}
function noWrites() {
  for (const action of [api.acceptExpiryNotice, api.handOffExpiryNotice, api.markNotificationRead, api.requeueNotification])
    expect(action).not.toHaveBeenCalled();
}
describe("Review a certificate expiry email", () => {
  beforeEach(() => {
    for (const mock of Object.values(api)) mock.mockReset();
    user.permissions = ["notifications:read", "notifications:write"];
    api.notifications.mockResolvedValue({ items: [] });
    api.notificationChannels.mockResolvedValue({ items: [] });
    api.notificationRoutingPolicies.mockResolvedValue({ items: [] });
    api.notification.mockResolvedValue(notice);
  });
  it("opens the exact personal email outside the current inbox page without marking it read or accepting", async () => {
    const reader = userEvent.setup();
    api.notifications.mockResolvedValue({ items: [{ ...notice, id: "999", certificate_id: "other" }] });
    page(query + "&status=sent");
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 310" }));
    expect(api.notification).toHaveBeenCalledWith("310");
    expect(dialog.getByText("Waiting for Alex")).toBeVisible();
    expect(dialog.getByRole("button", { name: "Accept responsibility" })).toBeVisible();
    expect(dialog.getByText(cert, { exact: true })).toBeVisible();
    noWrites();
    await reader.keyboard("{Escape}");
    expect(screen.getByLabelText("Current address")).toHaveTextContent("?status=sent");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    noWrites();
  });
  it("shows the certificate's whole expiry case in order", async () => {
    api.notifications.mockImplementation(async (options?: { expiryCase?: string }) =>
      options?.expiryCase === cert
        ? {
            items: [
              { ...notice, id: "300", destination: "notification.expiry", idempotency_key: "expiry:" + cert, response: undefined },
              { ...notice, id: "310", idempotency_key: "expiry-person:" + cert, response: { ...notice.response, state: "handed_off", actor: "alex" } },
              { ...notice, id: "320", status: "pending", idempotency_key: "expiry-backup:" + cert + ":1", response: undefined },
            ],
          }
        : { items: [] },
    );
    page();
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 310" }));
    const history = within(await dialog.findByRole("region", { name: "Case history" }));
    expect(await history.findByText(/Team notice/)).toBeVisible();
    expect(history.getByText(/Personal request to the owner/)).toBeVisible();
    expect(history.getByText(/Response: handed_off by alex/)).toBeVisible();
    expect(history.getByText(/Escalation to a backup responder/)).toBeVisible();
    expect(api.notifications).toHaveBeenCalledWith(expect.objectContaining({ expiryCase: cert, order: "asc" }));
    noWrites();
  });

  it("reads the team receipt without offering an individual response", async () => {
    api.notification.mockResolvedValue({ ...notice, destination: "notification.expiry", response: undefined });
    page();
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 310" }));
    expect(dialog.getByText(cert, { exact: true })).toBeVisible();
    expect(dialog.queryByRole("button", { name: "Accept responsibility" })).toBeNull();
    noWrites();
  });
  it("honors the reader's grants even when the notice names the current user", async () => {
    user.permissions = ["notifications:read"];
    page();
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 310" }));
    expect(dialog.queryByRole("button", { name: "Accept responsibility" })).toBeNull();
    expect(dialog.queryByRole("button", { name: "Hand off" })).toBeNull();
    noWrites();
  });
  it.each([
    { id: "311" },
    { tenant_id: "tenant-b" },
    { certificate_id: "other" },
    { kind: "approval.requested" },
    { destination: "notification.risk" },
    { deliveries: [] },
    { deliveries: [{ ...receipt, channel: "slack" }] },
    { deliveries: [{ ...receipt, id: "notification.delivery:" + "c".repeat(64) }] },
    { deliveries: [{ ...receipt, delivered_at: "" }] },
  ])("rejects a mismatched read %j", async (delta) => {
    api.notification.mockResolvedValue({ ...notice, ...delta });
    page();
    expect(await screen.findByText("Could not confirm this expiry email")).toBeVisible();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("Waiting for Alex")).toBeNull();
    noWrites();
  });
  it.each([
    "expiry=310",
    query + "&expiry=310",
    query + "&delivery=" + digest,
    query + "&certificate=" + cert,
    query.replace("310", "0"),
    query.replace("310", "310a"),
    query.replace("310", "4503599627370497"),
    query.replace(cert, "00000000-0000-0000-0000-000000000000"),
    query.replace(cert, "not-a-certificate"),
    query.replace(digest, "other"),
  ])("does not fetch a malformed reference %s", async (value) => {
    page(value);
    expect(await screen.findByText("Could not confirm this expiry email")).toBeVisible();
    expect(api.notification).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
    noWrites();
  });
  it("does not request a linked receipt when read access is missing", async () => {
    user.permissions = [];
    page();
    expect(await screen.findByText("Could not confirm this expiry email")).toBeVisible();
    expect(api.notification).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("button", { name: "Check this email again" })).toBeNull();
    await userEvent.setup().click(screen.getByRole("button", { name: "Return to alerts" }));
    expect(screen.getByLabelText("Current address")).toHaveTextContent("inbox");
    noWrites();
  });
  it("rechecks an unavailable receipt without writing", async () => {
    api.notification.mockRejectedValueOnce(new Error("temporarily offline"));
    page();
    expect(await screen.findByText("Could not confirm this expiry email")).toBeVisible();
    expect(screen.queryByRole("dialog")).toBeNull();
    await userEvent.setup().click(screen.getByRole("button", { name: "Check this email again" }));
    expect(await screen.findByRole("dialog", { name: "Notification 310" })).toBeVisible();
    noWrites();
  });
});
