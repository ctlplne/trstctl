import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ToastProvider } from "@/components/ToastProvider";
import { RbacProvider } from "@/components/rbac";
import { messages } from "@/i18n/messages";
import { Notifications } from "@/pages/Notifications";
import { ExpiryResponsePanel, NextExpiryReply } from "@/pages/notifications/ExpiryResponsePanel";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    notifications: vi.fn(),
    notification: vi.fn(),
    notificationChannels: vi.fn(),
    createNotificationChannel: vi.fn(),
    updateNotificationChannel: vi.fn(),
    deleteNotificationChannel: vi.fn(),
    notificationRoutingPolicies: vi.fn(),
    notificationRoutingPreview: vi.fn(),
    previewNotificationRoutingPolicy: vi.fn(),
    createNotificationRoutingPolicy: vi.fn(),
    updateNotificationRoutingPolicy: vi.fn(),
    deleteNotificationRoutingPolicy: vi.fn(),
    testNotificationChannel: vi.fn(),
    acceptExpiryNotice: vi.fn(),
    handOffExpiryNotice: vi.fn(),
    markNotificationRead: vi.fn(),
    requeueNotification: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

// The tickets on this page have their own request and their own test.
vi.mock("@/lib/heldActionsApi", async (original) => ({
  ...(await original<typeof import("@/lib/heldActionsApi")>()),
  listTickets: vi.fn().mockResolvedValue({ items: [] }),
}));

const catalog = [
  { id: "email", label: "Email", category: "smtp", configured: false, delivery: "notification.* outbox fanout" },
  { id: "slack", label: "Slack", category: "chat", configured: false, delivery: "notification.* outbox fanout" },
  { id: "msteams", label: "Microsoft Teams", category: "chat", configured: false, delivery: "notification.* outbox fanout" },
  { id: "sms", label: "SMS", category: "mobile", configured: false, delivery: "notification.* outbox fanout" },
  { id: "siem", label: "SIEM", category: "security", configured: false, delivery: "notification.* outbox fanout" },
  { id: "pagerduty", label: "PagerDuty", category: "incident", configured: false, delivery: "notification.* outbox fanout" },
  { id: "opsgenie", label: "OpsGenie", category: "incident", configured: false, delivery: "notification.* outbox fanout" },
  { id: "webhook", label: "Webhook", category: "webhook", configured: false, delivery: "notification.* outbox fanout" },
];

function renderNotifications(initialTimeZone?: string) {
  const page = (
    <AppQueryProvider>
      <MemoryRouter>
        <ToastProvider>
          <Notifications />
        </ToastProvider>
      </MemoryRouter>
    </AppQueryProvider>
  );
  return render(initialTimeZone ? <IntlProvider initialTimeZone={initialTimeZone}>{page}</IntlProvider> : page);
}

describe("Global Alert Center", () => {
  it.each(["attention", "failures", "history", "routing", "response"])("preserves evidence without offering writes to a reader in %s", async (view) => {
    const base = { tenant_id: "t1", created_at: "2026-12-18T00:00:00Z", severity: "critical" };
    const failed = {
      ...base,
      id: "377",
      kind: "risk.urgent",
      destination: "notification.risk",
      subject: "Key discovered",
      status: "dead",
      attempts: 10,
      last_error: "notification_receiver_not_configured",
    };
    const sent = {
      ...base,
      id: "378",
      kind: "certificate.expiry",
      destination: "notification.expiry_owner",
      subject: "Renewal requested",
      status: "sent",
      attempts: 1,
      delivered_at: "2026-12-18T00:01:00Z",
      response: { due_at: "2099-01-01T00:00:00Z", assigned_to_you: true, state: "waiting", responder: "Alex" },
    };
    apiMock.notifications.mockResolvedValue({ items: [failed, sent] });
    apiMock.notification.mockResolvedValue({ ...sent, deliveries: [] });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "rule1",
          name: "First responder",
          scope_kind: "global",
          default_channels: ["email"],
          channels_by_severity: {},
          digest_preview: { next_run_at: "2026-12-19T00:00:00Z" },
        },
      ],
    });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <MemoryRouter>
          <ToastProvider>
            <RbacProvider permissions={["notifications:read"]}>
              <Notifications />
            </RbacProvider>
          </ToastProvider>
        </MemoryRouter>
      </AppQueryProvider>,
    );
    await screen.findByText("Key discovered");
    if (view === "attention") {
      expect(screen.getByText(/Reply deadline .*\d{1,2}:\d{2}:00/)).toBeVisible();
      expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
      expect(screen.getByText(/Ask an operator with notification write access to retry/i)).toBeVisible();
      return;
    }
    if (view === "routing") {
      await user.click(screen.getByRole("tab", { name: "Routing policies" }));
      expect(screen.getAllByText("First responder")[0]).toBeVisible();
      expect(screen.queryByRole("form", { name: "Create routing rule" })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /^(Edit|Delete) First responder/ })).not.toBeInTheDocument();
      return;
    }
    await user.click(screen.getByRole("tab", { name: view === "failures" ? /Delivery failures/ : "History" }));
    if (view === "response") {
      await user.click(screen.getByRole("button", { name: "View details for notification 378" }));
      const evidence = within(await screen.findByRole("dialog", { name: "Notification 378" }));
      expect(await evidence.findByText("Waiting for Alex")).toBeVisible();
      expect(evidence.queryAllByRole("button", { name: /Accept responsibility|Hand off/ })).toHaveLength(0);
      return;
    }
    expect(screen.getByRole("button", { name: "View details for notification 377" })).toBeVisible();
    expect(screen.queryAllByRole("button", { name: /Requeue notification|Mark notification/ })).toHaveLength(0);
  });

  it("keeps channel settings and test sends unavailable to a reader", async () => {
    apiMock.notificationChannels.mockResolvedValue({ items: [{ ...catalog[1], configured: true, enabled: true, source: "tenant" }] });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <MemoryRouter>
          <ToastProvider>
            <RbacProvider permissions={["notifications:read"]}>
              <Notifications />
            </RbacProvider>
          </ToastProvider>
        </MemoryRouter>
      </AppQueryProvider>,
    );
    await user.click(await screen.findByRole("tab", { name: "Channels & test" }));
    expect(await screen.findByText(/you can inspect these channels/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add channel" })).toBeDisabled();
    for (const name of ["Edit Slack", "Delete Slack", "Queue test"]) expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    expect(apiMock.testNotificationChannel).not.toHaveBeenCalled();
  });

  it("does not expose the old destination when switching families or canceling a draft", async () => {
    const user = userEvent.setup();
    renderNotifications();
    const add = await screen.findByRole("button", { name: "Add channel" });
    await waitFor(() => expect(add).toBeEnabled());
    await user.click(add);
    const d = within(screen.getByRole("dialog"));
    await user.selectOptions(d.getByLabelText("Channel type"), "slack");
    const endpoint = d.getByLabelText("Endpoint URL");
    await user.type(endpoint, "https://notifications.example.test/demo");
    await user.selectOptions(d.getByLabelText("Channel type"), "webhook");
    expect(d.getByLabelText("Endpoint URL")).toHaveValue("");
    await user.click(d.getByRole("button", { name: "Cancel" }));
    expect(apiMock.createNotificationChannel).not.toHaveBeenCalled();
  });
  it("distinguishes a saved disabled workspace channel and warns about the server fallback before deletion", async () => {
    apiMock.notificationChannels.mockResolvedValue({
      items: [{ ...catalog[1], label: "Team Slack", source: "tenant", enabled: false, endpoint_configured: true, server_fallback_configured: true }],
    });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("tab", { name: "Channels & test" }));
    expect(await screen.findByText("disabled")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Queue test" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Edit Team Slack" }));
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByLabelText("Endpoint URL")).toHaveAttribute("type", "password");
    expect(dialog.getByLabelText("Endpoint URL")).toHaveValue("");
    expect(dialog.getByText(/incoming webhook URL is a secret/i)).toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Delete Team Slack" }));
    expect(screen.getByRole("dialog")).toHaveClass("fixed", "bg-card", "overflow-y-auto");
    expect(within(screen.getByRole("dialog")).getByText(/will restore the shared server destination/i)).toBeInTheDocument();
    expect(apiMock.deleteNotificationChannel).not.toHaveBeenCalled();
  });

  it("requires a matching receiver receipt, handles outages and clears the result when the test changes", async () => {
    apiMock.notificationChannels.mockResolvedValue({ items: [{ ...catalog[1], configured: true, enabled: true, source: "process" }] });
    apiMock.testNotificationChannel.mockResolvedValue({
      channel_id: "slack",
      outbox_id: 173,
      destination: "notification.test",
      status: "queued",
      secret_handling: "redacted",
    });
    const row = { id: "173", kind: "notification.channel_test", destination: "notification.test", attempts: 1, status: "sent" };
    const receipt = { id: "receipt-173", routing_source: "channel_test", channel: "slack", delivered_at: "2026-12-18T00:00:00Z", attempts: 1 };
    apiMock.notification
      .mockResolvedValueOnce({ ...row, status: "pending", attempts: 0 })
      .mockResolvedValueOnce({ ...row, deliveries: [{ ...receipt, channel: "webhook" }] })
      .mockResolvedValueOnce({ ...row, id: "999", deliveries: [receipt] })
      .mockResolvedValueOnce({ ...row, deliveries: [{ ...receipt, routing_source: "all_channels" }] })
      .mockResolvedValueOnce({ ...row, deliveries: [receipt] })
      .mockRejectedValueOnce(new Error("private endpoint details"));
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("tab", { name: "Channels & test" }));
    const form = within(screen.getByRole("form", { name: "Queue a safe delivery test" }));
    expect(form.getByText(/shared server destination/i)).toBeInTheDocument();
    await user.click(form.getByRole("button", { name: "Queue test" }));
    expect(await form.findByText(/waiting for a delivery receipt/i)).toBeInTheDocument();
    const check = () => form.getByRole("button", { name: "Check delivery" });
    for (let calls = 2; calls <= 4; calls++) {
      await user.click(check());
      await waitFor(() => expect(apiMock.notification).toHaveBeenCalledTimes(calls));
      await waitFor(() => expect(check()).toBeEnabled());
      expect(form.queryByText(/accepted this test/i)).not.toBeInTheDocument();
    }
    await user.click(check());
    expect(await form.findByText(/slack accepted this test/i)).toBeInTheDocument();
    expect(apiMock.notification).toHaveBeenLastCalledWith("173");
    await user.click(check());
    expect(await form.findByText(/could not verify delivery/i)).toBeInTheDocument();
    expect(form.queryByText(/accepted this test/i)).not.toBeInTheDocument();
    expect(form.queryByText(/private endpoint/i)).not.toBeInTheDocument();
    await user.type(form.getByLabelText("Test subject"), " changed");
    expect(form.queryByText(/slack #173/i)).not.toBeInTheDocument();
    expect(apiMock.testNotificationChannel).toHaveBeenCalledTimes(1);
  });

  it("identifies a changed destination without requeueing an obsolete test", async () => {
    const test = {
      id: "317",
      tenant_id: "t1",
      destination: "notification.test",
      kind: "notification.channel_test",
      status: "dead",
      attempts: 10,
      last_error: "notification_test_destination_changed",
      created_at: "2026-12-18T00:00:00Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [test] });
    apiMock.notification.mockResolvedValue(test);
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByText("Test destination changed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    await user.click(await screen.findByRole("tab", { name: "Delivery failures (1)" }));
    expect(await screen.findByText("Test destination changed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Requeue notification 317/ })).not.toBeInTheDocument();
    expect(apiMock.requeueNotification).not.toHaveBeenCalled();
  });
  it("removes the personal shortcut at its deadline even before the next server refresh", () => {
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    try {
      vi.setSystemTime(new Date("2026-12-16T01:02:00Z"));
      const shortcut = render(
        <NextExpiryReply
          notification={{
            id: "320",
            tenant_id: "tenant",
            destination: "notification.expiry_owner",
            status: "sent",
            attempts: 1,
            created_at: "2026-12-16T01:00:00Z",
            delivered_at: "2026-12-16T01:01:00Z",
            response: { state: "waiting", due_at: "2026-12-16T01:03:00Z", assigned_to_you: true, responder: "Alex" },
          }}
          onReview={vi.fn()}
        />,
      );
      act(() => {
        vi.advanceTimersByTime(59999);
      });
      expect(screen.getByRole("button", { name: "Review my request" })).toBeInTheDocument();
      expect(screen.getByText(/Reply deadline .*\d{1,2}:\d{2}:00/)).toBeVisible();
      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(screen.queryByRole("button", { name: "Review my request" })).not.toBeInTheDocument();
      shortcut.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("explains read-only access on a delivered expiry request without promising authority", () => {
    const item = {
      id: "321",
      tenant_id: "tenant",
      destination: "notification.expiry_owner",
      status: "sent" as const,
      attempts: 1,
      created_at: "2026-12-16T01:00:00Z",
      delivered_at: "2026-12-16T01:01:00Z",
      response: { state: "waiting" as const, due_at: "2099-12-16T01:03:00Z", responder: "Alex" },
    };
    const panel = (permissions: string[], state: "escalated" | "waiting" = "waiting") => (
      <AppQueryProvider>
        <RbacProvider permissions={permissions}>
          <ExpiryResponsePanel notification={{ ...item, response: { ...item.response, state } }} onFollow={async () => {}} />
        </RbacProvider>
      </AppQueryProvider>
    );
    const mounted = render(panel(["notifications:read"]));
    expect(screen.getByText(/read-only alert access/i)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
    mounted.rerender(panel(["notifications:read", "notifications:write"]));
    expect(screen.queryByText(/read-only alert access/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
    mounted.rerender(panel(["notifications:read"], "escalated"));
    expect(screen.queryByText(/read-only alert access/i)).not.toBeInTheDocument();
    expect(apiMock.acceptExpiryNotice).not.toHaveBeenCalled();
  });

  it("withdraws a waiting responder’s actions at the deadline without a refresh", () => {
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    try {
      vi.setSystemTime(new Date("2026-12-16T01:02:00Z"));
      const panel = render(
        <AppQueryProvider>
          <ExpiryResponsePanel
            notification={{
              id: "320",
              tenant_id: "tenant",
              destination: "notification.expiry_owner",
              status: "sent",
              attempts: 1,
              created_at: "2026-12-16T01:00:00Z",
              delivered_at: "2026-12-16T01:01:00Z",
              response: { state: "waiting", due_at: "2026-12-16T01:03:00Z", assigned_to_you: true, responder: "Alex" },
            }}
            onFollow={async () => {}}
          />
        </AppQueryProvider>,
      );
      act(() => {
        vi.advanceTimersByTime(59999);
      });
      expect(screen.getByRole("button", { name: "Accept responsibility" })).toBeInTheDocument();
      expect(screen.queryByText(/device clock has reached the reply deadline/i)).not.toBeInTheDocument();
      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(screen.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Hand off" })).not.toBeInTheDocument();
      expect(screen.getByText("Waiting for Alex")).toBeInTheDocument();
      expect(screen.getByRole("status")).toHaveTextContent(/device clock has reached the reply deadline/i);
      expect(screen.getByRole("status")).toHaveTextContent(/contact the on-call team/i);
      expect(screen.queryByText(/reading does not stop escalation|No reply|Accepted by/i)).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "View follow-up" })).not.toBeInTheDocument();
      expect(apiMock.acceptExpiryNotice).not.toHaveBeenCalled();
      expect(apiMock.handOffExpiryNotice).not.toHaveBeenCalled();
      panel.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("distinguishes a local deadline from a confirmed escalation and keeps the server's follow-up", () => {
    const due = "2024-12-20T05:10:21.246332Z";
    const view = (state: "waiting" | "escalated", due_at = due, delivered = true) => (
      <IntlProvider initialTimeZone="America/New_York">
        <AppQueryProvider>
          <RbacProvider permissions={["notifications:read"]}>
            <ExpiryResponsePanel
              notification={{
                id: "322",
                tenant_id: "tenant",
                destination: "notification.expiry_owner",
                status: delivered ? "sent" : "pending",
                attempts: 1,
                created_at: "2024-12-20T05:09:21Z",
                ...(delivered ? { delivered_at: "2024-12-20T05:09:22Z" } : {}),
                response: {
                  state,
                  due_at,
                  responder: "Alex",
                  ...(state === "escalated" ? { next_id: "323", decided_at: "2024-12-20T05:11:21Z" } : {}),
                },
              }}
              onFollow={vi.fn()}
            />
          </RbacProvider>
        </AppQueryProvider>
      </IntlProvider>
    );
    const panel = render(view("waiting"));
    expect(screen.getByText(/Reply deadline .*12:10:21 AM/)).toBeVisible();
    expect(screen.getByRole("status")).toHaveTextContent(/last update still shows a pending reply/i);
    expect(screen.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
    panel.rerender(view("waiting", "invalid"));
    expect(screen.queryByText(/device clock has reached the reply deadline/i)).not.toBeInTheDocument();
    panel.rerender(view("waiting", due, false));
    expect(screen.queryByText(/device clock has reached the reply deadline/i)).not.toBeInTheDocument();
    panel.rerender(view("escalated"));
    expect(screen.queryByText(/device clock has reached the reply deadline/i)).not.toBeInTheDocument();
    expect(screen.getByText("No reply. Escalated from Alex")).toBeVisible();
    expect(screen.getByText(/Recorded .*12:11:21 AM/)).toBeVisible();
    expect(screen.getByRole("button", { name: "View follow-up" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Hand off" })).not.toBeInTheDocument();
    expect(apiMock.acceptExpiryNotice).not.toHaveBeenCalled();
    expect(apiMock.handOffExpiryNotice).not.toHaveBeenCalled();
  });

  it("keeps a read personal warning visible and distinguishes accepting from handing off", async () => {
    const user = userEvent.setup();
    const notice = {
      id: "310",
      tenant_id: "tenant",
      certificate_id: "sample",
      subject: "billing",
      destination: "notification.expiry_owner",
      severity: "critical",
      status: "read",
      attempts: 1,
      created_at: "2026-12-16T01:00:00Z",
      read_at: "2026-12-16T01:01:00Z",
      delivered_at: "2026-12-16T01:01:00Z",
      response: { due_at: "2099-01-01T00:00:00Z", assigned_to_you: true, state: "waiting", responder: "Alex" },
    };
    let current = { ...notice };
    apiMock.notifications.mockImplementation(async () => ({ items: [current] }));
    apiMock.notification.mockImplementation(async () => current);
    apiMock.acceptExpiryNotice.mockImplementation(async () => (current = { ...notice, response: { ...notice.response, state: "accepted" } }));
    apiMock.handOffExpiryNotice.mockImplementation(async () => (current = { ...notice, response: { ...notice.response, state: "handed_off" } }));
    renderNotifications();
    await user.click(await screen.findByRole("button", { name: "Review details" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 310" }));
    expect(await dialog.findByText("Waiting for Alex")).toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Accept responsibility" }));
    expect(apiMock.acceptExpiryNotice).toHaveBeenCalledWith("310");
    expect(await dialog.findByText("Accepted by Alex")).toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Hand off" }));
    expect(apiMock.handOffExpiryNotice).not.toHaveBeenCalled();
    await user.click(dialog.getByRole("button", { name: "Notify backup" }));
    expect(await dialog.findByText("Passed to a backup by Alex")).toBeInTheDocument();
    expect(apiMock.handOffExpiryNotice).toHaveBeenCalledTimes(1);
    expect(apiMock.markNotificationRead).not.toHaveBeenCalled();
  });

  it.each([
    ["escalated", "Response access lost. Escalated from Alex"],
    ["exhausted", "Response access lost. Assign a new responder. Last responder Alex"],
    ["handed_off", "Passed to a backup by Alex"],
    ["changed", "Assignment or certificate changed. Check the current owner. Previous responder Alex"],
  ])("keeps the earlier acceptance visible after %s without reporting a missed reply", async (state, label) => {
    const user = userEvent.setup();
    const item = {
      id: "690",
      tenant_id: "tenant",
      subject: "billing",
      certificate_id: "one",
      destination: "notification.expiry_owner",
      severity: "critical",
      status: "sent",
      attempts: 1,
      created_at: "2026-12-16T01:00:00Z",
      delivered_at: "2026-12-16T01:01:00Z",
      response: {
        due_at: "2026-12-16T01:25:00Z",
        accepted_at: "2026-12-16T01:05:00Z",
        decided_at: "2026-12-16T01:12:00Z",
        state,
        responder: "Alex",
        next_id: "691",
      },
    };
    apiMock.notifications.mockResolvedValue({ items: [item] });
    apiMock.notification.mockResolvedValue(item);
    renderNotifications();
    const open = await screen.findByRole("button", { name: "Review details" });
    expect(screen.queryByText(/No reply/)).not.toBeInTheDocument();
    expect(screen.getByText(label)).toBeInTheDocument();
    await user.click(open);
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 690" }));
    expect(await dialog.findByText(label)).toBeInTheDocument();
    expect(dialog.getByText(/Earlier acceptance by Alex/)).toBeInTheDocument();
    expect(dialog.queryByText(/No reply/)).not.toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "View follow-up" })).toBeInTheDocument();
    expect(dialog.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
  });

  it.each([
    ["", "No backup left. Check ownership and assign a responder now. Last responder Alex"],
    ["owner-311", "No backup left. Contact the owner now. Last responder Alex"],
  ])("shows a safe next step in both views after the last deadline with owner %s", async (owner, label) => {
    const user = userEvent.setup();
    const item = {
      id: "697",
      tenant_id: "tenant",
      subject: "device",
      kind: "certificate.expiry",
      certificate_id: "one",
      ...(owner ? { owner_id: owner } : {}),
      destination: "notification.expiry_owner",
      severity: "critical",
      status: "sent",
      attempts: 1,
      created_at: "2026-12-16T01:00:00Z",
      delivered_at: "2026-12-16T01:01:00Z",
      response: {
        due_at: "2026-12-16T01:25:00Z",
        decided_at: "2026-12-16T01:26:00Z",
        state: "exhausted",
        responder: "Alex",
        next_id: "698",
      },
    };
    apiMock.notifications.mockResolvedValue({ items: [item] });
    apiMock.notification.mockResolvedValue(item);
    renderNotifications();
    const open = await screen.findByRole("button", { name: "Review details" });
    expect(screen.getByText(label)).toBeVisible();
    await user.click(open);
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 697" }));
    expect(await dialog.findByText(label)).toBeVisible();
    expect(dialog.getByRole("button", { name: "View follow-up" })).toBeVisible();
    expect(dialog.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
    if (!owner) expect(screen.queryByText(/Contact the owner now/)).toBeNull();
  });

  it("shows the separate backup and primary even to a reader without response authority", async () => {
    const user = userEvent.setup();
    const row = {
      id: "311",
      tenant_id: "tenant",
      subject: "billing",
      certificate_id: "one",
      destination: "notification.expiry_owner",
      severity: "critical",
      status: "sent",
      attempts: 1,
      created_at: "2026-12-16T01:00:00Z",
      delivered_at: "2026-12-16T01:01:00Z",
      response: { due_at: "2099-01-01T00:00:00Z", state: "waiting", responder: "Robin" },
    };
    const first = { ...row, id: "310", response: { ...row.response, state: "escalated", responder: "Alex", next_id: "311" } };
    apiMock.notifications.mockResolvedValue({ items: [first, row] });
    apiMock.notification.mockImplementation(async (id: string) => (id === "310" ? first : row));
    renderNotifications();
    expect(await screen.findByText("Waiting for Robin")).toBeInTheDocument();
    expect(screen.queryByText(/human receipt is unknown/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/Direct email to one person/)).toHaveLength(2);
    expect(screen.getByText("No reply. Escalated from Alex")).toBeInTheDocument();
    const cards = await screen.findAllByRole("button", { name: "Review details" });
    expect(cards).toHaveLength(2);
    await user.click(cards[0]);
    const follow = await screen.findByRole("button", { name: "View follow-up" });
    await user.click(follow);
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 311" }));
    expect(await dialog.findByText("Waiting for Robin")).toBeInTheDocument();
    expect(dialog.queryByRole("button", { name: "Accept responsibility" })).not.toBeInTheDocument();
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.notifications.mockResolvedValue({ items: [] });
    apiMock.notificationChannels.mockResolvedValue({ items: catalog });
    apiMock.notificationRoutingPolicies.mockResolvedValue({ items: [] });
    apiMock.notificationRoutingPreview.mockResolvedValue({
      resolution_order: ["asset", "owner", "workspace", "global"],
      // A stale or partially upgraded server may still encode empty slices as
      // null. The console must degrade to an empty answer, not lose the page.
      effective_channels: null,
      missing_channels: null,
      delivery_ready: false,
      explanation: "No automatic rule matches this asset.",
    });
    apiMock.createNotificationChannel.mockResolvedValue({
      id: "webhook",
      channel_type: "webhook",
      label: "Partner webhook",
      category: "webhook",
      configured: true,
      enabled: true,
      delivery: "tenant-authored notification.* outbox fanout",
      description: "Generic webhook",
      source: "tenant",
      endpoint_configured: true,
      credential_ref: "redacted",
      secret_handling: "credential reference redacted",
    });
  });

  it.each([
    ["notification_receiver_not_configured", "Receiver missing", "Check that every channel in the route is enabled"],
    ["notification_destination_blocked", "Destination blocked", "Use a permitted HTTPS receiver"],
  ])("explains %s and requeues only the selected failed alert", async (last_error, label, action) => {
    const alert = {
      id: "10601",
      tenant_id: "t1",
      destination: "notification.renewal_failure",
      kind: "identity.renewal_failed",
      subject: "edge.example.test",
      status: "dead",
      severity: "critical",
      attempts: 10,
      last_error,
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    apiMock.requeueNotification.mockResolvedValue({ ...alert, status: "pending", last_error: undefined });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByText(label)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review details" }));
    const evidence = within(await screen.findByRole("dialog", { name: "Notification 10601" }));
    expect(await evidence.findByText(last_error)).toBeInTheDocument();
    expect(evidence.getByText(action, { exact: false })).toHaveTextContent("test");
    expect(apiMock.requeueNotification).not.toHaveBeenCalled();
    await user.click(evidence.getByRole("button", { name: /close/i }));
    await user.click(screen.getByRole("tab", { name: "Delivery failures (1)" }));
    expect(await screen.findByText(label)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Requeue notification 10601" }));
    await waitFor(() => expect(apiMock.requeueNotification).toHaveBeenCalledWith("10601"));
    expect(apiMock.requeueNotification).toHaveBeenCalledTimes(1);
  });

  it("shows a closed site in history and details without prompting a channel setup or retry", async () => {
    const alert = {
      id: "10778",
      tenant_id: "t1",
      destination: "notification.renewal_failure",
      kind: "identity.renewal_failed",
      subject: "shop.example.test",
      status: "pending",
      severity: "critical",
      attempts: 0,
      site_closed: true,
      last_error: "notification_receiver_not_configured",
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("tab", { name: "History" }));
    await user.click(await screen.findByRole("button", { name: "View details for notification 10778" }));
    const evidence = within(await screen.findByRole("dialog", { name: "Notification 10778" }));
    expect(await evidence.findByText("Closed")).toBeInTheDocument();
    expect(evidence.queryByText(/Check that every channel|Waiting for a channel|Sending this notice again/)).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Delivery failures (1)" })).not.toBeInTheDocument();
  });

  it("shows a notice that has no channel as waiting for a channel, not as failed attempts", async () => {
    const alert = {
      id: "10777",
      tenant_id: "t1",
      destination: "notification.renewal_failure",
      kind: "identity.renewal_failed",
      subject: "shop.example.test",
      status: "pending",
      severity: "critical",
      attempts: 0,
      waiting_for_channel: true,
      last_error: "notification_receiver_not_configured",
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("tab", { name: "Delivery failures (1)" }));
    expect(await screen.findByText("Waiting for a channel")).toBeInTheDocument();
    expect(screen.queryByText("0 / 10")).not.toBeInTheDocument();
    expect(screen.queryByText("Sending this notice again")).not.toBeInTheDocument();
  });

  it("opens delivery evidence at its heading and keeps keyboard focus inside the dialog", async () => {
    const alert = {
      id: "10466",
      tenant_id: "t1",
      destination: "notification.verification",
      kind: "endpoint.unreachable",
      subject: "database.example.test:5432",
      status: "dead",
      severity: "warning",
      attempts: 10,
      last_error: "notification_receipt_binding_conflict",
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    renderNotifications();
    const opener = await screen.findByRole("button", { name: "Review details" });
    await user.click(opener);
    const dialog = await screen.findByRole("dialog", { name: "Notification 10466" });
    const heading = within(dialog).getByRole("heading", { name: "Notification 10466" });
    expect(heading).toHaveFocus();
    expect(within(dialog).getByText("notification_receipt_binding_conflict")).toBeInTheDocument();
    await user.tab();
    const close = within(dialog).getByRole("button", { name: "Close" });
    expect(close).toHaveFocus();
    await user.tab();
    expect(close).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

  it("only links a matching urgent discovery receipt for a discovery reader", async () => {
    const id = "ae343794-bbf2-566a-a7bb-053cccf85c98";
    const key = "urgent-risk:" + id;
    const alert = {
      id: "10619",
      tenant_id: "t1",
      destination: "notification.risk",
      kind: "risk.urgent",
      operation_id: key,
      idempotency_key: key,
      subject: "same/key.pem",
      detail: "discovery.finding:02222222-1111-4000-8000-000000000aaa",
      status: "dead",
      severity: "critical",
      attempts: 10,
      created_at: "2026-12-18T01:20:00Z",
    };
    const user = userEvent.setup();
    for (const [allowed, patch, link] of [
      [true, {}, true],
      [false, {}, false],
      [true, { operation_id: "urgent-risk:../admin", idempotency_key: "urgent-risk:../admin" }, false],
      [true, { operation_id: key + "a" }, false],
      [true, { idempotency_key: key + "a" }, false],
      [true, { kind: "certificate.expiry" }, false],
      [true, { destination: "notification.expiry" }, false],
    ] as const) {
      const row = { ...alert, ...patch };
      apiMock.notifications.mockResolvedValue({ items: [{ ...row, detail: "List preview" }] });
      apiMock.notification.mockResolvedValue({ ...row, deliveries: [] });
      const view = render(
        <AppQueryProvider>
          <MemoryRouter>
            <ToastProvider>
              <RbacProvider permissions={allowed ? ["notifications:read", "discovery:read"] : ["notifications:read"]}>
                <Notifications />
              </RbacProvider>
            </ToastProvider>
          </MemoryRouter>
        </AppQueryProvider>,
      );
      await user.click(await screen.findByRole("button", { name: "Review details" }));
      const evidence = within(await screen.findByRole("dialog", { name: "Notification 10619" }));
      await evidence.findByText(alert.detail);
      const finder = { name: "Review this discovery finding" };
      if (link) expect(await evidence.findByRole("link", finder)).toHaveAttribute("href", "/discovery?finding_id=" + id);
      else expect(evidence.queryByRole("link", finder)).not.toBeInTheDocument();
      view.unmount();
    }
  });

  it("keeps the previous expiry owner in history and lets a reader check the live assignment", async () => {
    const alert = {
      id: "10920",
      tenant_id: "t1",
      destination: "notification.expiry",
      kind: "certificate.expiry",
      certificate_id: "missed-first-interval",
      owner_id: "old-owner-id",
      owner_name: "Original contact",
      subject: "original.example.test",
      detail: "Nobody accepted the expiry warning.",
      status: "sent",
      severity: "warning",
      attempts: 1,
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    for (const permissions of [
      ["notifications:read", "nhi:read"],
      ["notifications:read", "owners:read"],
      ["notifications:read", "owners:read", "nhi:read"],
    ]) {
      const view = render(
        <AppQueryProvider>
          <MemoryRouter>
            <ToastProvider>
              <RbacProvider permissions={permissions}>
                <Notifications />
              </RbacProvider>
            </ToastProvider>
          </MemoryRouter>
        </AppQueryProvider>,
      );
      await user.click(await screen.findByRole("button", { name: "Review details" }));
      const evidence = within(await screen.findByRole("dialog", { name: "Notification 10920" }));
      await evidence.findByText("old-owner-id");
      expect(evidence.getByText(/ownership when this alert was created/i)).toBeVisible();
      expect(evidence.getByRole("region", { name: "Ownership when this alert was created" })).toHaveTextContent("old-owner-id");
      expect(evidence.getByText("Original contact")).toBeVisible();
      expect(evidence.queryByRole("link", { name: "Review or assign a certificate owner" })).not.toBeInTheDocument();
      const link = evidence.queryByRole("link", { name: "Check current certificate owner" });
      if (permissions.includes("owners:read") && permissions.includes("nhi:read")) {
        expect(link).toHaveAttribute("href", "/owners?certificate=missed-first-interval");
      } else {
        expect(link).not.toBeInTheDocument();
      }
      view.unmount();
    }
  });

  it("links the team warning to only that certificate when the operator can assign an owner", async () => {
    const alert = {
      id: "10618",
      tenant_id: "t1",
      destination: "notification.expiry",
      kind: "certificate.expiry",
      certificate_id: "first-owner-test",
      subject: "edge.example.test",
      detail: "No eligible personal contact",
      status: "sent",
      severity: "warning",
      attempts: 1,
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    for (const permissions of [["notifications:read"], ["notifications:read", "owners:read"], ["notifications:read", "owners:read", "owners:write"]]) {
      const view = render(
        <AppQueryProvider>
          <MemoryRouter>
            <ToastProvider>
              <RbacProvider permissions={permissions}>
                <Notifications />
              </RbacProvider>
            </ToastProvider>
          </MemoryRouter>
        </AppQueryProvider>,
      );
      await user.click(await screen.findByRole("button", { name: "Review details" }));
      const evidence = within(await screen.findByRole("dialog", { name: "Notification 10618" }));
      await evidence.findByText("first-owner-test");
      if (permissions.includes("owners:write")) {
        expect(evidence.getByRole("link", { name: "Review or assign a certificate owner" })).toHaveAttribute("href", "/owners?certificate=first-owner-test");
      } else {
        expect(evidence.queryByRole("link", { name: "Review or assign a certificate owner" })).not.toBeInTheDocument();
      }
      view.unmount();
    }
  });

  it("explains why an old personal expiry notice cannot be redirected to a new owner", async () => {
    const alert = {
      id: "10603",
      tenant_id: "t1",
      destination: "notification.expiry_owner",
      kind: "certificate.expiry",
      subject: "edge.example.test",
      status: "dead",
      severity: "critical",
      attempts: 10,
      last_error: "notification_expiry_contact_changed",
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByText("Personal expiry notice held")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review details" }));
    const evidence = within(await screen.findByRole("dialog", { name: "Notification 10603" }));
    expect(await evidence.findByText(/Confirm the current owner, backup/)).toHaveTextContent("cannot redirect it to a new person");
    expect(evidence.queryByText(/After confirming delivery of the test/)).not.toBeInTheDocument();
    expect(apiMock.requeueNotification).not.toHaveBeenCalled();
  });

  it.each(["match", "restricted", "other tenant", "malformed ID", "different certificate"])(
    "binds expiry history to the exact receipt and audit permission for %s",
    async (which) => {
      const user = userEvent.setup();
      const id = "77190a9e-2579-45f8-a773-ef39710abe85";
      const row = {
        id: "883",
        kind: "certificate.expiry",
        tenant_id: "t1",
        certificate_id: which === "malformed ID" ? "unsafe&limit=500" : id,
        destination: "notification.expiry_owner",
        subject: "same.test",
        attempts: 1,
        status: "sent",
        created_at: "2026-12-18T12:31:24Z",
        delivered_at: "2026-12-18T12:31:25Z",
        response: { state: "accepted", actor: "casey", due_at: "2026-12-18T14:31:24Z" },
      };
      apiMock.notifications.mockResolvedValue({ items: [row] });
      apiMock.notification.mockResolvedValue({
        ...row,
        tenant_id: which === "other tenant" ? "t2" : row.tenant_id,
        certificate_id: which === "different certificate" ? "27190a9e-2579-45f8-a773-ef39710abe85" : row.certificate_id,
        detail: "Received alert details",
      });
      render(
        <AppQueryProvider>
          <MemoryRouter>
            <ToastProvider>
              <RbacProvider permissions={which === "restricted" ? ["notifications:read"] : ["notifications:read", "audit:read"]}>
                <Notifications />
              </RbacProvider>
            </ToastProvider>
          </MemoryRouter>
        </AppQueryProvider>,
      );
      await user.click(await screen.findByRole("tab", { name: "History" }));
      await user.click(await screen.findByRole("button", { name: "View details for notification 883" }));
      const panel = within(await screen.findByRole("dialog", { name: "Notification 883" }));
      if (which === "other tenant") await panel.findByText(/Alert details could not be refreshed/);
      else await panel.findByText("Personal email text · “Received alert details”");
      const history = panel.queryByRole("link", { name: "View response history" });
      if (which !== "match") {
        expect(history).toBeNull();
        return;
      }
      expect(history).toBeVisible();
      const dest = new URL(history!.getAttribute("href")!, "https://local.test");
      expect(dest.pathname).toBe("/audit");
      expect(Object.fromEntries(dest.searchParams)).toEqual({ type: "notification.expiry.response", q: '"certificate_id":"' + id + '"' });
    },
  );

  it("opens the exact retry history only for an audit reader with matching notice details", async () => {
    const row = {
      id: "107",
      tenant_id: "t1",
      destination: "notification.expiry",
      kind: "certificate.expiry",
      attempts: 1,
      status: "sent",
      created_at: "2026-12-18T02:19:43Z",
      severity: "critical",
      subject: "Receipt",
    };
    const user = userEvent.setup();
    for (const [allowed, id, tenant, recorded] of [
      [true, "107", "t1", true],
      [false, "107", "t1", true],
      [true, "1071", "t1", true],
      [true, "107", "t2", true],
      [true, "107", "t1", false],
    ] as const) {
      apiMock.notifications.mockResolvedValue({ items: [row] });
      apiMock.notification.mockResolvedValue({ ...row, id, tenant_id: tenant, has_retry_history: recorded, detail: "Fetched receipt", deliveries: [] });
      const view = render(
        <AppQueryProvider>
          <MemoryRouter>
            <ToastProvider>
              <RbacProvider permissions={allowed ? ["notifications:read", "audit:read"] : ["notifications:read"]}>
                <Notifications />
              </RbacProvider>
            </ToastProvider>
          </MemoryRouter>
        </AppQueryProvider>,
      );
      await user.click(await screen.findByRole("tab", { name: "History" }));
      await user.click(await screen.findByRole("button", { name: "View details for notification 107" }));
      const dialog = within(await screen.findByRole("dialog", { name: "Notification 107" }));
      const matches = id === row.id && tenant === row.tenant_id;
      if (matches) await dialog.findByText("Fetched receipt");
      else {
        await dialog.findByText(/Alert details could not be refreshed/);
        expect(dialog.queryByText("Fetched receipt")).not.toBeInTheDocument();
      }
      const name = "View retry history";
      if (allowed && matches && recorded) {
        const link = await dialog.findByRole("link", { name });
        const url = new URL(link.getAttribute("href")!, "https://lab.invalid");
        expect(url.pathname).toBe("/audit");
        expect(url.searchParams.get("type")).toBe("notification.retry.requested");
        expect(url.searchParams.get("q")).toBe('"notification_id":"107"');
        await user.tab();
        const close = dialog.getByRole("button", { name: "Close" });
        // History is in the dialog body. Close is the footer action.
        expect(link).toHaveFocus();
        await user.tab();
        expect(close).toHaveFocus();
        await user.tab();
        expect(link).toHaveFocus();
        await user.tab({ shift: true });
        expect(close).toHaveFocus();
      } else expect(dialog.queryByRole("link", { name })).not.toBeInTheDocument();
      view.unmount();
    }
  });

  it("shows failed attempts during automatic retries in the failure queue, even after someone reads them", async () => {
    const base = {
      tenant_id: "t1",
      destination: "notification.verification",
      kind: "endpoint.verification_failed",
      severity: "low",
      attempts: 6,
      status: "pending",
      last_error: "notification_destination_blocked",
      created_at: "2026-12-18T02:19:43Z",
    };
    const blocked = { ...base, id: "191", subject: "Orders target" };
    const read = {
      ...base,
      id: "192",
      subject: "Orders expiry",
      destination: "notification.expiry",
      kind: "certificate.expiry",
      status: "read",
      read_at: "2026-12-18T02:20:00Z",
    };
    const test = {
      ...base,
      id: "193",
      subject: "Routing probe",
      destination: "notification.test",
      kind: "notification.test",
      last_error: "notification_receiver_not_configured",
    };
    const queued = { ...base, id: "194", subject: "Untried", attempts: 0, last_error: undefined };
    const accepted = { ...read, id: "195", subject: "Already received", delivered_at: "2026-12-18T02:20:02Z" };
    const sent = { ...blocked, id: "196", subject: "Delivered", status: "sent" };
    apiMock.notifications.mockResolvedValue({ items: [blocked, read, test, queued, accepted, sent] });
    apiMock.notification.mockResolvedValue({ ...read, deliveries: [] });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByRole("tab", { name: "Delivery failures (3)" })).toBeInTheDocument();
    expect(screen.getByText("Delivery attempts need attention")).toBeVisible();
    expect(screen.getByText("Waiting for another attempt · 3")).toBeVisible();
    expect(screen.queryByText(/A delivery exhausted its retries/)).not.toBeInTheDocument();
    expect(screen.getAllByText("Sending this notice again")).toHaveLength(3);
    await user.click(screen.getByRole("tab", { name: "Delivery failures (3)" }));
    for (const x of [blocked, read, test]) expect(screen.getByText(x.subject)).toBeVisible();
    for (const x of [queued, accepted, sent]) expect(screen.queryByText(x.subject)).not.toBeInTheDocument();
    expect(screen.queryAllByRole("button", { name: /Requeue notification/ })).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "View details for notification 192" }));
    expect(await screen.findByText(/Automatic retries are pending/)).toBeVisible();
  });

  it("separates exhausted attempts from blocked attempts that will retry", async () => {
    const sample = {
      tenant_id: "t1",
      destination: "notification.risk",
      kind: "risk.urgent",
      severity: "critical",
      created_at: "2026-12-18T02:19:43Z",
      last_error: "notification_destination_blocked",
    };
    apiMock.notifications.mockResolvedValue({
      items: [
        { ...sample, id: "201", subject: "Exhausted", status: "dead", attempts: 10 },
        { ...sample, id: "202", subject: "Trying again", status: "pending", attempts: 2 },
      ],
    });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("tab", { name: "Delivery failures (2)" }));
    expect(screen.getByText("Waiting for another attempt · 1")).toBeVisible();
    expect(screen.getByText("Stopped after retries · 1")).toBeVisible();
    expect(screen.getByRole("button", { name: "Requeue notification 201" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Requeue notification 202" })).not.toBeInTheDocument();
  });

  it.each(["notification.expiry", "notification.expiry_owner"])(
    "keeps an inactive %s reminder in History without hiding the current alert or offering redelivery",
    async (destination) => {
      const old = {
        tenant_id: "t1",
        certificate_id: "cert-a",
        kind: "certificate.expiry",
        subject: "edge.example.test",
        severity: "critical",
        attempts: 1,
        owner_id: "owner-a",
        created_at: "2026-09-15T01:11:31Z",
        id: "21",
        destination,
        detail: "Earlier warning",
        status: "dead",
        last_error: "notification_expiry_reopening_inactive",
      };
      const current = { ...old, id: "22", status: "sent", last_error: undefined, detail: "The current alert", created_at: "2026-09-15T01:13:31Z" };
      apiMock.notifications.mockResolvedValue({ items: [old, current] });
      apiMock.notification.mockResolvedValue(old);
      const user = userEvent.setup();
      renderNotifications();
      await screen.findByRole("button", { name: "Review details" });
      expect(screen.getByText(/The current alert/)).toBeVisible();
      expect(screen.queryByText(/Earlier warning/)).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
      expect(screen.getByRole("tab", { name: "Delivery failures" })).toBeVisible();
      await user.click(screen.getByRole("tab", { name: "History" }));
      expect(await screen.findByText("Expiry reminder no longer current")).toBeVisible();
      expect(screen.queryByRole("button", { name: "Requeue notification 21" })).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "View details for notification 21" }));
      const detail = within(await screen.findByRole("dialog", { name: "Notification 21" }));
      expect(await detail.findByText(/Check the latest decision for this certificate/)).toBeVisible();
      expect(detail.queryByText(/Confirm the current owner/)).not.toBeInTheDocument();
      expect(apiMock.requeueNotification).not.toHaveBeenCalled();
    },
  );

  it("keeps a held personal notice visible beside the matching team delivery, even after a read", async () => {
    const base = {
      tenant_id: "t1",
      certificate_id: "cert-a",
      kind: "certificate.expiry",
      subject: "edge.example.test",
      severity: "critical",
      attempts: 1,
      owner_id: "owner-a",
      created_at: "2026-09-15T01:11:31Z",
    };
    const team = { ...base, id: "11", destination: "notification.expiry", status: "sent", owner_name: "Alex" };
    const held = {
      ...base,
      id: "12",
      destination: "notification.expiry_owner",
      detail: "You own this certificate.",
      status: "pending",
      last_error: "notification_expiry_contact_changed",
      read_at: "2026-09-15T01:12:31Z",
    };
    apiMock.notifications.mockResolvedValue({
      items: [{ ...team, id: "13", owner_id: "other", owner_name: "Wrong person", read_at: "2026-09-15T01:13:31Z" }, team, held],
    });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByText("Personal expiry email needs attention")).toBeInTheDocument();
    expect(screen.getByText("Held or failed deliveries · 1")).toBeInTheDocument();
    expect(screen.getAllByRole("article")).toHaveLength(2);
    const card = within(screen.getByText("Personal expiry notice held").closest("article")!);
    expect(card.getByText("Alex")).toBeInTheDocument();
    expect(card.getByText("Owner at scan time")).toBeInTheDocument();
    expect(card.queryByText("Wrong person")).not.toBeInTheDocument();
    expect(card.getByText("Email withheld before sending")).toBeInTheDocument();
    expect(card.getByText(/Personal email text/)).toHaveTextContent("You own this certificate.");
    await user.click(screen.getByRole("tab", { name: "Delivery failures (1)" }));
    expect(await screen.findByText("Personal expiry notice held")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Requeue notification 12" })).not.toBeInTheDocument();
  });

  it("separates a named email receipt from human acceptance", async () => {
    const alert = {
      id: "10604",
      tenant_id: "t1",
      destination: "notification.expiry_owner",
      kind: "certificate.expiry",
      subject: "edge.example.test",
      status: "sent",
      severity: "warning",
      attempts: 1,
      created_at: "2026-09-15T01:11:31Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({
      ...alert,
      deliveries: [{ id: "email-receipt", channel: "email", attempts: 1, delivered_at: "2026-09-15T01:11:32Z", routing_source: "named_recipient" }],
    });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("button", { name: "Review details" }));
    const evidence = within(await screen.findByRole("dialog", { name: "Notification 10604" }));
    expect(await evidence.findByText("Direct email to one person")).toBeInTheDocument();
    expect(evidence.getByText(/does not prove that a person read it/)).toBeInTheDocument();
  });

  it("renders alert and receipt times in the operator's selected time zone", async () => {
    const alert = {
      id: "728",
      tenant_id: "t1",
      destination: "notification.verification",
      kind: "endpoint.verification_failed",
      subject: "127.0.0.1:18443",
      status: "dead",
      severity: "critical",
      attempts: 10,
      created_at: "2026-10-01T04:42:39Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({
      ...alert,
      deliveries: [{ id: "receipt-1", channel: "test", delivered_at: "2026-10-01T04:43:00Z", routing_source: "channel_test" }],
    });
    const user = userEvent.setup();
    renderNotifications("America/New_York");
    await user.click(await screen.findByRole("button", { name: "Review details" }));
    const dialog = await screen.findByRole("dialog", { name: "Notification 728" });
    expect(within(dialog).getByText(/Created Oct 1, 2026, 12:42 AM/)).toBeInTheDocument();
    expect(within(dialog).getByText(/^Oct 1, 2026, 12:43 AM \S+$/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    await user.click(screen.getByRole("tab", { name: "Delivery failures (1)" }));
    expect(await screen.findByText(/^Oct 1, 2026, 12:42 AM \S+$/)).toBeInTheDocument();
  });

  it("shows the exact containment receipt and leaf without inventing a historical deployment timestamp", async () => {
    const alert = {
      id: "731",
      tenant_id: "t1",
      destination: "notification.containment",
      kind: "endpoint.containment_failed",
      identity_id: "compromised-identity",
      subject: "payments Apache",
      certificate_fingerprint: "exact-compromised-leaf",
      deployment_receipt_id: "failed-containment-receipt",
      status: "pending",
      severity: "critical",
      attempts: 0,
      created_at: "2026-10-06T04:00:00Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification.mockResolvedValue({ ...alert, deliveries: [] });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("button", { name: "Review details" }));
    const dialog = await screen.findByRole("dialog", { name: "Notification 731" });
    expect(within(dialog).getByText("failed-containment-receipt")).toBeInTheDocument();
    expect(within(dialog).getByText("exact-compromised-leaf")).toBeInTheDocument();
    expect(within(dialog).queryByText("Captured when the renewal failed. This does not verify what the listener serves now.")).not.toBeInTheDocument();
  });

  it("keeps channel tests in History and draws attention to failed probes and real alerts", async () => {
    const probe = {
      tenant_id: "t1",
      destination: "notification.test",
      kind: "notification.channel_test",
      severity: "critical",
      created_at: "2026-12-16T10:00:00Z",
      attempts: 1,
    };
    const sent = { ...probe, id: "801", subject: "Successful route check", status: "sent", delivered_at: "2026-12-16T10:00:03Z" };
    const queued = { ...probe, id: "802", subject: "Queued route check", status: "pending", attempts: 0 };
    const dead = {
      ...probe,
      id: "803",
      subject: "Exhausted route check",
      status: "dead",
      last_error: "notification_destination_blocked",
      severity: "low",
      attempts: 10,
      read_at: "2026-12-16T10:10:00Z",
    };
    const waiting = { ...probe, id: "804", subject: "Blocked route check", status: "pending", severity: "low", last_error: "notification_destination_blocked" };
    const incident = { ...sent, id: "805", destination: "notification.verification", kind: "endpoint.verification_failed", subject: "Orders listener" };
    apiMock.notifications.mockResolvedValue({ items: [sent, queued, dead, waiting, incident] });
    const user = userEvent.setup();
    renderNotifications();

    expect(await screen.findByText(incident.subject)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Needs attention (3)" })).toBeInTheDocument();
    expect(screen.queryByText(sent.subject)).not.toBeInTheDocument();
    expect(screen.queryByText(queued.subject)).not.toBeInTheDocument();
    expect(screen.getByText(waiting.subject)).toBeInTheDocument();
    expect(screen.getByText(dead.subject)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Retry delivery" })).toHaveLength(1);
    await user.click(screen.getByRole("tab", { name: "History" }));
    for (const row of [sent, queued, dead, waiting, incident]) expect(await screen.findByText(row.subject)).toBeInTheDocument();
    expect(apiMock.markNotificationRead).not.toHaveBeenCalled();
  });

  it("makes the five operator jobs first-class and keeps a blank tenant honest", async () => {
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByRole("heading", { level: 1, name: "Alerts and delivery" })).toBeInTheDocument();
    expect(messages["nav.item.notifications"].defaultMessage).toBe("Alerts and delivery");
    const tabs = screen.getByRole("tablist", { name: "Alert Center views" });
    for (const name of ["Needs attention", "Delivery failures", "History", "Routing policies", "Channels & test"])
      expect(within(tabs).getByRole("tab", { name })).toBeInTheDocument();
    expect(within(tabs).getByRole("tab", { name: "Needs attention" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("heading", { name: "Nothing urgent right now" })).toBeInTheDocument();
    expect(screen.getByText(/informational events stay in History/i)).toBeInTheDocument();

    await user.click(within(tabs).getByRole("tab", { name: "Routing policies" }));
    expect(screen.getByText(/asset, then owner, then workspace, then global/i)).toBeInTheDocument();
    expect(screen.getByRole("form", { name: "Create routing rule" })).toBeInTheDocument();
    expect(screen.getByLabelText("Rule level")).toHaveValue("workspace");
    expect(screen.getByLabelText("Workspace")).toHaveValue("certificate-lifecycle");
    // A blank tenant cannot manufacture a ready automatic route. The exact
    // draft review stays disabled until at least one configured channel is
    // selected, and no effective-route preview is issued as a substitute.
    expect(screen.getByRole("button", { name: "Review exact route" })).toBeDisabled();
    expect(apiMock.notificationRoutingPreview).not.toHaveBeenCalled();

    await user.click(within(tabs).getByRole("tab", { name: "Channels & test" }));
    expect(screen.getByText(/browser never calls the destination directly/i)).toBeInTheDocument();
    expect(screen.getByRole("form", { name: "Queue a safe delivery test" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Queue test" })).toBeDisabled();
  });

  it("lets an operator edit and remove a tenant channel and a routing policy from their saved cards", async () => {
    const channel = {
      ...catalog.find((item) => item.id === "webhook")!,
      label: "QA webhook",
      source: "tenant",
      enabled: false,
    };
    const policy = {
      id: "policy-qa",
      tenant_id: "t1",
      name: "QA manual route",
      scope_kind: "manual" as const,
      default_channels: ["email"],
      channels_by_severity: { informational: ["email"] },
      digest_interval_seconds: 86400,
      digest_timezone: "America/New_York",
      digest_preview: { next_run_at: "2026-10-15T12:00:00Z" },
      created_at: "2026-10-15T00:00:00Z",
      updated_at: "2026-10-15T00:00:00Z",
    };
    apiMock.notificationChannels.mockResolvedValue({
      items: catalog.map((item) => (item.id === "webhook" ? channel : item.id === "email" ? { ...item, configured: true, enabled: true } : item)),
    });
    apiMock.notificationRoutingPolicies.mockResolvedValue({ items: [policy] });
    apiMock.updateNotificationChannel.mockResolvedValue({ ...channel, label: "Edited QA webhook" });
    apiMock.deleteNotificationChannel.mockResolvedValue(undefined);
    apiMock.updateNotificationRoutingPolicy.mockResolvedValue({ ...policy, name: "Edited QA manual route" });
    apiMock.deleteNotificationRoutingPolicy.mockResolvedValue(undefined);
    apiMock.previewNotificationRoutingPolicy.mockResolvedValue({
      ready: true,
      blockers: [],
      request_fingerprint: "qa-review",
      execute_writes: [],
      recovery_steps: [],
      verification_steps: [],
      secret_data_handling: "No secret values",
    });
    const user = userEvent.setup();
    renderNotifications();

    await user.click(await screen.findByRole("tab", { name: "Channels & test" }));
    expect(screen.getByRole("button", { name: "Edit QA webhook" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete QA webhook" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Edit QA webhook" }));
    const channelDialog = screen.getByRole("dialog");
    await user.clear(within(channelDialog).getByLabelText("Display label"));
    await user.type(within(channelDialog).getByLabelText("Display label"), "Edited QA webhook");
    await user.click(within(channelDialog).getByRole("button", { name: "Save channel" }));
    await waitFor(() =>
      expect(apiMock.updateNotificationChannel).toHaveBeenCalledWith(
        "webhook",
        expect.objectContaining({
          label: "Edited QA webhook",
          enabled: false,
          endpoint_url: "",
        }),
      ),
    );
    expect(await screen.findByRole("status", { name: "Channel saved" })).toHaveClass("bg-card");
    await user.click(await screen.findByRole("button", { name: "Delete Edited QA webhook" }));
    const channelDelete = screen.getByRole("dialog");
    await user.type(within(channelDelete).getByLabelText("Type Edited QA webhook to confirm"), "Edited QA webhook");
    await user.click(within(channelDelete).getByRole("button", { name: "Delete channel" }));
    await waitFor(() => expect(apiMock.deleteNotificationChannel).toHaveBeenCalledWith("webhook"));

    await user.click(screen.getByRole("tab", { name: "Routing policies" }));
    expect(screen.getByRole("button", { name: "Edit QA manual route" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete QA manual route" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Edit QA manual route" }));
    await user.clear(screen.getByLabelText("Policy name"));
    await user.type(screen.getByLabelText("Policy name"), "Edited QA manual route");
    await user.click(screen.getByRole("button", { name: "Review exact route" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save policy" })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() =>
      expect(apiMock.updateNotificationRoutingPolicy).toHaveBeenCalledWith(
        "policy-qa",
        expect.objectContaining({
          name: "Edited QA manual route",
          scope_kind: "manual",
          default_channels: ["email"],
          channels_by_severity: expect.objectContaining({ informational: ["email"] }),
          digest_timezone: "America/New_York",
        }),
      ),
    );
    expect(apiMock.previewNotificationRoutingPolicy).toHaveBeenCalledWith(
      expect.objectContaining({
        channels_by_severity: expect.objectContaining({ informational: ["email"] }),
        digest_timezone: "America/New_York",
      }),
    );
    await user.click(await screen.findByRole("button", { name: "Delete Edited QA manual route" }));
    const policyDelete = screen.getByRole("dialog");
    expect(policyDelete).toHaveClass("fixed", "bg-card", "overflow-y-auto");
    await user.type(within(policyDelete).getByLabelText("Type Edited QA manual route to confirm"), "Edited QA manual route");
    await user.click(within(policyDelete).getByRole("button", { name: "Delete policy" }));
    await waitFor(() => expect(apiMock.deleteNotificationRoutingPolicy).toHaveBeenCalledWith("policy-qa"));
  });

  it("requires re-entry of redacted channel fields before replacement", async () => {
    const channel = {
      ...catalog.find((item) => item.id === "webhook")!,
      label: "Configured webhook",
      source: "tenant",
      enabled: true,
      configured: true,
      endpoint_configured: true,
      credential_ref: "redacted",
    };
    apiMock.notificationChannels.mockResolvedValue({ items: catalog.map((item) => (item.id === "webhook" ? channel : item)) });
    apiMock.updateNotificationChannel.mockResolvedValue(channel);
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("tab", { name: "Channels & test" }));
    await user.click(screen.getByRole("button", { name: "Edit Configured webhook" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/write-only.*re-enter/i)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Endpoint URL")).toBeRequired();
    expect(within(dialog).getByLabelText("Channel credential reference")).toBeRequired();
    await user.click(within(dialog).getByRole("button", { name: "Save channel" }));
    expect(apiMock.updateNotificationChannel).not.toHaveBeenCalled();
    await user.type(within(dialog).getByLabelText("Endpoint URL"), "https://qa.example.test/receiver");
    await user.type(within(dialog).getByLabelText("Channel credential reference"), "secret://qa-fixture");
    await user.click(within(dialog).getByRole("button", { name: "Save channel" }));
    await waitFor(() =>
      expect(apiMock.updateNotificationChannel).toHaveBeenCalledWith(
        "webhook",
        expect.objectContaining({
          endpoint_url: "https://qa.example.test/receiver",
          credential_ref: "secret://qa-fixture",
        }),
      ),
    );
  });

  it("offers the signed-in responder the earliest personal request across inbox pages without accepting it", async () => {
    const user = userEvent.setup();
    const notice = {
      id: "349",
      tenant_id: "t1",
      certificate_id: "precise",
      subject: "orders.example.test",
      destination: "notification.expiry_owner",
      status: "read",
      attempts: 1,
      created_at: "2026-12-16T01:00:00Z",
      delivered_at: "2026-12-16T01:01:00Z",
      response: { due_at: "2099-01-01T00:00:00Z", assigned_to_you: true, state: "waiting", responder: "Alex" },
    };
    const failure = {
      id: "351",
      tenant_id: "t1",
      destination: "notification.test",
      status: "dead",
      attempts: 10,
      subject: "Earlier test",
      created_at: "2026-12-16T01:02:00Z",
    };
    apiMock.notifications.mockImplementation(async (params) => ({
      items: params?.cursor ? [] : [failure],
      next_cursor: params?.cursor ? "" : "older",
      next_reply: notice,
    }));
    apiMock.notification.mockResolvedValue(notice);
    renderNotifications();
    const callout = await screen.findByRole("region", { name: "Your next reply" });
    expect(within(callout).getByText("orders.example.test")).toBeInTheDocument();
    expect(within(callout).getByText(/Reply deadline/)).toBeInTheDocument();
    const failed = screen.getByRole("tab", { name: "Delivery failures (1)" });
    expect(callout.compareDocumentPosition(failed) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Older alerts" }));
    await waitFor(() => expect(screen.queryByText("Earlier test")).not.toBeInTheDocument());
    expect(screen.getByText("Alerts on this page: 0. Counts and filters apply to this page.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review my request" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Notification 349" }));
    expect(await dialog.findByRole("button", { name: "Accept responsibility" })).toBeInTheDocument();
    expect(apiMock.acceptExpiryNotice).not.toHaveBeenCalled();
    expect(apiMock.markNotificationRead).not.toHaveBeenCalled();
  });

  it.each([
    ["accepted", true, "2099-01-01T00:00:00Z"],
    ["waiting", false, "2099-01-01T00:00:00Z"],
    ["waiting", true, "2001-01-01T00:00:00Z"],
  ])("does not offer a retired or unavailable request (%s, %s, %s)", async (state, assigned_to_you, due_at) => {
    apiMock.notifications.mockResolvedValue({
      items: [],
      next_reply: {
        id: "91",
        tenant_id: "t1",
        destination: "notification.expiry_owner",
        delivered_at: "2000-01-01T00:00:00Z",
        response: { state, assigned_to_you, due_at },
      },
    });
    renderNotifications();
    await screen.findByText("Alerts on this page: 0. Counts and filters apply to this page.");
    expect(screen.queryByRole("region", { name: "Your next reply" })).not.toBeInTheDocument();
  });

  it("starts with newest alerts and navigates older pages without hiding the page scope", async () => {
    const alert = {
      id: "329",
      tenant_id: "t1",
      destination: "notification.renewal_failure",
      kind: "identity.renewal_failed",
      identity_id: "current-identity",
      subject: "latest.example.test",
      severity: "warning",
      status: "sent",
      attempts: 1,
      created_at: "2026-09-13T04:04:00Z",
    };
    apiMock.notifications.mockImplementation((options) =>
      Promise.resolve(options?.cursor ? { items: [{ ...alert, id: "1", subject: "oldest.example.test" }] } : { items: [alert], next_cursor: "older-cursor" }),
    );
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByText("latest.example.test")).toBeInTheDocument();
    expect(apiMock.notifications).toHaveBeenCalledWith({ limit: 100, cursor: undefined, order: "desc", includeNextReply: true });
    expect(screen.getByText("Alerts on this page: 1. Counts and filters apply to this page.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Older alerts" }));
    expect(await screen.findByText("oldest.example.test")).toBeInTheDocument();
    expect(screen.queryByText("latest.example.test")).not.toBeInTheDocument();
    expect(apiMock.notifications).toHaveBeenCalledWith({ limit: 100, cursor: "older-cursor", order: "desc", includeNextReply: true });
    expect(screen.getByRole("button", { name: "Older alerts" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Latest alerts" }));
    expect(await screen.findByText("latest.example.test")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Newer alerts" })).toBeDisabled();
  });

  it("links renewal failures to the exact identity and labels captured deployment expiry", async () => {
    const alert = {
      id: "179",
      tenant_id: "t1",
      destination: "notification.renewal_failure",
      kind: "identity.renewal_failed",
      identity_id: "identity-active",
      operation_id: "renewal-failure:179",
      rotation_run_id: "exact-renewal-run",
      renewal_job_id: 281,
      renewal_attempt: 1,
      certificate_id: "cert-live",
      certificate_fingerprint: "exact-live-fingerprint",
      deployment_receipt_id: "receipt-installed",
      deployment_recorded_at: "2026-08-21T00:00:00Z",
      not_after: "2026-08-21T00:07:00Z",
      subject: "mail.example.test",
      owner_name: "Platform SRE",
      severity: "warning",
      status: "sent",
      attempts: 1,
      created_at: "2026-08-21T00:03:00Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert, { ...alert, id: "178", operation_id: "renewal-failure:178", status: "dead" }] });
    apiMock.notification.mockResolvedValue({
      ...alert,
      deliveries: [
        {
          id: "receipt-email",
          channel: "email",
          attempts: 1,
          delivered_at: "2026-08-21T00:03:02Z",
          routing_source: "inherited_policy",
          routing_policy_id: "historical-route",
          routing_policy_scope: "asset",
          routing_policy_digest: "historical-policy-digest",
        },
        {
          id: "receipt-pager",
          channel: "pagerduty",
          attempts: 2,
          delivered_at: "2026-08-21T00:03:10Z",
          routing_source: "inherited_policy",
          routing_policy_id: "later-route",
          routing_policy_scope: "owner",
          routing_policy_digest: "later-policy-digest",
        },
      ],
    });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByRole("heading", { name: "2 alert chains need attention" })).toBeInTheDocument();
    for (const link of screen.getAllByRole("link", { name: "Open identity and renewal history" })) {
      expect(link).toHaveAttribute("href", "/identities?identity=identity-active");
    }
    expect(screen.getAllByText("Expiry of last recorded deployment")).toHaveLength(2);
    await user.click(screen.getAllByRole("button", { name: "Review details" })[1]);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("link", { name: "Open identity and renewal history" })).toHaveAttribute("href", "/identities?identity=identity-active");
    expect(await within(dialog).findByRole("link", { name: "Open exact run and current retry status" })).toHaveAttribute(
      "href",
      "/operations?run=exact-renewal-run",
    );
    expect(within(dialog).getByText("Failed host job").nextElementSibling).toHaveTextContent("281");
    expect(within(dialog).getByText("Failed host attempt").nextElementSibling).toHaveTextContent("1");
    expect(within(dialog).getByText("receipt-installed")).toBeInTheDocument();
    expect(within(dialog).getByText("exact-live-fingerprint")).toBeInTheDocument();
    expect(within(dialog).getByText("exact-live-fingerprint")).toHaveClass("min-w-0", "break-all");
    expect(within(dialog).getByText("Deployment receipt").parentElement).toHaveClass("sm:grid-cols-[11rem_minmax(0,1fr)]");
    expect(within(dialog).getByText("Captured when the renewal failed. This does not verify what the listener serves now.").parentElement).not.toHaveClass(
      "sm:col-span-2",
    );
    expect(within(dialog).getByText("Captured when the renewal failed. This does not verify what the listener serves now.")).toBeInTheDocument();
    const receipts = await within(dialog).findByRole("region", { name: "Successful channel deliveries" });
    expect(within(receipts).getByText("historical-route")).toBeInTheDocument();
    expect(within(receipts).getByText("later-route")).toBeInTheDocument();
    expect(within(receipts).getAllByText("Automatic routing policy")).toHaveLength(2);
    await user.click(within(receipts).getAllByText("Show receipt and policy digest")[0]);
    expect(within(receipts).getByText("historical-policy-digest")).toBeVisible();
    expect(within(receipts).getByText(/does not prove that a person read it/)).toBeInTheDocument();
  });

  it("shows failed detail refresh and retries without inventing legacy routing evidence", async () => {
    const alert = {
      id: "90",
      tenant_id: "t1",
      destination: "notification.renewal_failure",
      kind: "identity.renewal_failed",
      identity_id: "payments",
      subject: "payments.example.test",
      severity: "warning",
      status: "sent",
      attempts: 1,
      created_at: "2026-08-21T00:03:00Z",
    };
    apiMock.notifications.mockResolvedValue({ items: [alert] });
    apiMock.notification
      .mockRejectedValueOnce(new Error("temporary read failure"))
      .mockResolvedValue({ ...alert, deliveries: [{ id: "legacy-receipt", channel: "email", attempts: 1, delivered_at: "2026-08-21T00:03:02Z" }] });
    const user = userEvent.setup();
    renderNotifications();
    await user.click(await screen.findByRole("button", { name: "Review details" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("Alert details could not be refreshed. Displayed information may be stale.")).toBeInTheDocument();
    expect(within(dialog).queryByText("No successful channel receipt is available.")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Retry details" }));
    expect(await within(dialog).findByText("Routing evidence was not retained for this delivery.")).toBeInTheDocument();
    expect(within(dialog).queryByText("Automatic routing policy")).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("link", { name: "Open exact run and current retry status" })).not.toBeInTheDocument();
    expect(within(dialog).getAllByText("Execution binding was not retained.")).toHaveLength(3);
    expect(apiMock.notification).toHaveBeenCalledTimes(2);
  });

  it("groups meaningful risk while informational unread events remain history-only", async () => {
    apiMock.notificationChannels.mockResolvedValue({
      items: catalog.map((channel) => (channel.id === "slack" ? { ...channel, configured: true, enabled: true } : channel)),
    });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "route-critical",
          tenant_id: "t1",
          name: "Critical events",
          scope_kind: "workspace",
          scope_ref: "certificate-lifecycle",
          channels_by_severity: { critical: ["slack"] },
          default_channels: ["slack"],
          digest_interval_seconds: 3600,
          digest_timezone: "UTC",
          digest_preview: { interval_seconds: 3600, timezone: "UTC", next_run_at: "2026-08-25T00:00:00Z" },
          created_at: "2026-08-21T00:00:00Z",
          updated_at: "2026-08-21T00:00:00Z",
        },
      ],
    });
    apiMock.notifications.mockResolvedValue({
      items: [
        {
          id: "dead-1",
          tenant_id: "t1",
          destination: "notification.slack",
          kind: "certificate.expiring",
          certificate_id: "cert-payments",
          subject: "payments-api",
          detail: "Checkout TLS expires soon.",
          severity: "critical",
          owner_name: "Platform SRE",
          not_after: "2026-08-25T00:00:00Z",
          status: "dead",
          attempts: 10,
          last_error: "HTTP 503",
          created_at: "2026-08-21T00:00:00Z",
        },
        {
          id: "duplicate-warning",
          tenant_id: "t1",
          destination: "notification.slack",
          kind: "certificate.expiring",
          certificate_id: "cert-payments",
          subject: "payments-api",
          severity: "warning",
          status: "pending",
          attempts: 0,
          created_at: "2026-08-20T00:00:00Z",
        },
        {
          id: "info-1",
          tenant_id: "t1",
          destination: "notification.audit",
          kind: "inventory.sync",
          subject: "inventory complete",
          severity: "informational",
          status: "pending",
          attempts: 0,
          created_at: "2026-08-21T00:00:00Z",
        },
      ],
    });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByRole("heading", { name: "1 alert chain needs attention" })).toBeInTheDocument();
    const alertHeading = screen.getByRole("heading", { level: 3, name: "payments-api" });
    expect(alertHeading.closest("article")).toHaveClass("min-w-0", "max-w-full");
    expect(alertHeading).toHaveClass("wrap-anywhere");
    expect(screen.getByText("Checkout TLS expires soon.")).toHaveClass("wrap-anywhere");
    expect(screen.getByText("Platform SRE")).toBeInTheDocument();
    expect(screen.getByText("Delivery stopped after retries")).toBeInTheDocument();
    expect(screen.queryByText("inventory complete")).not.toBeInTheDocument();
    expect(screen.queryByText("HTTP 503")).not.toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Delivery failures (1)" }));
    expect(await screen.findByText("HTTP 503")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "History" }));
    expect(await screen.findByText("inventory complete")).toBeInTheDocument();
  });

  it.each(["reader", "owner reviewer", "changed owner", "wrong tenant", "operator"])(
    "shows the precise ownership reminder and safe next action for %s",
    async (role) => {
      const id = "1d9ff888-9580-4709-b3e5-4c3a1a0d027c";
      const row = {
        id: "173",
        tenant_id: "t1",
        kind: "ownership.reattestation_requested",
        destination: "notification.ownership",
        owner_id: id,
        owner_name: "Orders",
        status: "dead",
        severity: "warning",
        attempts: 10,
        last_error: "notification_receiver_not_configured",
        created_at: "2026-12-18T00:00:00Z",
      };
      apiMock.notifications.mockResolvedValue({ items: [row] });
      apiMock.notification.mockResolvedValue({
        ...row,
        tenant_id: role === "wrong tenant" ? "t2" : "t1",
        owner_id: role === "changed owner" ? "65b7cb56-e69f-4bca-9d41-81783ad42bdd" : id,
        deliveries: [],
      });
      const user = userEvent.setup();
      const permissions = ["notifications:read", ...(role !== "reader" ? ["owners:read"] : []), ...(role === "operator" ? ["notifications:write"] : [])];
      render(
        <AppQueryProvider>
          <MemoryRouter>
            <RbacProvider permissions={permissions}>
              <ToastProvider>
                <Notifications />
              </ToastProvider>
            </RbacProvider>
          </MemoryRouter>
        </AppQueryProvider>,
      );
      expect(await screen.findByRole("heading", { name: "1 alert chain needs attention" })).toBeVisible();
      expect(screen.getByRole("heading", { name: "Ownership review requested" })).toBeVisible();
      await user.click(screen.getByRole("button", { name: "Review details" }));
      const panel = within(await screen.findByRole("dialog", { name: "Notification 173" }));
      await waitFor(() => expect(apiMock.notification).toHaveBeenCalled());
      if (role === "operator" || role === "owner reviewer") {
        expect(await panel.findByRole("link", { name: "Open owner record" })).toHaveAttribute("href", "/owners?owner=" + id);
      } else {
        expect(panel.queryByRole("link", { name: "Open owner record" })).toBeNull();
      }
      if (role === "operator") {
        expect(panel.getByText(/Retry delivery in Needs attention/)).toHaveTextContent("Requeue in Delivery failures");
      } else {
        expect(panel.queryByText(/Retry delivery in Needs attention/)).toBeNull();
        expect(panel.getByText(/Ask an operator with notification write access/)).toBeVisible();
      }
      expect(apiMock.markNotificationRead).not.toHaveBeenCalled();
      expect(apiMock.requeueNotification).not.toHaveBeenCalled();
    },
  );

  it("keeps separate renewal failures visible when identities share a hostname", async () => {
    apiMock.notifications.mockResolvedValue({
      items: [
        {
          id: "37",
          tenant_id: "t1",
          destination: "notification.renewal_failure",
          kind: "identity.renewal_failed",
          subject: "mail.partner-lab.example.com",
          detail: "The retired mail identity failed before replacement.",
          severity: "warning",
          status: "dead",
          attempts: 10,
          created_at: "2026-09-12T23:14:01Z",
        },
        {
          id: "179",
          tenant_id: "t1",
          destination: "notification.renewal_failure",
          kind: "identity.renewal_failed",
          subject: "mail.partner-lab.example.com",
          detail: "The current mail identity failed during the signer outage.",
          severity: "warning",
          status: "sent",
          attempts: 1,
          created_at: "2026-09-13T01:44:49Z",
        },
      ],
    });
    renderNotifications();
    expect(await screen.findByText("The current mail identity failed during the signer outage.")).toBeInTheDocument();
    expect(screen.getByText("The retired mail identity failed before replacement.")).toBeInTheDocument();
    expect(screen.getAllByRole("heading", { level: 3, name: "mail.partner-lab.example.com" })).toHaveLength(2);
    expect(screen.getByRole("heading", { name: "2 alert chains need attention" })).toBeInTheDocument();
  });

  it("does not collapse different risks for the same certificate", async () => {
    apiMock.notifications.mockResolvedValue({
      items: [
        {
          id: "expiry",
          tenant_id: "t1",
          destination: "notification.expiry",
          kind: "certificate.expiring",
          certificate_id: "mail-cert",
          subject: "mail.partner-lab.example.com",
          detail: "The mail certificate expires soon.",
          severity: "critical",
          status: "sent",
          attempts: 1,
          created_at: "2026-09-13T01:40:00Z",
        },
        {
          id: "wrong-leaf",
          tenant_id: "t1",
          destination: "notification.verification",
          kind: "endpoint.verification_failed",
          certificate_id: "mail-cert",
          subject: "mail.partner-lab.example.com",
          detail: "The listener is serving the wrong leaf.",
          severity: "critical",
          status: "sent",
          attempts: 1,
          created_at: "2026-09-13T01:41:00Z",
        },
      ],
    });
    renderNotifications();
    expect(await screen.findByText("The listener is serving the wrong leaf.")).toBeInTheDocument();
    expect(screen.getByText("The mail certificate expires soon.")).toBeInTheDocument();
  });

  it.each(["manual", "global"])("distinguishes saved %s routes from evidence of delivery", async (scope_kind) => {
    apiMock.notificationChannels.mockResolvedValue({
      items: catalog.map((c) => ({ ...c, configured: c.id === "email", enabled: c.id === "email" })),
    });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "local-rule",
          name: "Local mail",
          scope_kind,
          default_channels: ["email"],
          channels_by_severity: {},
          digest_preview: { next_run_at: "2026-12-19T00:00:00Z" },
        },
      ],
    });
    renderNotifications();
    const preview = within(await screen.findByRole("region", { name: "Event-to-recipient preview" }));
    expect(screen.getByRole("heading", { level: 2, name: "Alert routing rules are configured" })).toBeVisible();
    expect(screen.getByText("1 enabled channel")).toBeVisible();
    expect(preview.getByText("Destination configured")).toHaveClass("text-muted-foreground");
    expect(preview.queryByText("Ready destination")).toBeNull();
    expect(preview.getByText(scope_kind === "manual" ? "Manual only" : "Global fallback")).toBeVisible();
    expect(preview.getByText(/confirm receipt with the intended recipient/i)).toBeVisible();
    expect(preview.queryAllByText(/must be selected explicitly/i)).toHaveLength(scope_kind === "manual" ? 1 : 0);
    expect(apiMock.testNotificationChannel).not.toHaveBeenCalled();
  });

  it("keeps failed deliveries separate from the saved route and gives a reader a safe next step", async () => {
    apiMock.notificationChannels.mockResolvedValue({ items: [{ ...catalog[0], configured: true, enabled: true }] });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "manual-mail",
          name: "Support",
          scope_kind: "manual",
          default_channels: ["email"],
          channels_by_severity: {},
          digest_preview: { next_run_at: "2026-12-19T00:00:00Z" },
        },
      ],
    });
    apiMock.notifications.mockResolvedValue({
      items: ["491", "492"].map((id) => ({
        id,
        tenant_id: "t1",
        kind: "approval.requested",
        destination: "notification.approval",
        status: "dead",
        attempts: 10,
        severity: "warning",
        subject: "mcp:" + "a".repeat(64),
        last_error: "notification_receiver_not_configured",
        created_at: "2026-12-18T00:00:00Z",
      })),
    });
    render(
      <RbacProvider permissions={["notifications:read"]}>
        <AppQueryProvider>
          <MemoryRouter>
            <ToastProvider>
              <Notifications />
            </ToastProvider>
          </MemoryRouter>
        </AppQueryProvider>
      </RbacProvider>,
    );
    const preview = within(await screen.findByRole("region", { name: "Event-to-recipient preview" }));
    expect(screen.getByRole("heading", { level: 2, name: "2 failed deliveries need attention" })).toBeVisible();
    expect(preview.getByText("Destination configured")).toBeVisible();
    expect(preview.getByText(/ask a notification manager to test the channel/i)).toBeVisible();
    expect(preview.queryByText(/Use Channels & test/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Retry delivery" })).toBeNull();
    expect(apiMock.testNotificationChannel).not.toHaveBeenCalled();
  });

  it("requires a positive enabled flag before counting or testing a configured channel", async () => {
    apiMock.notificationChannels.mockResolvedValue({ items: [{ ...catalog[0], configured: true }] });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByRole("heading", { level: 2, name: "No alert channel is enabled" })).toBeVisible();
    expect(screen.getByText("0 enabled channels")).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Channels & test" }));
    expect(screen.getByRole("button", { name: "Queue test" })).toBeDisabled();
    expect(apiMock.testNotificationChannel).not.toHaveBeenCalled();
  });

  it.each([true, false])("keeps a disabled critical alert path visible when ordinary email still works (extra rule %s)", async (extra) => {
    apiMock.notificationChannels.mockResolvedValue({
      items: catalog.map((c) => ({ ...c, configured: c.id === "email" || c.id === "slack", enabled: c.id === "email" })),
    });
    const rule = {
      id: "mixed",
      name: "Mixed route",
      scope_kind: "global",
      default_channels: ["email"],
      channels_by_severity: { critical: ["slack"] },
      digest_preview: { next_run_at: "2026-12-19T00:00:00Z" },
    };
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [...(extra ? [{ ...rule, id: "good", name: "Email only", channels_by_severity: {} }] : []), rule],
    });
    renderNotifications();
    expect(await screen.findByRole("heading", { name: "Some alert destinations need attention" })).toBeVisible();
    const preview = within(screen.getByRole("region", { name: "Event-to-recipient preview" }));
    const item = within(preview.getByText(/Mixed route/).closest("li")!);
    expect(item.getByText("Some destinations unavailable")).toBeVisible();
    expect(item.getByText("Critical alerts cannot reach Slack.")).toBeVisible();
    expect(item.queryByText("Ready destination")).toBeNull();
    expect(preview.queryAllByText("Ready destination")).toHaveLength(0);
    expect(item.queryByText("Destination configured")).toBeNull();
    expect(preview.queryAllByText("Destination configured")).toHaveLength(extra ? 1 : 0);
    expect(screen.queryByText("Alert routing rules are configured")).toBeNull();
    expect(screen.queryByText("Alerts have a delivery path")).toBeNull();
  });

  it.each([{ defaults: null }, { defaults: [] }])("shows a critical-only rule even with a legacy empty default (%j)", async ({ defaults }) => {
    apiMock.notificationChannels.mockResolvedValue({ items: catalog.map((c) => ({ ...c, configured: c.id === "email", enabled: c.id === "email" })) });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "critical",
          scope_kind: "manual",
          name: "Critical only",
          default_channels: defaults,
          channels_by_severity: { critical: ["email"] },
          digest_preview: { next_run_at: "2026-12-19T00:00:00Z" },
        },
      ],
    });
    const user = userEvent.setup();
    renderNotifications();
    expect(await screen.findByText("Critical only → Email")).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Routing policies" }));
    expect(screen.getByText("Critical only", { exact: true })).toBeVisible();
    expect(screen.getByText("Critical only", { exact: true })).toHaveClass("wrap-anywhere");
    expect(screen.getByRole("form", { name: "Create routing rule" })).toHaveClass("grid-cols-1");
    expect(apiMock.testNotificationChannel).not.toHaveBeenCalled();
  });

  it("does not call a route ready when it points only to a missing channel", async () => {
    apiMock.notificationChannels.mockResolvedValue({
      items: catalog.map((channel) => (channel.id === "email" ? { ...channel, configured: true, enabled: true } : channel)),
    });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "route-missing",
          tenant_id: "t1",
          name: "Critical events",
          scope_kind: "global",
          channels_by_severity: { critical: ["slack"] },
          default_channels: ["slack"],
          digest_interval_seconds: 3600,
          digest_timezone: "UTC",
          digest_preview: { interval_seconds: 3600, timezone: "UTC", next_run_at: "2026-08-25T00:00:00Z" },
          created_at: "2026-08-21T00:00:00Z",
          updated_at: "2026-08-21T00:00:00Z",
        },
      ],
    });
    renderNotifications();
    expect(await screen.findByRole("heading", { level: 2, name: "Routing rules have no enabled destination" })).toBeInTheDocument();
    expect(screen.getByText("No enabled destination", { exact: true })).toBeInTheDocument();
  });

  it("fails honestly when the tenant-scoped read model cannot load", async () => {
    apiMock.notifications.mockRejectedValue(new Error("queue unavailable"));
    renderNotifications();
    expect(await screen.findByRole("heading", { level: 2, name: "Alert delivery state is unavailable" }, { timeout: 3_000 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add channel" })).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent(/queue unavailable/i);
    expect(screen.queryByText(/0 channels ready/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/0 enabled channels/i)).toBeNull();
  });
});
