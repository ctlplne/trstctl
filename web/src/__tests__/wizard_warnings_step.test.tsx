import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";
import { WarningsStep } from "@/pages/wizard/WarningsStep";

const { apiMock } = vi.hoisted(() => ({ apiMock: { notificationChannels: vi.fn(), createNotificationChannel: vi.fn() } }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function show(deferred: boolean, onDefer = vi.fn(), permissions = ["notifications:write"]) {
  render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <AppQueryProvider>
          <RbacProvider permissions={permissions}>
            <WarningsStep deferred={deferred} onDefer={onDefer} />
          </RbacProvider>
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
  return onDefer;
}

describe("the first-run question where warnings go", () => {
  beforeEach(() => {
    cleanup();
    apiMock.notificationChannels.mockReset().mockResolvedValue({ items: [] });
    apiMock.createNotificationChannel.mockReset();
  });

  it("saves a Slack destination with the request the alert pages send", async () => {
    apiMock.createNotificationChannel.mockResolvedValue({ id: "slack", label: "Ops Slack", configured: true, enabled: true });
    show(false);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Slack incoming web address"), "https://hooks.example.test/T1");
    await user.type(screen.getByLabelText("Name (optional)"), "Ops Slack");
    await user.click(screen.getByRole("button", { name: "Send warnings here" }));
    await waitFor(() =>
      expect(apiMock.createNotificationChannel).toHaveBeenCalledWith({
        id: "slack",
        channel_type: "slack",
        label: "Ops Slack",
        endpoint_url: "https://hooks.example.test/T1",
        enabled: true,
      }),
    );
    expect(await screen.findByText("Warnings go to Ops Slack.")).toBeInTheDocument();
  });

  it("says where e-mail is set up, and Later is an answer", async () => {
    const onDefer = show(false);
    const user = userEvent.setup();
    await user.click(await screen.findByLabelText("E-mail"));
    expect(screen.getByText(/Whoever runs the server sets up e-mail/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the alerts page" })).toHaveAttribute("href", "/notifications");
    await user.click(screen.getByRole("button", { name: "Later" }));
    expect(onDefer).toHaveBeenCalledWith(true);
  });

  it("does not offer the form to a person who may not create a channel", async () => {
    show(false, vi.fn(), ["notifications:read"]);
    expect(await screen.findByText(/You may not set this up/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send warnings here" })).toBeNull();
  });
});
