// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { ReportSchedulePanel } from "../pages/policy/ReportSchedulePanel";

const { apiMock, authPermissions } = vi.hoisted(() => ({
  authPermissions: { current: ["*"] as string[] },
  apiMock: {
    editions: vi.fn(),
    notificationChannels: vi.fn(),
    createComplianceReportSchedule: vi.fn(),
    previewComplianceReportSchedule: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({
    user: {
      subject: "ra",
      tenant_id: "tenant-1",
      permissions: authPermissions.current,
    },
  }),
}));

const created = {
  id: "33333333-3333-4333-8333-333333333333",
  name: "Quarterly SOC 2 inventory",
  next_run_at: "2026-09-26T12:00:00Z",
};

function complianceSchedulePreview() {
  return {
    capability: "F62",
    operation: "create_report_schedule",
    ready: true,
    effect_free: true,
    request_fingerprint: "sha256:reviewed-compliance-schedule",
    required_permission: "audit:write",
    normalized_request: {
      framework: "soc2",
      name: "Quarterly SOC 2 inventory",
      report_type: "inventory_snapshot",
      interval_seconds: 90 * 24 * 60 * 60,
      enabled: true,
      delivery: "audit_export",
      recipient_ref: "audit-vault",
    },
    blockers: [],
    warnings: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["Append and project one tenant-scoped compliance report-schedule event."],
    execute_external_effects: [],
    recovery_steps: ["Pause the schedule before its next run; resume it after correcting the definition."],
    verification_steps: ["Read the schedule list and confirm its exact enabled state and next run."],
    secret_data_handling: "recipient_ref is a correlation label only. Preview reads and returns no credential value.",
  };
}

function renderPanel(onCreated = vi.fn()) {
  render(
    <MemoryRouter>
      <AppQueryProvider>
        <ReportSchedulePanel onCreated={onCreated} />
      </AppQueryProvider>
    </MemoryRouter>,
  );
  return onCreated;
}

const review = () => screen.findByRole("button", { name: "Review exact schedule" });

describe("new report schedule", () => {
  beforeEach(() => {
    authPermissions.current = ["*"];
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.editions.mockResolvedValue({
      features: [{ name: "audit_compliance", mode: "enabled" }],
    });
    apiMock.notificationChannels.mockResolvedValue({ items: [] });
    apiMock.createComplianceReportSchedule.mockResolvedValue(created);
    apiMock.previewComplianceReportSchedule.mockResolvedValue(complianceSchedulePreview());
  });

  it("creates a schedule only after its exact review", async () => {
    const user = userEvent.setup();
    const onCreated = renderPanel();
    await review();
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
    await user.click(await review());
    expect(await screen.findByText("No state changed.")).toBeInTheDocument();
    expect(screen.getByText("sha256:reviewed-compliance-schedule")).toBeInTheDocument();
    expect(screen.getByText(/Pause the schedule before its next run/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Create schedule" }));
    await waitFor(() =>
      expect(apiMock.createComplianceReportSchedule).toHaveBeenCalledWith(
        expect.objectContaining({
          framework: "soc2",
          report_type: "inventory_snapshot",
          interval_seconds: 90 * 24 * 60 * 60,
          delivery: "audit_export",
        }),
      ),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(/^Quarterly SOC 2 inventory scheduled for /);
    expect(onCreated).toHaveBeenCalledTimes(1);
  });

  it("offers the tenant's enabled report destinations and invalidates the review when one changes", async () => {
    apiMock.notificationChannels.mockResolvedValue({
      items: [
        {
          id: "webhook",
          label: "PKI operations",
          configured: true,
          enabled: true,
        },
        {
          id: "email",
          label: "Retired mailbox",
          configured: false,
          enabled: false,
        },
      ],
    });
    const user = userEvent.setup();
    renderPanel();
    const destination = await screen.findByRole("checkbox", {
      name: "PKI operations",
    });
    expect(screen.queryByRole("checkbox", { name: "Retired mailbox" })).toBeNull();
    await user.click(destination);
    expect(screen.getByLabelText("Announce on notification channels (optional)")).toHaveValue("webhook");
    await user.click(await review());
    await waitFor(() => expect(apiMock.previewComplianceReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ dispatch: { channels: ["webhook"] } })));
    expect(await screen.findByText("sha256:reviewed-compliance-schedule")).toBeInTheDocument();
    await user.click(destination);
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
    expect(screen.getByLabelText("Announce on notification channels (optional)")).toHaveValue("");
  });

  it("keeps report authoring available without listing channels for a reader lacking notification access", async () => {
    authPermissions.current = ["audit:read"];
    renderPanel();
    expect(await screen.findByLabelText("Announce on notification channels (optional)")).toBeEnabled();
    expect(apiMock.notificationChannels).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: "Configure delivery channels" })).toBeNull();
  });

  // A103: the review lists the announcements, and they are saved with the schedule.
  it("announces completed runs on channels and in a ticket", async () => {
    const user = userEvent.setup();
    apiMock.previewComplianceReportSchedule.mockResolvedValue({
      ...complianceSchedulePreview(),
      execute_external_effects: ["After each completed run, queue one compliance.report_ready notice on notification channel webhook."],
    });
    renderPanel();
    await user.type(await screen.findByLabelText("Announce on notification channels (optional)"), "webhook, email");
    await user.click(screen.getByLabelText("Open a ServiceNow ticket for each completed run"));
    await user.type(screen.getByLabelText("ServiceNow instance URL"), "https://grc.service-now.com");
    await user.type(screen.getByLabelText("ServiceNow token reference"), "secret://itsm/grc");
    await user.selectOptions(screen.getByLabelText("ServiceNow table"), "sc_task");
    await user.click(await review());
    const dispatch = {
      channels: ["webhook", "email"],
      ticket: {
        provider: "servicenow",
        instance_url: "https://grc.service-now.com",
        table: "sc_task",
        token_ref: "secret://itsm/grc",
      },
    };
    await waitFor(() => expect(apiMock.previewComplianceReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ dispatch })));
    expect(await screen.findByText("After each completed run")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create schedule" }));
    await waitFor(() => expect(apiMock.createComplianceReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ dispatch })));
  });

  it("explains signer and archive setup blockers before schedule creation", async () => {
    const user = userEvent.setup();
    apiMock.previewComplianceReportSchedule.mockResolvedValue({
      ...complianceSchedulePreview(),
      ready: false,
      blockers: ["The licensed governance signer is unavailable.", "Configure audit.archive_dir as a private 0700 directory."],
    });
    renderPanel();
    await user.click(await review());
    expect(await screen.findByText("The licensed governance signer is unavailable.")).toBeInTheDocument();
    expect(screen.getByText("Configure audit.archive_dir as a private 0700 directory.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
  });

  it("invalidates an exact compliance schedule review after the draft changes", async () => {
    const user = userEvent.setup();
    renderPanel();
    await user.click(await review());
    expect(await screen.findByText("sha256:reviewed-compliance-schedule")).toBeInTheDocument();
    await user.clear(screen.getByLabelText("Schedule"));
    await user.type(screen.getByLabelText("Schedule"), "Monthly SOC 2 inventory");
    expect(screen.queryByText("sha256:reviewed-compliance-schedule")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
  });

  it("says once that a license is needed, and offers no form", async () => {
    apiMock.editions.mockResolvedValue({
      features: [{ name: "audit_compliance", mode: "off" }],
    });
    renderPanel();
    expect(await screen.findByRole("note")).toHaveTextContent("Scheduled compliance reports need an Enterprise license.");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  });

  it("says why there is no new schedule after the license lapsed", async () => {
    apiMock.editions.mockResolvedValue({
      features: [{ name: "audit_compliance", mode: "read_only" }],
    });
    renderPanel();
    expect(await screen.findByRole("note")).toHaveTextContent("renew the license to add, resume or run a schedule");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
