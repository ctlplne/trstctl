import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { AppQueryProvider } from "@/lib/query";
import { ApiError } from "@/lib/apiTransport";
import { ComplianceInventoryReportPanel } from "@/pages/policy/ComplianceReportingPanels";
import { SupportAddendumAction } from "@/components/SupportAddendumAction";
import type { ComplianceInventoryReport, ComplianceReportSchedule } from "@/lib/api";

const { auth, mocks, apiMock } = vi.hoisted(() => ({
  auth: {
    user: { subject: "admin", tenant_id: "t1", permissions: ["audit:read", "audit:write", "certs:read"] } as {
      subject: string;
      tenant_id: string;
      permissions: string[];
    } | null,
  },
  mocks: { runReportScheduleNow: vi.fn(), reportSigningKey: vi.fn(), enrollmentSupportAddendum: vi.fn() },
  apiMock: { complianceReportRuns: vi.fn() },
}));

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/reportsApi", async (original) => ({ ...(await original<typeof import("@/lib/reportsApi")>()), ...mocks }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const schedule: ComplianceReportSchedule = {
  id: "11111111-1111-4111-8111-111111111111",
  tenant_id: "22222222-2222-4222-8222-222222222222",
  framework: "soc2",
  name: "Monthly assurance",
  report_type: "customer_assurance",
  interval_seconds: 2592000,
  enabled: true,
  delivery: "audit_export",
  next_run_at: "2027-01-01T00:00:00Z",
  created_at: "2026-10-01T00:00:00Z",
  updated_at: "2026-10-01T00:00:00Z",
};
const paused = { ...schedule, id: "33333333-3333-4333-8333-333333333333", name: "Paused pack", enabled: false };
const report = {
  capability: "compliance-inventory-report",
  generated_at: "2026-12-20T00:00:00Z",
  summary: {
    inventory_rows: 1,
    certificates: 1,
    crypto_assets: 1,
    discovery_schedules: 1,
    frameworks_supported: 1,
    report_types_supported: 1,
    report_schedules: 2,
    enabled_report_schedules: 1,
  },
  report_types: ["customer_assurance"],
  routes: [],
  schedules: [schedule, paused],
} as unknown as ComplianceInventoryReport;

function captureDownloads() {
  const blobs: Blob[] = [];
  const files: Array<{ name: string; type: string; blob: Blob }> = [];
  vi.stubGlobal("URL", { ...URL, createObjectURL: vi.fn((blob: Blob) => `blob:${blobs.push(blob)}`), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    const blob = blobs[Number(this.href.replace("blob:", "")) - 1];
    files.push({ name: this.download, type: blob.type, blob });
  });
  return files;
}
const readBlob = (blob: Blob) =>
  new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = reject;
    reader.onload = () => resolve(String(reader.result));
    reader.readAsText(blob);
  });

function renderPanel(onRequested = vi.fn()) {
  render(
    <AppQueryProvider>
      <ComplianceInventoryReportPanel
        report={report}
        schedules={[schedule, paused]}
        scheduleAction={null}
        onToggleSchedule={() => {}}
        onScheduleRunRequested={onRequested}
      />
    </AppQueryProvider>,
  );
  return onRequested;
}

beforeEach(() => {
  auth.user = { subject: "admin", tenant_id: "t1", permissions: ["audit:read", "audit:write", "certs:read"] };
  for (const mock of [...Object.values(mocks), ...Object.values(apiMock)]) mock.mockReset();
  apiMock.complianceReportRuns.mockResolvedValue({ items: [] });
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("scheduled report run now", () => {
  it("asks first, then makes the schedule due once with one idempotency key", async () => {
    let finish: (value: unknown) => void = () => {};
    mocks.runReportScheduleNow.mockReturnValue(new Promise((resolve) => (finish = resolve)));
    const user = userEvent.setup();
    const onRequested = renderPanel();
    await user.click(screen.getByRole("button", { name: "Run Monthly assurance now" }));
    const dialog = await screen.findByRole("dialog", { name: "Run Monthly assurance now?" });
    expect(mocks.runReportScheduleNow).not.toHaveBeenCalled();
    expect(within(dialog).getByText(/The report worker makes the signed run on its next pass/)).toBeInTheDocument();
    await user.dblClick(within(dialog).getByRole("button", { name: "Run now" }));
    expect(mocks.runReportScheduleNow).toHaveBeenCalledTimes(1);
    expect(mocks.runReportScheduleNow).toHaveBeenCalledWith(schedule.id, expect.stringMatching(/.{8,}/));
    finish({ ...schedule, next_run_at: "2026-12-20T00:00:01Z" });
    expect(await screen.findByRole("status")).toHaveTextContent("Monthly assurance is due now.");
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(onRequested).toHaveBeenCalledTimes(1));
  });

  it("keeps the confirmation open with the server's words when the request fails", async () => {
    mocks.runReportScheduleNow.mockRejectedValue(new ApiError(409, JSON.stringify({ detail: "the schedule is paused" })));
    const user = userEvent.setup();
    renderPanel();
    await user.click(screen.getByRole("button", { name: "Run Monthly assurance now" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Run now" }));
    expect(await screen.findByText("the schedule is paused")).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("offers Run now only on an enabled schedule and only with audit:write", () => {
    renderPanel();
    expect(screen.queryByRole("button", { name: "Run Paused pack now" })).toBeNull();
    expect(screen.getAllByRole("button", { name: /^Run .* now$/ })).toHaveLength(1);
  });

  it("hides Run now from a reader", () => {
    auth.user = { subject: "auditor", tenant_id: "t1", permissions: ["audit:read"] };
    renderPanel();
    expect(screen.queryByRole("button", { name: /^Run .* now$/ })).toBeNull();
  });
});

describe("report signing key", () => {
  it("saves the public key as a PEM file and shows its fingerprint", async () => {
    const pem = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n";
    let finish: (value: unknown) => void = () => {};
    mocks.reportSigningKey.mockReturnValue(new Promise((resolve) => (finish = resolve)));
    const files = captureDownloads();
    const user = userEvent.setup();
    renderPanel();
    const row = screen.getByText("Monthly assurance").closest("tr")!;
    await user.click(within(row).getByRole("button", { name: "Signed runs" }));
    expect(await screen.findByText(/This public key signs every scheduled report/)).toBeInTheDocument();
    await user.dblClick(screen.getByRole("button", { name: "Download signing key" }));
    finish({ public_key_pem: pem, public_key_der: "MFkw", sha256: "ab".repeat(32) });
    await waitFor(() => expect(files).toHaveLength(1));
    expect(mocks.reportSigningKey).toHaveBeenCalledTimes(1);
    expect(files[0].name).toBe("trstctl-report-signing-key.pem");
    expect(await readBlob(files[0].blob)).toBe(pem);
    expect(await screen.findByText(/Saved trstctl-report-signing-key.pem/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy signing key fingerprint" })).toBeInTheDocument();
  });

  it("shows a failure and offers no download without audit:read", async () => {
    mocks.reportSigningKey.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "no report signing key" })));
    const user = userEvent.setup();
    renderPanel();
    await user.click(within(screen.getByText("Monthly assurance").closest("tr")!).getByRole("button", { name: "Signed runs" }));
    await user.click(await screen.findByRole("button", { name: "Download signing key" }));
    expect(await screen.findByText("no report signing key")).toBeInTheDocument();
  });

  it("is hidden from a person who cannot read audit data", async () => {
    auth.user = { subject: "viewer", tenant_id: "t1", permissions: ["certs:read"] };
    const user = userEvent.setup();
    renderPanel();
    await user.click(within(screen.getByText("Monthly assurance").closest("tr")!).getByRole("button", { name: "Signed runs" }));
    await screen.findByText("No run has started for this schedule.");
    expect(screen.queryByRole("button", { name: "Download signing key" })).toBeNull();
  });

  it("has no accessibility violations with the confirmation open", async () => {
    const user = userEvent.setup();
    renderPanel();
    await user.click(screen.getByRole("button", { name: "Run Monthly assurance now" }));
    await screen.findByRole("dialog");
    expect(await axe(document.body)).toHaveNoViolations();
  });
});

describe("support addendum", () => {
  it("saves the aggregate addendum as JSON", async () => {
    const addendum = { schema_version: 1, rows: [{ protocol: "acme", cause: "dns_challenge_failed", actionable: true, count: 3 }], unknown_count: 0 };
    mocks.enrollmentSupportAddendum.mockResolvedValue(addendum);
    const files = captureDownloads();
    const user = userEvent.setup();
    render(<SupportAddendumAction />);
    await user.click(screen.getByRole("button", { name: "Download support addendum" }));
    await waitFor(() => expect(files).toHaveLength(1));
    expect(files[0].name).toBe("trstctl-enrollment-support-addendum.json");
    expect(files[0].type).toBe("application/json");
    expect(JSON.parse(await readBlob(files[0].blob))).toEqual(addendum);
    expect(await screen.findByRole("status")).toHaveTextContent("Saved trstctl-enrollment-support-addendum.json.");
  });

  it("needs certs:read and says when the installation does not serve it", async () => {
    auth.user = { subject: "viewer", tenant_id: "t1", permissions: ["audit:read"] };
    const { container, unmount } = render(<SupportAddendumAction />);
    expect(container).toBeEmptyDOMElement();
    unmount();
    auth.user = { subject: "admin", tenant_id: "t1", permissions: ["certs:read"] };
    mocks.enrollmentSupportAddendum.mockRejectedValue(new ApiError(404, "{}"));
    const user = userEvent.setup();
    render(<SupportAddendumAction />);
    await user.click(screen.getByRole("button", { name: "Download support addendum" }));
    expect(await screen.findByText("This installation does not serve the support addendum")).toBeInTheDocument();
  });

  it("shows a failed download as an error", async () => {
    mocks.enrollmentSupportAddendum.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "boom" })));
    const user = userEvent.setup();
    render(<SupportAddendumAction />);
    await user.click(screen.getByRole("button", { name: "Download support addendum" }));
    expect(await screen.findByText("The addendum could not be downloaded")).toBeInTheDocument();
  });
});
